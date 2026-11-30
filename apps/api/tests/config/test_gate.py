"""The promotion gate through the API: four-eyes, the justification, the hashes, the
shadow evaluation and the emergency narrowing (CF-020 acceptance criteria)."""

import httpx
import pytest
from fastapi import FastAPI
from knots.repository import LocalGitRepository
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config.settings import get_content_repository
from vibesoar_contracts.config import ConfigPromotionGate, ConfigVersion

from .conftest import JUSTIFICATION, Caller, Repo
from .helpers import (
    HR_AFTER,
    HR_BEFORE,
    STATS_GONE,
    STATS_LINE,
    complete_shadow,
    deploy,
    promote,
    row,
    sync,
)


async def _registered(
    client: httpx.AsyncClient, caller: Caller, repo: Repo, *, author: str = "admin1"
) -> int:
    repo.commit("rbac", email=f"{author}@privatbank.example")
    caller.use(author)
    registered = (await sync(client))[-1]
    assert registered["status"] == "validated", registered
    number = registered["version"]
    assert isinstance(number, int)
    return number


async def test_the_deployer_never_promotes(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    number = await _registered(client, caller, repo)
    caller.use("admin2")
    assert (await deploy(client, number)).status_code == 200
    shadow = await complete_shadow(session, number, caller.now)
    response = await promote(client, number, [shadow])
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "own_deployment"


async def test_a_contributor_since_prod_never_promotes(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    repo.commit("first part", email="admin3@privatbank.example")
    repo.edit("roles", STATS_LINE, STATS_GONE)
    number = await _registered(client, caller, repo)
    current = await row(session, number)
    assert sorted(current.contributor_ids) == ["admin1", "admin3"]
    assert (await deploy(client, number)).status_code == 200
    shadow = await complete_shadow(session, number, caller.now)
    caller.use("admin3")
    response = await promote(client, number, [shadow])
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "own_contribution"


@pytest.mark.parametrize(
    "justification",
    [
        None,
        "",
        "Too short.",
        "x" * 19,
        "   " + "x" * 17 + "   ",
        "Two lines of reasons:\nthe second one.",
        "A bell\u0007 rings in this justification",
        "x" * 2001,
        "SVC-REQ-50001",
    ],
    ids=["none", "empty", "short", "19", "padded", "newline", "control", "long", "ticket-id"],
)
async def test_deploy_needs_a_justification(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    justification: str | None,
) -> None:
    repo.baseline()
    number = await _registered(client, caller, repo)
    response = await deploy(client, number, justification)
    assert response.status_code == 422, response.text
    assert (await row(session, number)).status.value == "validated"


async def test_the_change_work_item_is_gone_from_the_deploy(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    number = await _registered(client, caller, repo)
    detail = (await client.get(f"/config/rbac/versions/{number}")).json()["version"]
    change_work_item_before_bd001 = {"changeTicketId": "SVC-REQ-50001"}
    response = await client.post(
        f"/config/rbac/versions/{number}/deploy-test",
        json={"commitSha": detail["commitSha"], **change_work_item_before_bd001},
    )
    assert response.status_code == 422


async def test_a_justification_of_20_characters_is_trimmed_and_stored(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    number = await _registered(client, caller, repo)
    response = await deploy(client, number, "  Exactly twenty chars  ")
    assert response.status_code == 200, response.text
    assert response.json()["justification"] == "Exactly twenty chars"
    assert (await row(session, number)).justification == "Exactly twenty chars"


async def test_promotion_gives_a_justification_and_names_the_hashes_again(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    number = await _registered(client, caller, repo)
    assert (await deploy(client, number)).status_code == 200
    shadow = await complete_shadow(session, number, caller.now)
    caller.use("admin2")
    response = await promote(client, number, [shadow], justification="Too short.")
    assert response.status_code == 422
    response = await promote(client, number, [shadow], justification=None)
    assert response.status_code == 422
    gate = (await client.get(f"/config/rbac/versions/{number}/promotion-gate")).json()
    [check] = [c for c in gate["checks"] if c["name"] == "justification"]
    assert check == {**check, "passed": True, "justification": JUSTIFICATION}
    response = await promote(client, number, [shadow], compiledSha256="0" * 64)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "hash_mismatch"
    response = await promote(client, number, [shadow], impactSha256="0" * 64)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "impact_not_reviewed"
    assert (await promote(client, number, [shadow])).status_code == 200


class _Tampered(LocalGitRepository):
    """The files at a commit change after the sync (a rewritten history, CF-T9)."""

    def read_path(self, commit: str, path: str) -> bytes:
        data = super().read_path(commit, path)
        return data + b"# changed\n" if path.endswith("attributes.yaml") else data


async def test_files_that_no_longer_hash_the_same_are_refused(
    app: FastAPI, client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    number = await _registered(client, caller, repo)
    app.dependency_overrides[get_content_repository] = lambda: _Tampered(repo.path)
    response = await deploy(client, number)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "hash_mismatch"
    app.dependency_overrides.pop(get_content_repository)
    assert (await deploy(client, number)).status_code == 200
    shadow = await complete_shadow(session, number, caller.now)
    app.dependency_overrides[get_content_repository] = lambda: _Tampered(repo.path)
    caller.use("admin2")
    response = await promote(client, number, [shadow])
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "hash_mismatch"


async def test_a_shadow_evaluation_below_c6_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """2 hours with 5000 decisions is not enough, and 30 hours with 10 decisions alone is
    not either; both together are, but only the evaluations the promoter reviewed count."""
    repo.baseline()
    number = await _registered(client, caller, repo)
    assert (await deploy(client, number)).status_code == 200
    short = await complete_shadow(session, number, caller.now, hours=2, decisions=5000)
    caller.use("admin2")
    response = await promote(client, number, [short])
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "shadow_insufficient"
    gate = ConfigPromotionGate.model_validate(response.json()["details"]["gate"])
    assert not gate.allowed
    few = await complete_shadow(session, number, caller.now, hours=30, decisions=10)
    response = await promote(client, number, [few])
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "shadow_not_reviewed"
    assert (await promote(client, number, [short, few])).status_code == 200


async def test_an_emergency_narrowing_skips_the_shadow_wait_and_is_flagged(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    repo.edit("roles", STATS_LINE, STATS_GONE)
    number = await _registered(client, caller, repo)
    assert (await deploy(client, number)).status_code == 200
    caller.use("admin2")
    response = await promote(client, number, [])
    assert response.json()["details"]["reason"] == "shadow_insufficient"
    response = await promote(client, number, [], emergency=True, restorePrevious="blocked")
    assert response.status_code == 200, response.text
    promoted = ConfigVersion.model_validate(response.json())
    assert promoted.emergency
    assert (promoted.wider, promoted.narrower) == (False, True)


async def test_an_emergency_that_widens_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    number = await _registered(client, caller, repo)
    assert (await deploy(client, number)).status_code == 200
    caller.use("admin2")
    response = await promote(client, number, [], emergency=True)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "not_an_emergency"


async def test_an_approval_binds_to_the_impact_report_it_saw(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """CF-T15: a new impact report with another hash needs a new owner approval. A
    directory sync puts lmeier into insider-risk too, so the report changes."""
    from sqlalchemy import update

    from vibesoar_db import models as db

    from .helpers import approve_owner

    repo.baseline()
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    number = await _registered(client, caller, repo)
    assert (await deploy(client, number)).status_code == 200
    caller.use("sbrunner")
    assert (await approve_owner(client, number)).status_code == 200
    shadow = await complete_shadow(session, number, caller.now)
    caller.later(minutes=5)
    await session.execute(
        update(db.User)
        .where(db.User.id == "lmeier")
        .values(group_ids=["soc-l1", "insider-risk"], groups_synced_at=caller.now)
    )
    caller.later(minutes=1)
    caller.use("admin2")
    response = await promote(client, number, [shadow])
    assert response.json()["details"]["reason"] == "impact_stale"
    response = await client.post(f"/config/rbac/versions/{number}/impact")
    assert response.status_code == 200, response.text
    response = await promote(client, number, [shadow])
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "owner_approval_missing"
    caller.later(minutes=1)
    caller.use("sbrunner")
    assert (await approve_owner(client, number)).status_code == 200
    caller.use("admin2")
    assert (await promote(client, number, [shadow])).status_code == 200
