"""Degraded and the bounded rollback (ADR 0017 section 2, CF-T5)."""

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import validation
from vibesoar_contracts.config import (
    ConfigActivationKind,
    ConfigDomain,
    ConfigVersionStatus,
)
from vibesoar_db import models as db

from .conftest import Caller, Repo
from .helpers import PINNED_STATS_SUITE, STATS_GONE, STATS_LINE, row, to_prod


async def _two_in_a_row(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    *,
    pinned: bool = False,
    restore: str = "allowed",
) -> tuple[int, int]:
    """v2 (the baseline with the sample suites) in PROD, then v3 (SOC leads lose source
    statistics) in PROD after it, by admin1, promoted by admin2."""
    repo.baseline()
    v2 = await to_prod(client, session, caller, repo, message="v2")
    caller.later(hours=1)
    repo.edit("roles", STATS_LINE, STATS_GONE)
    if pinned:
        repo.write("config/rbac/tests/soc-lead-stats.yaml", PINNED_STATS_SUITE)
    v3 = await to_prod(client, session, caller, repo, message="v3", restorePrevious=restore)
    caller.later(hours=1)
    return v2, v3


async def _degrade(client: httpx.AsyncClient, caller: Caller, number: int) -> None:
    """pfrei, a SOC lead, marks the PROD version degraded, as a SOC lead may."""
    caller.use("pfrei")
    response = await client.post(
        f"/config/rbac/versions/{number}/mark-degraded",
        json={"reason": "SOC leads lost the source statistics they need"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "degraded"


async def _rollback(
    client: httpx.AsyncClient, from_version: int, to_version: int
) -> httpx.Response:
    return await client.post(
        "/config/rbac/rollback",
        json={"fromVersion": from_version, "toVersion": to_version, "reason": "restore"},
    )


async def test_rollback_needs_a_degraded_version(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    v2, v3 = await _two_in_a_row(client, session, caller, repo)
    caller.use("admin1")
    response = await _rollback(client, v3, v2)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "not_degraded"


async def test_rollback_goes_only_to_the_immediate_predecessor(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    _, v3 = await _two_in_a_row(client, session, caller, repo)
    await _degrade(client, caller, v3)
    caller.use("admin1")
    response = await _rollback(client, v3, 1)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "not_previous_version"


async def test_rollback_never_passes_restore_previous_blocked(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    v2, v3 = await _two_in_a_row(client, session, caller, repo, restore="blocked")
    await _degrade(client, caller, v3)
    caller.use("admin1")
    response = await _rollback(client, v3, v2)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "restore_blocked"


async def test_rollback_refuses_a_predecessor_that_fails_a_pinned_case(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    v2, v3 = await _two_in_a_row(client, session, caller, repo, pinned=True)
    await _degrade(client, caller, v3)
    caller.use("admin1")
    response = await _rollback(client, v3, v2)
    assert response.status_code == 409
    details = response.json()["details"]
    assert details["reason"] == "pinned_case_failed"
    assert details["failedCaseIds"] == ["soc-lead-no-source-stats"]


async def test_rollback_refuses_a_predecessor_that_fails_todays_guardrails(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Today's code is stricter than the code v2 was promoted under."""
    v2, v3 = await _two_in_a_row(client, session, caller, repo)
    await _degrade(client, caller, v3)
    monkeypatch.setattr(
        validation, "check_today", lambda *_: validation.TodayCheck(guardrails_passed=False)
    )
    caller.use("admin1")
    response = await _rollback(client, v3, v2)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "guardrails_failed"


async def test_only_a_platform_admin_rolls_back(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    v2, v3 = await _two_in_a_row(client, session, caller, repo)
    await _degrade(client, caller, v3)
    caller.use("pfrei")
    response = await _rollback(client, v3, v2)
    assert response.status_code == 403


async def test_any_admin_rolls_back_alone_the_author_too(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    v2, v3 = await _two_in_a_row(client, session, caller, repo)
    await _degrade(client, caller, v3)
    caller.use("admin1")
    domains = (await client.get("/config/domains")).json()
    assert ConfigDomain.model_validate(domains[0]).rollback_version == v2
    response = await _rollback(client, v3, v2)
    assert response.status_code == 200, response.text
    domain = ConfigDomain.model_validate(response.json())
    assert domain.prod is not None
    assert (domain.prod.version, domain.prod.status) == (v2, ConfigVersionStatus.IN_PROD)
    assert (await row(session, v3)).status is ConfigVersionStatus.RETIRED
    restored = await row(session, v2)
    assert (restored.restored_by, restored.restored_at) == ("admin1", caller.now)
    last = await session.scalar(
        select(db.ConfigActivation).order_by(db.ConfigActivation.activated_at.desc()).limit(1)
    )
    assert last is not None
    assert (last.kind, last.activated_by) == (ConfigActivationKind.ROLLBACK, "admin1")


async def test_mark_degraded_needs_the_prod_version_and_a_reader_role(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    caller.use("lmeier")
    response = await client.post(
        "/config/rbac/versions/1/mark-degraded", json={"reason": "my queue is empty"}
    )
    assert response.status_code == 403
    caller.use("admin1")
    response = await client.post("/config/rbac/versions/1/mark-degraded", json={"reason": "x"})
    assert response.status_code == 200
    response = await client.post("/config/rbac/versions/1/mark-degraded", json={"reason": "x"})
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "already_degraded"
