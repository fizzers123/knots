"""Owner teams per capability (NB-093, ADR 0024): the owner approval of a request notebook
comes from the owner team in force of its capability, read from the ``capability.yaml`` of
the capability's newest gated activation, never from the version being approved. A missing
or unknown team fails closed; a change of owner is approved by the outgoing team."""

import json
from pathlib import Path

import httpx
from knots.repository import LocalGitRepository
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebooks import owners
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_contracts.config import DEFAULT_OWNER_GROUP
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import AUDIT_NOTEBOOK_OWNER_APPROVED
from vibesoar_db import models as db

from .conftest import OWNER_GROUP, PEOPLE, Caller, Repo, outbox_count, outbox_since
from .content import DET, INTAKE, ISOLATE, ROOT, manifest_text, notebook_test
from .helpers import (
    approve_owner,
    complete_shadow,
    connector_row,
    detail,
    nb,
    promote,
    registered,
    sync,
    to_prod,
    to_test,
)

MANIFEST = f"{DET}/capability.yaml"
ISOLATE_TEST = f"{DET}/tests/test_act_defender_endpoint_endpoint_isolate.py"
TODAY = "ownerGroupId: ciso-office"


def _reason(response: httpx.Response) -> str:
    reason = response.json()["details"]["reason"]
    assert isinstance(reason, str)
    return reason


def _owner(repo: Repo, line: str, message: str, *changed: str) -> None:
    """One commit: ``capability.yaml`` with ``line`` in place of today's owner (``""``:
    none), and a change of each ``changed`` file (the Act notebook's test by default), so
    those notebooks get a version at it. A manifest alone makes no version (O5)."""
    replacement = "" if not line else f"{line}\n"
    repo.write(MANIFEST, manifest_text(f"{TODAY}\n", replacement).encode())
    for path in changed or (ISOLATE_TEST,):
        repo.write(path, f"# {message}\n".encode())
    repo.commit(message)


async def _isolate_change(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, text: bytes
) -> int:
    caller.use("admin1")
    repo.write(ISOLATE_TEST, text)
    repo.commit("an Act notebook change")
    [number] = registered(await sync(client), ISOLATE)
    return await to_test(client, session, caller, ISOLATE, number=number)


async def _approved_and_promoted(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, number: int, approver: str
) -> None:
    caller.use("admin1")
    current = await detail(client, ISOLATE, number)
    caller.use(approver)
    approved = await approve_owner(client, ISOLATE, number, current)
    assert approved.status_code == 200, approved.text
    shadow = await complete_shadow(session, ISOLATE, number, caller.now)
    caller.use("admin2")
    promoted = await promote(client, ISOLATE, number, shadow)
    assert promoted.status_code == 200, promoted.text


async def _to_soc(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """Detection moves to ``soc-l2``: the CISO office (outgoing) hands it over with ISOLATE
    v3, admin2 promotes it, and ``soc-l2`` is in force from then on."""
    await sync(client)
    _owner(repo, "ownerGroupId: soc-l2", "detection: owned by the SOC (ADR 0024)")
    [number] = registered(await sync(client), ISOLATE)
    await to_test(client, session, caller, ISOLATE, number=number)
    current = await detail(client, ISOLATE, number)
    caller.use("rkeller")
    incoming = await approve_owner(client, ISOLATE, number, current)
    assert (incoming.status_code, _reason(incoming)) == (403, "owner_not_in_team")
    await _approved_and_promoted(client, session, caller, number, "sbrunner")


async def test_another_capabilitys_team_never_approves_a_detection_notebook(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, legacy: list[str]
) -> None:
    """Fails before NB-093: there the single owner group (``ciso-office``) approved every
    capability's notebooks."""
    await _to_soc(client, session, caller, repo)
    number = await _isolate_change(client, session, caller, repo, b"# v3\n")
    current = await detail(client, ISOLATE, number)
    ciso_office, uebas_team, in_no_team = "sbrunner", "ifrei", "approver2"
    for outsider in (ciso_office, uebas_team, in_no_team):
        caller.use(outsider)
        refused = await approve_owner(client, ISOLATE, number, current)
        assert (refused.status_code, _reason(refused)) == (403, "owner_not_in_team"), outsider
    before = await outbox_count(session)
    await _approved_and_promoted(client, session, caller, number, "rkeller")
    row = await connector_row(session, ISOLATE, number)
    [approval] = list(
        await session.scalars(select(db.Approval).where(db.Approval.subject_id == str(row.id)))
    )
    assert (approval.approver_id, approval.approver_group_id) == ("rkeller", "soc-l2")
    [event] = [
        e
        for e in await outbox_since(session, before)
        if e.event_type == AUDIT_NOTEBOOK_OWNER_APPROVED
    ]
    assert event.payload["ownerGroup"] == "soc-l2"


async def test_the_owner_review_read_is_for_the_owner_in_force_only(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, legacy: list[str]
) -> None:
    """Another team is answered as any non-reader."""
    await _to_soc(client, session, caller, repo)
    number = await _isolate_change(client, session, caller, repo, b"# v3\n")
    caller.use("rkeller")
    assert (await client.get(f"{nb(ISOLATE)}/versions/{number}")).status_code == 200
    caller.use("rkeller")
    not_under_review = 2
    assert (await client.get(f"{nb(ISOLATE)}/versions/{not_under_review}")).status_code == 404
    for outsider in ("sbrunner", "ifrei"):
        caller.use(outsider)
        response = await client.get(f"{nb(ISOLATE)}/versions/{number}")
        assert response.status_code == 403, outsider


async def test_an_unknown_owner_team_fails_closed(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, legacy: list[str]
) -> None:
    """UEBA's team is an assignment group, but not one of detection (O2)."""
    await sync(client)
    _owner(repo, "ownerGroupId: insider-risk", "detection: owned by UEBA's team")
    [number] = registered(await sync(client), ISOLATE)
    await to_test(client, session, caller, ISOLATE, number=number)
    current = await detail(client, ISOLATE, number)
    for approver in ("sbrunner", "ifrei"):
        caller.use(approver)
        refused = await approve_owner(client, ISOLATE, number, current)
        assert (refused.status_code, _reason(refused)) == (409, "owner_team_unknown"), approver
    shadow = await complete_shadow(session, ISOLATE, number, caller.now)
    caller.use("admin2")
    gate = await promote(client, ISOLATE, number, shadow)
    assert (gate.status_code, _reason(gate)) == (409, "owner_team_unknown")


async def test_no_owner_team_fails_closed_where_k5_applies(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, legacy: list[str]
) -> None:
    """Where no owner approval is needed, no owner is: a Bronze read promotes as before."""
    [intake] = registered(await sync(client), INTAKE)
    _owner(repo, "", "detection: the owner line removed")
    [number] = registered(await sync(client), ISOLATE)
    await to_test(client, session, caller, ISOLATE, number=number)
    current = await detail(client, ISOLATE, number)
    caller.use("sbrunner")
    refused = await approve_owner(client, ISOLATE, number, current)
    assert (refused.status_code, _reason(refused)) == (409, "owner_team_missing")
    shadow = await complete_shadow(session, ISOLATE, number, caller.now)
    caller.use("admin2")
    gate = await promote(client, ISOLATE, number, shadow)
    assert (gate.status_code, _reason(gate)) == (409, "owner_team_missing")
    await to_test(client, session, caller, INTAKE, number=intake)
    read = await detail(client, INTAKE, intake)
    caller.use("sbrunner")
    none = await approve_owner(client, INTAKE, intake, read)
    assert (none.status_code, _reason(none)) == (409, "owner_approval_not_required")


async def test_the_owner_who_authored_the_change_cannot_approve_it(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, legacy: list[str]
) -> None:
    await _to_soc(client, session, caller, repo)
    repo.write(ISOLATE_TEST, b"# by the SOC's approver\n")
    repo.commit("a test change by the owner", email="rkeller@privatbank.example")
    [number] = registered(await sync(client), ISOLATE)
    await to_test(client, session, caller, ISOLATE, number=number)
    caller.use("rkeller")
    own = await approve_owner(client, ISOLATE, number, await detail(client, ISOLATE, number))
    assert (own.status_code, _reason(own)) == (403, "owner_conflict")


async def test_content_before_nb093_keeps_todays_group(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, legacy: list[str]
) -> None:
    """M1: a ``capability.yaml`` without ``ownerGroupId`` in force means the configured
    owner group; a version declaring that same group is no change of owner."""
    await sync(client)
    _owner(repo, "", "detection: as written before NB-093", notebook_test(DET, INTAKE))
    [intake] = registered(await sync(client), INTAKE)
    await to_prod(client, session, caller, INTAKE, number=intake)
    commit = (await detail(client, INTAKE, intake))["commitSha"]
    assert isinstance(commit, str)
    git = LocalGitRepository(repo.path)
    assert await owners.declared_at(git, Capability.DETECTION, commit) is None
    repo.write(MANIFEST, manifest_text().encode())
    number = await _isolate_change(client, session, caller, repo, b"# declared today\n")
    await _approved_and_promoted(client, session, caller, number, "sbrunner")


async def test_the_owner_in_force_of_a_release_and_of_nothing_activated(
    session: AsyncSession, repo: Repo, tmp_path: Path
) -> None:
    """No gated activation yet (or the baseline's): the release's file; a capability the
    release does not ship: the configured group; a refused file: missing (fail closed)."""
    git = LocalGitRepository(repo.path)
    shipped = tmp_path / "release" / "capabilities"
    settings = NotebookSettings(baseline_dir=shipped)

    async def in_force() -> str | None:
        return await owners.in_force(session, git, settings, OWNER_GROUP, Capability.DETECTION)

    assert await in_force() == OWNER_GROUP
    (shipped / "detection").mkdir(parents=True)
    path = shipped / "detection" / "capability.yaml"
    path.write_text(manifest_text(TODAY, "ownerGroupId: soc-l2"))
    assert await in_force() == "soc-l2"
    path.write_text(manifest_text(f"{TODAY}\n", ""))
    assert await in_force() == OWNER_GROUP
    path.write_text(manifest_text(TODAY, "ownerGroupId: &a soc-l2"))
    assert await in_force() is None
    known = await owners.known(session, Capability.DETECTION, OWNER_GROUP)
    assert known == {"soc-l1", "soc-l2", OWNER_GROUP}
    assert "insider-risk" in await owners.known(session, Capability.UEBA, OWNER_GROUP)


async def test_the_demo_owner_approvals_still_pass(session: AsyncSession, repo: Repo) -> None:
    """``scripts/demo_capabilities.py`` (NB-051, NB-060): ``sbrunner`` approves the Act
    change of detection, and the owner of UEBA's ``databricks-lakehouse`` (named
    statements) is the same team: every capability's owner in force on the reset's
    baseline is the shipped ``ciso-office``, and the realm puts ``sbrunner`` in it."""
    git = LocalGitRepository(repo.path)
    settings = NotebookSettings(baseline_dir=ROOT / "capabilities")
    realm = json.loads((ROOT / "infra" / "keycloak" / "import" / "vibesoar-realm.json").read_text())
    [user] = [u for u in realm["users"] if u["username"] == "sbrunner"]
    assert "approver" in user["realmRoles"]
    assert f"/{DEFAULT_OWNER_GROUP}" in user["groups"]
    assert PEOPLE["sbrunner"].group_ids == {DEFAULT_OWNER_GROUP}
    for capability in (Capability.DETECTION, Capability.UEBA):
        owner = await owners.in_force(session, git, settings, DEFAULT_OWNER_GROUP, capability)
        assert owner == DEFAULT_OWNER_GROUP, capability
        assert owner in await owners.known(session, capability, DEFAULT_OWNER_GROUP)
