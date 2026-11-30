"""The life cycle of the flow kinds (Silver, Gold, Decide, Enrich) reproduces the flow
life cycle's refusals with the same codes (``apps/api/tests/flows/``): the test at 100 %,
the TEST run, scenarios, the shadow, the four eyes, the canary, one flow per source and
decision point, the scenario diff against PROD, and continues a moved flow's history
(ND13)."""

import uuid
from datetime import timedelta
from pathlib import Path

import httpx
from fastapi import FastAPI
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.capabilities.legacy import LEGACY_FLOW_IDS
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import DecisionPoint, FlowEnvironment, FlowStage, FlowVersionStatus
from vibesoar_db import models as db

from .conftest import JUSTIFICATION, Caller, Repo
from .content import (
    DECIDE,
    DET,
    GOLD,
    SILVER,
    UEBA,
    Json,
    decide,
    notebook,
    notebook_test,
    ueba_files,
)
from .helpers import (
    deploy,
    detail,
    flow_id_of,
    flow_passed,
    flow_shadow,
    flow_to_prod,
    flow_to_test,
    mark_tested,
    nb,
    promote,
    refusals,
    registered,
    sync,
)


def _reason(response: httpx.Response) -> str:
    reason = response.json()["details"]["reason"]
    assert isinstance(reason, str)
    return reason


def _change(repo: Repo, stem: str = SILVER, marker: str = "x") -> str:
    path = f"{DET}/{file_of(stem)}"
    data = (
        (repo.path / path).read_bytes().replace(b"# A notebook", f"# A notebook {marker}".encode())
    )
    repo.write(path, data)
    return repo.commit(f"{stem} {marker}")


async def test_a_flow_kind_is_a_flows_row(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """NB-060 (ND13 on a database without flows/): the moved Silver notebook's row has the
    id of the flow it continues, as on an upgraded database; no storage-id row besides. A
    notebook that continues no flow of flows/ (not in ``LEGACY_FLOW_IDS``) keeps the storage
    id ``<capability>--<stem>``."""
    await sync(client)
    flow = await session.get(db.Flow, "defender-xdr")
    assert flow is not None
    assert await session.get(db.Flow, "detection--silver-defender-xdr") is None
    assert (flow.capability_id, flow.notebook_stem, flow.moved_from_path) == (
        Capability.DETECTION,
        SILVER,
        None,
    )
    assert (flow.stage, flow.source_id, flow.enabled) == (
        FlowStage.NORMALISE,
        "defender-xdr",
        False,
    )
    assert flow.repository_path == f"{DET}/{file_of(SILVER)}"
    assert "detection/gold" not in LEGACY_FLOW_IDS
    gold = await session.get(db.Flow, "detection--gold")
    assert gold is not None
    assert gold.stage is FlowStage.CORRELATE
    assert await session.get(db.Flow, "gold") is None
    found = (await client.get(nb(SILVER))).json()
    assert (found["kind"], found["layer"], found["enabled"]) == ("silver", "silver", False)


async def test_a_moved_decide_notebook_on_a_fresh_database_keeps_its_flows_id(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """NB-060 (ND13): without flows/ a Decide notebook's new row is named by the decision
    flow it continues (``LEGACY_FLOW_IDS``), as on a database that had flows/."""
    repo.write_all(ueba_files())
    repo.commit("capabilities: ueba")
    answer = await sync(client)
    assert registered(answer, DECIDE, "ueba") == [1]
    flow = await session.get(db.Flow, "simple-ueba")
    assert flow is not None
    assert (flow.capability_id, flow.notebook_stem, flow.decision_point) == (
        Capability.UEBA,
        DECIDE,
        DecisionPoint.UEBA_USER_RISK,
    )
    assert flow.moved_from_path is None
    assert await session.get(db.Flow, f"ueba--{DECIDE}") is None
    rows = await session.scalars(
        select(db.Flow.id).where(db.Flow.decision_point == DecisionPoint.UEBA_USER_RISK)
    )
    assert list(rows) == ["simple-ueba"]


async def test_deploy_refuses_like_the_flow_deploy(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    [number] = registered(await sync(client), SILVER)
    draft = await deploy(client, SILVER, number)
    assert (draft.status_code, _reason(draft)) == (409, "test_insufficient")
    await mark_tested(session, SILVER, number, caller.now, coverage=95.0)
    low = await deploy(client, SILVER, number)
    assert (low.status_code, _reason(low)) == (409, "test_insufficient")
    await mark_tested(session, SILVER, number, caller.now)
    stale = await deploy(client, SILVER, number, commitSha="0" * 40)
    assert (stale.status_code, _reason(stale)) == (409, "stale_commit")
    wrong = await deploy(client, SILVER, number, notebookSha256="0" * 64)
    assert (wrong.status_code, _reason(wrong)) == (409, "hash_mismatch")
    caller.use("aweber")
    assert (await deploy(client, SILVER, number)).status_code == 403
    caller.use("admin1")
    ok = await deploy(client, SILVER, number)
    assert ok.status_code == 200, ok.text
    assert (ok.json()["status"], ok.json()["justification"]) == ("in_test", JUSTIFICATION)
    runs = list(
        await session.scalars(
            select(db.ScenarioRun.scenario_id).where(db.ScenarioRun.flow_id == "defender-xdr")
        )
    )
    assert sorted(runs) == ["credential-stealer", "medium-alert-stays-in-triage"]


async def test_the_flow_gate_refusals(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    [number] = registered(await sync(client), SILVER)
    await mark_tested(session, SILVER, number, caller.now)
    assert (await deploy(client, SILVER, number)).status_code == 200
    own = await promote(client, SILVER, number, [])
    assert (own.status_code, _reason(own)) == (403, "own_commit")
    caller.use("admin2")
    no_run = await promote(client, SILVER, number, [])
    assert (no_run.status_code, _reason(no_run)) == (409, "test_run_missing")
    await flow_passed(session, SILVER, number, caller.now, scenarios=False)
    scenarios = await promote(client, SILVER, number, [])
    assert (scenarios.status_code, _reason(scenarios)) == (409, "scenarios_missing")
    await flow_passed(session, SILVER, number, caller.now)
    short = await promote(client, SILVER, number, [], justification="short")
    assert short.status_code == 422
    ok = await promote(client, SILVER, number, [])
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "in_prod"
    gate = (await client.get(f"{nb(SILVER)}/versions/{number}/promotion-gate")).json()
    first_promotion_shadow = next(c for c in gate["checks"] if c["name"] == "shadow")
    assert first_promotion_shadow["waived"] is True


async def test_the_deployer_and_a_non_admin_author_never_promote(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    number = await flow_to_test(client, session, caller, GOLD, deployer="admin2")
    caller.use("admin2")
    deployer = await promote(client, GOLD, number, [])
    assert (deployer.status_code, _reason(deployer)) == (403, "own_deployment")
    _change(repo, GOLD, "by an analyst")
    repo.git(
        "commit", "--amend", "-q", "--no-edit", "--reset-author", email="lmeier@privatbank.example"
    )
    [second] = registered(await sync(client), GOLD)
    await flow_to_test(client, session, caller, GOLD, number=second)
    caller.use("admin3")
    response = await promote(client, GOLD, second, [])
    assert (response.status_code, _reason(response)) == (403, "author_not_admin")


async def test_a_second_version_needs_a_reviewed_shadow(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    first = await flow_to_prod(client, session, caller, SILVER)
    _change(repo)
    caller.use("admin1")
    [second] = registered(await sync(client), SILVER)
    await flow_to_test(client, session, caller, SILVER, number=second)
    caller.use("admin2")
    none = await promote(client, SILVER, second, [])
    assert (none.status_code, _reason(none)) == (409, "shadow_insufficient")
    shadow = await flow_shadow(session, SILVER, second, first, caller.now)
    unreviewed = await promote(client, SILVER, second, [])
    assert (unreviewed.status_code, _reason(unreviewed)) == (409, "shadow_not_reviewed")
    ok = await promote(client, SILVER, second, [shadow])
    assert ok.status_code == 200, ok.text
    found = (await client.get(nb(SILVER))).json()
    assert found["prodVersion"] == second
    assert [v["status"] for v in found["versions"]] == ["retired", "in_prod"]


async def test_a_removed_scenario_is_refused_at_sync(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    await flow_to_prod(client, session, caller, SILVER)
    repo.remove(f"{DET}/scenarios/{SILVER}/medium-alert-stays-in-triage.yaml")
    repo.commit("drop a scenario")
    caller.use("admin1")
    answer = await sync(client)
    assert registered(answer, SILVER) == []
    assert (f"{DET}/{file_of(SILVER)}", "scenario_removed") in refusals(answer)


async def test_without_a_canary_no_promotion(
    app: FastAPI,
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    tmp_path: Path,
) -> None:
    empty = tmp_path / "no-canaries.yaml"
    empty.write_text("canaries: []\n")
    app.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=repo.path, canary_definitions=empty
    )
    number = await flow_to_test(client, session, caller, SILVER)
    caller.use("admin2")
    response = await promote(client, SILVER, number, [])
    assert (response.status_code, _reason(response)) == (409, "no_canary")


async def test_a_flow_kind_is_degraded_by_its_canary_only(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    number = await flow_to_prod(client, session, caller, SILVER)
    caller.use("pfrei")
    response = await client.post(
        f"{nb(SILVER)}/versions/{number}/mark-degraded", json={"reason": "wrong records"}
    )
    assert (response.status_code, _reason(response)) == (409, "wrong_resource")
    caller.use("lmeier")
    denied = await client.post(
        f"{nb(SILVER)}/versions/{number}/mark-degraded", json={"reason": "wrong records"}
    )
    assert (denied.status_code, _reason(denied)) == (403, "no_rule")


async def _degrade(session: AsyncSession, stem: str, number: int) -> None:
    """What a failing canary does (LIVE L10): the PROD version degraded, naming the run."""
    flow_id = await flow_id_of(session, stem)
    await session.execute(
        update(db.FlowVersion)
        .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == number)
        .values(
            status=FlowVersionStatus.DEGRADED,
            degraded_at=db.FlowVersion.promoted_at + timedelta(minutes=5),
            degraded_canary_run_id=uuid.uuid4(),
        )
    )
    await session.flush()


async def _two(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, restore: str
) -> tuple[int, int]:
    first = await flow_to_prod(client, session, caller, SILVER)
    _change(repo)
    caller.use("admin1")
    [second] = registered(await sync(client), SILVER)
    await flow_to_test(client, session, caller, SILVER, number=second)
    shadow = await flow_shadow(session, SILVER, second, first, caller.now)
    caller.use("admin2")
    response = await promote(client, SILVER, second, [shadow], restorePrevious=restore)
    assert response.status_code == 200, response.text
    return first, second


async def test_the_rollback_of_a_flow_kind(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    first, second = await _two(client, session, caller, repo, "allowed")
    body = {"fromVersion": second, "toVersion": first, "justification": JUSTIFICATION}
    caller.use("admin3")
    early = await client.post(f"{nb(SILVER)}/rollback", json=body)
    assert (early.status_code, _reason(early)) == (409, "not_degraded")
    await _degrade(session, SILVER, second)
    found = (await client.get(nb(SILVER))).json()
    assert found["rollbackVersion"] == first
    ok = await client.post(f"{nb(SILVER)}/rollback", json=body)
    assert ok.status_code == 200, ok.text
    assert ok.json()["prodVersion"] == first
    restored = (await client.get(nb(SILVER))).json()["versions"][0]
    assert restored["restoredBy"] == "admin3"


async def test_no_rollback_of_a_flow_kind_past_a_blocked_restore(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    first, second = await _two(client, session, caller, repo, "blocked")
    await _degrade(session, SILVER, second)
    caller.use("admin3")
    response = await client.post(
        f"{nb(SILVER)}/rollback",
        json={"fromVersion": second, "toVersion": first, "justification": JUSTIFICATION},
    )
    assert (response.status_code, _reason(response)) == (409, "restore_blocked")


async def test_a_moved_flow_continues_its_history(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """ND13: the Silver notebook of a source with a flow of ``flows/`` takes over its row;
    the next version is the notebook's, the history stays readable."""
    session.add(
        db.Flow(
            id="defender-xdr",
            name="Defender XDR",
            stage=FlowStage.NORMALISE,
            source_id="defender-xdr",
            description="",
            repository_path="flows/defender-xdr/",
            enabled=False,
        )
    )
    await session.flush()
    session.add(
        db.FlowVersion(
            flow_id="defender-xdr",
            version=1,
            commit_sha="a" * 40,
            branch="main",
            notebook_sha256="b" * 64,
            test_sha256="c" * 64,
            author_id="admin1",
            committed_at=caller.now - timedelta(days=9),
            status=FlowVersionStatus.DRAFT,
            environment=FlowEnvironment.NONE,
        )
    )
    await session.flush()
    answer = await sync(client)
    assert registered(answer, SILVER) == [2]
    flow = await session.get(db.Flow, "defender-xdr")
    assert flow is not None
    await session.refresh(flow)
    assert (flow.notebook_stem, flow.moved_from_path) == (SILVER, "flows/defender-xdr/")
    found = (await client.get(nb(SILVER))).json()
    assert found["legacyFlowId"] == "defender-xdr"
    history = found["versions"][0]
    assert (history["version"], history["movedFromPath"]) == (1, "flows/defender-xdr/flow.ipynb")
    assert found["versions"][1]["movedFromPath"] is None


async def test_one_flow_per_decision_point_and_per_source_slot(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.write_all(ueba_files())
    second = decide()
    repo.write(f"{UEBA}/decide/decide-second-risk.ipynb", notebook(second))
    repo.write(notebook_test(UEBA, "decide-second-risk"), b"# test\n")
    repo.commit("two decide notebooks for one point")
    response = await client.post("/notebooks/sync")
    assert (response.status_code, _reason(response)) == (409, "decision_flow_exists")
    repo.remove(f"{UEBA}/decide/decide-second-risk.ipynb")
    repo.remove(notebook_test(UEBA, "decide-second-risk"))
    repo.commit("one decide notebook")
    enrich: Json = {"kind": "enrich", "capability": "detection", "source": "defender-xdr"}
    for stem in ("enrich-first", "enrich-second"):
        repo.write(f"{DET}/{file_of(stem)}", notebook(enrich))
        repo.write(notebook_test(DET, stem), b"# test\n")
    repo.commit("two enrich notebooks for one source")
    taken = await client.post("/notebooks/sync")
    assert (taken.status_code, _reason(taken)) == (409, "source_flow_exists")


async def test_a_decide_notebook_needs_two_outcomes(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.write_all(ueba_files())
    repo.commit("ueba decide")
    [number] = registered(await sync(client), DECIDE, "ueba")
    await flow_to_test(client, session, caller, DECIDE, number=number, capability="ueba")
    caller.use("admin2")
    response = await promote(client, DECIDE, number, [], capability="ueba")
    assert (response.status_code, _reason(response)) == (409, "scenarios_missing")
    current = await detail(client, DECIDE, number, "ueba")
    assert current["status"] == "in_test"


async def test_a_broken_scenario_refuses_the_deploy(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    await sync(client)
    repo.write(f"{DET}/scenarios/{SILVER}/broken.yaml", b"name: [unclosed\n")
    repo.commit("a broken scenario")
    [number] = registered(await sync(client), SILVER)
    await mark_tested(session, SILVER, number, caller.now)
    response = await deploy(client, SILVER, number)
    assert (response.status_code, _reason(response)) == (409, "scenario_invalid")
