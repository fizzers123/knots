"""Scenario runs, shadow runs and the promotion gate over HTTP (LV-012, ADR 0015 L7, L8)."""

import uuid
from datetime import timedelta

import httpx
import pytest
from knots.notebook import sha256
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.common import Page
from vibesoar_contracts.content_tests import (
    FlowScenario,
    PromotionGate,
    ScenarioEnvironment,
    ScenarioRun,
    ScenarioRunStatus,
    ShadowRun,
    ShadowRunStatus,
)
from vibesoar_db.models import Flow as FlowRow
from vibesoar_db.models import FlowVersion as FlowVersionRow
from vibesoar_db.models import ScenarioRun as ScenarioRunRow

from .conftest import NOW, ROOT, Caller, Repo, assert_one_record_each, outbox_count, outbox_since
from .test_flows import (
    XDR,
    clean_run,
    deploy,
    flow,
    mark_tested,
    promote_body,
    shadow_reviewed,
    sync,
)

SCENARIOS = sorted(p.stem for p in (ROOT / "flows" / XDR / "scenarios").glob("*.yaml"))
STEALER = "credential-stealer"


@pytest.fixture
def xdr(repo: Repo) -> str:
    repo.copy_flow(XDR)
    return repo.commit("Defender XDR flow with scenarios")


async def in_test(client: httpx.AsyncClient, session: AsyncSession, number: int = 1) -> str:
    """Sync, test, deploy (as admin1) and give the version a clean TEST run."""
    await sync(client)
    await mark_tested(session, XDR, number)
    version = (await flow(client)).versions[number - 1]
    assert (await deploy(client, version, number)).status_code == 200
    await clean_run(session, number, scenarios=False)
    return version.commit_sha


async def queued_jobs(session: AsyncSession, task: str) -> int:
    count = await session.scalar(
        text("SELECT count(*) FROM procrastinate_jobs WHERE task_name = :t"), {"t": task}
    )
    return int(count or 0)


async def scenario_run(
    session: AsyncSession,
    scenario_id: str,
    status: ScenarioRunStatus,
    *,
    minutes: int,
    version: int = 1,
    environment: ScenarioEnvironment = ScenarioEnvironment.TEST,
) -> None:
    """A finished TEST run of the scenario as the worker stores it."""
    commit = await session.scalar(
        select(FlowVersionRow.commit_sha).where(FlowVersionRow.version == version)
    )
    assert commit is not None
    failures = (
        [{"expectationId": "xdr-alert", "reason": "mismatch", "fields": ["entityRefs"]}]
        if status is ScenarioRunStatus.FAILED
        else []
    )
    raw = (ROOT / "flows" / XDR / "scenarios" / f"{scenario_id}.yaml").read_bytes()
    session.add(
        ScenarioRunRow(
            id=uuid.uuid4(),
            flow_id=XDR,
            version=version,
            commit_sha=commit,
            scenario_id=scenario_id,
            scenario_sha256=sha256(raw),
            environment=environment,
            status=status,
            started_at=NOW - timedelta(minutes=minutes),
            ended_at=NOW - timedelta(minutes=minutes - 1),
            failures=failures,
            error_summary="Timeout" if status is ScenarioRunStatus.ERROR else None,
        )
    )
    await session.flush()


async def gate(client: httpx.AsyncClient, number: int = 1) -> PromotionGate:
    response = await client.get(f"/flows/{XDR}/versions/{number}/promotion-gate")
    assert response.status_code == 200, response.text
    return PromotionGate.model_validate(response.json())


async def test_scenarios_come_from_the_versions_commit(
    client: httpx.AsyncClient, caller: Caller, repo: Repo, xdr: str
) -> None:
    """A later commit with a broken scenario does not change version 1, and its own version is
    refused."""
    await sync(client)
    response = await client.get(f"/flows/{XDR}/versions/1/scenarios")
    assert response.status_code == 200, response.text
    found = [FlowScenario.model_validate(s) for s in response.json()]
    assert [s.id for s in found] == SCENARIOS
    stealer = next(s for s in found if s.id == STEALER)
    raw = (ROOT / "flows" / XDR / "scenarios" / f"{STEALER}.yaml").read_bytes()
    assert (stealer.path, stealer.sha256, stealer.flow_id) == (
        f"flows/{XDR}/scenarios/{STEALER}.yaml",
        sha256(raw),
        XDR,
    )
    repo.write(XDR, "scenarios/broken.yaml", b"name: [unclosed\n")
    repo.write(
        XDR, "test_flow.py", (repo.path / "flows" / XDR / "test_flow.py").read_bytes() + b"\n"
    )
    repo.commit("Broken scenario")
    await sync(client)
    assert (await client.get(f"/flows/{XDR}/versions/1/scenarios")).status_code == 200
    broken = await client.get(f"/flows/{XDR}/versions/2/scenarios")
    assert broken.status_code == 409
    assert broken.json()["details"]["reason"] == "scenario_invalid"
    caller.use("lmeier")
    assert (await client.get(f"/flows/{XDR}/versions/1/scenarios")).status_code == 403


async def test_an_expectation_may_name_only_its_own_input(
    client: httpx.AsyncClient, repo: Repo, xdr: str
) -> None:
    source = (ROOT / "flows" / XDR / "scenarios" / f"{STEALER}.yaml").read_text()
    repo.write(
        XDR,
        f"scenarios/{STEALER}.yaml",
        source.replace("ip:203.0.113.47]", "ip:203.0.113.47, user:someone-from-prod]").encode(),
    )
    repo.write(
        XDR, "test_flow.py", (repo.path / "flows" / XDR / "test_flow.py").read_bytes() + b"\n"
    )
    repo.commit("Expectation from outside the input")
    await sync(client)
    response = await client.get(f"/flows/{XDR}/versions/2/scenarios")
    assert response.status_code == 409
    assert "outside its input" in response.json()["message"]
    assert "someone-from-prod" not in response.text


async def test_starting_scenario_runs_records_them_audits_once_and_queues_the_worker(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, xdr: str
) -> None:
    commit = await in_test(client, session)
    caller.use("admin2")
    before = await outbox_count(session)
    stale = await client.post(
        f"/flows/{XDR}/versions/1/scenario-runs", json={"commitSha": "a" * 40}
    )
    assert (stale.status_code, stale.json()["details"]["reason"]) == (409, "stale_commit")
    unknown = await client.post(
        f"/flows/{XDR}/versions/1/scenario-runs",
        json={"commitSha": commit, "scenarioIds": ["no-such-scenario"]},
    )
    assert unknown.status_code == 422
    response = await client.post(
        f"/flows/{XDR}/versions/1/scenario-runs", json={"commitSha": commit}
    )
    assert response.status_code == 202, response.text
    runs = [ScenarioRun.model_validate(r) for r in response.json()]
    assert sorted(r.scenario_id for r in runs) == SCENARIOS
    assert {(r.status, r.environment, r.commit_sha, r.started_by) for r in runs} == {
        (ScenarioRunStatus.RUNNING, ScenarioEnvironment.TEST, commit, "admin2")
    }
    assert await queued_jobs(session, "vibesoar.flows.run_scenarios") == 1
    again = await client.post(f"/flows/{XDR}/versions/1/scenario-runs", json={"commitSha": commit})
    assert (again.status_code, again.json()["details"]["reason"]) == (409, "scenario_runs_running")
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == ["flow.scenario_runs_started"]
    named = events[0].payload["scenarioIds"]
    assert isinstance(named, list)
    assert sorted(str(n) for n in named) == SCENARIOS
    await assert_one_record_each(session, events)

    page = await client.get(f"/flows/{XDR}/versions/1/scenario-runs", params={"limit": 1})
    first = Page[ScenarioRun].model_validate(page.json())
    assert len(first.items) == 1
    assert first.next_cursor is not None
    rest = await client.get(
        f"/flows/{XDR}/versions/1/scenario-runs", params={"cursor": first.next_cursor}
    )
    assert len(Page[ScenarioRun].model_validate(rest.json()).items) == len(SCENARIOS) - 1
    for name in ("lmeier", "pfrei", "aweber"):
        caller.use(name)
        denied = await client.post(
            f"/flows/{XDR}/versions/1/scenario-runs", json={"commitSha": commit}
        )
        assert denied.status_code == 403, name


async def test_a_failed_scenario_refuses_promotion_and_the_refusal_names_it(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, xdr: str
) -> None:
    """The acceptance criterion: a broken defender-xdr version fails its scenario (the
    worker stores ``xdr-alert: mismatch [entityRefs]``) and cannot be promoted.

    The shadow check is waived at the first promotion: nothing is in PROD to shadow. Of two runs
    of a scenario the later one wins. Fixed and run again on TEST, the last run passes and the
    promotion goes through."""
    await in_test(client, session)
    caller.use("admin2")
    preview = await gate(client)
    scenarios = preview.checks[2]
    assert (scenarios.name.value, scenarios.refusal and scenarios.refusal.value) == (
        "scenarios",
        "scenarios_missing",
    )
    assert scenarios.scenario_ids_missing == SCENARIOS
    assert preview.checks[3].waived

    version = (await flow(client)).versions[0]
    others = [s for s in SCENARIOS if s != STEALER]
    for name in others:
        await scenario_run(session, name, ScenarioRunStatus.PASSED, minutes=5)
    await scenario_run(session, STEALER, ScenarioRunStatus.PASSED, minutes=10)
    await scenario_run(session, STEALER, ScenarioRunStatus.FAILED, minutes=5)
    response = await client.post(
        f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(version)
    )
    assert response.status_code == 409, response.text
    body = response.json()
    assert body["details"]["reason"] == "scenarios_failed"
    assert STEALER in body["message"]
    refused = PromotionGate.model_validate(body["details"]["gate"])
    assert not refused.allowed
    assert refused.checks[2].scenario_ids_failed == [STEALER]
    assert refused.checks[2].scenario_ids_passed == others
    assert (await flow(client)).prod_version is None

    await scenario_run(session, STEALER, ScenarioRunStatus.PASSED, minutes=2)
    assert (await gate(client)).allowed
    promoted = await client.post(
        f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(version)
    )
    assert promoted.status_code == 200, promoted.text


async def test_an_errored_scenario_or_a_ci_run_does_not_count(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, xdr: str
) -> None:
    """An errored run fails the scenario, and a later passing run in CI does not count for the
    gate: only TEST runs do."""
    await in_test(client, session)
    for name in SCENARIOS:
        await scenario_run(session, name, ScenarioRunStatus.PASSED, minutes=5)
    await scenario_run(session, STEALER, ScenarioRunStatus.ERROR, minutes=3)
    caller.use("admin2")
    assert (await gate(client)).checks[2].scenario_ids_failed == [STEALER]
    await scenario_run(
        session, STEALER, ScenarioRunStatus.PASSED, minutes=1, environment=ScenarioEnvironment.CI
    )
    assert (await gate(client)).checks[2].scenario_ids_failed == [STEALER]


async def second_in_test(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    *,
    first_in_test: bool = False,
) -> str:
    """Version 1 in PROD (enabled), version 2 deployed to TEST with passing scenarios.
    ``first_in_test``: version 1 is already in TEST."""
    if not first_in_test:
        await in_test(client, session)
    for name in SCENARIOS:
        await scenario_run(session, name, ScenarioRunStatus.PASSED, minutes=5)
    caller.use("admin2")
    first = (await flow(client)).versions[0]
    assert (
        await client.post(f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(first))
    ).status_code == 200
    assert (
        await client.post(f"/flows/{XDR}/enable", json={"reason": "go live"})
    ).status_code == 200
    caller.use("admin1")
    repo.write(
        XDR, "test_flow.py", (repo.path / "flows" / XDR / "test_flow.py").read_bytes() + b"\n"
    )
    repo.commit("Second version")
    await sync(client)
    await mark_tested(session, XDR, 2)
    second = (await flow(client)).versions[1]
    assert (await deploy(client, second, 2)).status_code == 200
    await clean_run(session, 2)
    return second.commit_sha


async def test_shadow_runs_start_only_for_a_version_in_test_against_prod(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    """The version in PROD is not a candidate, and a disabled flow has no PROD batches."""
    commit = await in_test(client, session)
    caller.use("admin2")
    first = await client.post(f"/flows/{XDR}/versions/1/shadow-runs", json={"commitSha": commit})
    assert (first.status_code, first.json()["details"]["reason"]) == (409, "no_prod_version")

    candidate = await second_in_test(client, session, caller, repo, first_in_test=True)
    caller.use("admin3")
    before = await outbox_count(session)
    response = await client.post(
        f"/flows/{XDR}/versions/2/shadow-runs", json={"commitSha": candidate, "batches": 4}
    )
    assert response.status_code == 202, response.text
    shadow = ShadowRun.model_validate(response.json())
    assert (shadow.candidate_version, shadow.prod_version, shadow.batches_planned) == (2, 1, 4)
    assert (shadow.status, shadow.batches, shadow.started_by) == (
        ShadowRunStatus.RUNNING,
        0,
        "admin3",
    )
    again = await client.post(f"/flows/{XDR}/versions/2/shadow-runs", json={"commitSha": candidate})
    assert again.json()["details"]["reason"] == "shadow_run_running"
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == ["flow.shadow_run_started"]
    await assert_one_record_each(session, events)
    listed = await client.get(f"/flows/{XDR}/versions/2/shadow-runs")
    assert [r.id for r in Page[ShadowRun].model_validate(listed.json()).items] == [shadow.id]
    in_prod = await client.post(f"/flows/{XDR}/versions/1/shadow-runs", json={"commitSha": commit})
    assert in_prod.json()["details"]["reason"] == "not_in_test"
    await session.execute(update(FlowRow).values(enabled=False))
    await session.execute(
        text("UPDATE shadow_runs SET status = 'failed', error_summary = 'x', ended_at = now()")
    )
    disabled = await client.post(
        f"/flows/{XDR}/versions/2/shadow-runs", json={"commitSha": candidate}
    )
    assert disabled.json()["details"]["reason"] == "flow_disabled"
    caller.use("pfrei")
    assert (
        await client.post(f"/flows/{XDR}/versions/2/shadow-runs", json={"commitSha": candidate})
    ).status_code == 403


async def test_promotion_needs_reviewed_shadow_batches_against_prod(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    await second_in_test(client, session, caller, repo)
    second = (await flow(client)).versions[1]
    caller.use("admin3")
    refused = await client.post(f"/flows/{XDR}/versions/2/promote-prod", json=promote_body(second))
    assert refused.json()["details"]["reason"] == "shadow_insufficient"
    shadow = await shadow_reviewed(session, 2, 1)
    preview = await gate(client, 2)
    assert (preview.allowed, preview.checks[3].shadow_batches) == (True, 3)
    unreviewed = await client.post(
        f"/flows/{XDR}/versions/2/promote-prod", json=promote_body(second)
    )
    assert unreviewed.json()["details"]["reason"] == "shadow_not_reviewed"
    before = await outbox_count(session)
    promoted = await client.post(
        f"/flows/{XDR}/versions/2/promote-prod", json=promote_body(second, shadow=(shadow,))
    )
    assert promoted.status_code == 200, promoted.text
    [event] = await outbox_since(session, before)
    assert event.payload["reviewedShadowRunIds"] == [shadow]
    found = await flow(client)
    assert (found.prod_version, found.versions[0].status.value) == (2, "retired")


async def test_a_degraded_version_still_counts_as_the_one_in_prod(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    """The shadow check compares with the degraded version PROD still runs. Nothing that ran in
    PROD before was retired, so there is no rollback version. A fix promoted over the degraded
    version replaces it: one version in PROD."""
    await second_in_test(client, session, caller, repo)
    await session.execute(
        text(
            "UPDATE flow_versions SET status = 'degraded', degraded_at = now(), "
            "degraded_canary_run_id = gen_random_uuid() WHERE version = 1"
        )
    )
    found = await flow(client)
    assert found.prod_version == 1
    caller.use("admin3")
    assert (await gate(client, 2)).checks[3].refusal is not None
    disabled = await client.post(f"/flows/{XDR}/disable", json={"reason": "check"})
    assert disabled.status_code == 200
    enabled = await client.post(f"/flows/{XDR}/enable", json={"reason": "check"})
    assert enabled.status_code == 200, enabled.text
    rows = await session.scalar(select(func.count()).select_from(ScenarioRunRow))
    assert rows == 2 * len(SCENARIOS)
    listed = await client.get("/flows")
    assert listed.status_code == 200, listed.text
    degraded = found.versions[0]
    assert (degraded.status.value, degraded.degraded_at is not None) == ("degraded", True)
    assert found.rollback_version is None

    shadow = await shadow_reviewed(session, 2, 1)
    second = found.versions[1]
    promoted = await client.post(
        f"/flows/{XDR}/versions/2/promote-prod", json=promote_body(second, shadow=(shadow,))
    )
    assert promoted.status_code == 200, promoted.text
    after = await flow(client)
    assert (after.prod_version, after.rollback_version) == (2, None)
    retired = after.versions[0]
    assert (retired.status.value, retired.degraded_at is not None) == ("retired", True)
