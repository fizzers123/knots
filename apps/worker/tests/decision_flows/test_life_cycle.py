"""SM-001 acceptance: the sample score flow (``flows/simple-sample-score``) runs through the
whole life cycle of a flow, with the API's own code for every person's step and the
worker's own code for every KNOTS step (ADR 0011, ADR 0015, ADR 0016):

1. sync registers the commit (stage ``score``, decision point ``sample_score``);
2. the unit test runs in the flow sandbox at 100 % coverage (``tested``);
3. a platform admin deploys it to TEST; the TEST pipeline runs it on the point's
   synthetic inputs, clean;
4. its two scenarios run in child processes against scratch databases and pass;
5. another admin promotes it (first promotion: shadow waived) and enables it;
6. a decision request is decided by the PROD version (``DecisionRef``), and the
   promotion canary passes (``decision_recorded``);
7. a customer change (the review threshold, a parameter) goes the same way, plus a
   shadow run against PROD that names the changed field (``verdict``), the four-eyes
   promotion with the reviewed shadow run, and its own canary.
"""

import uuid
from datetime import UTC, datetime

from pydantic import JsonValue, SecretStr
from sqlalchemy import select

from vibesoar_api.flows import service as api
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.content_tests import (
    CanaryRunStatus,
    CanaryStepName,
    CanaryStepStatus,
    CanaryTrigger,
    ScenarioRunCreate,
    ScenarioRunStatus,
    ShadowRunCreate,
    ShadowRunStatus,
)
from vibesoar_contracts.decisions import Decision, DecisionStatus, FallbackReason, Verdict
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.flows import (
    DecisionPoint,
    FlowDeploy,
    FlowPromote,
    FlowRunStatus,
    FlowStage,
    FlowToggle,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.canary.definitions import default_catalog
from vibesoar_worker.canary.injector import UnavailableInjector
from vibesoar_worker.canary.runner import CanaryRunner
from vibesoar_worker.flows import decisions, pipeline, scenarios
from vibesoar_worker.flows.runner import FlowRunner, RepositorySettings
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.scenarios import ScenarioSettings
from vibesoar_worker.flows.shadow import TAP

from .conftest import SAMPLE, Repo, Sessions, server_url

POINT = DecisionPoint.SAMPLE_SCORE


def admin(login: str) -> Principal:
    return Principal(
        user_id=login,
        display_name=login,
        roles=frozenset({Role.PLATFORM_ADMIN}),
        max_classification=Classification.CONFIDENTIAL,
    )


ADMIN1, ADMIN2 = admin("admin1"), admin("admin2")


def now() -> datetime:
    return datetime.now(UTC)


async def version_row(owner: Sessions, number: int) -> db.FlowVersion:
    async with owner() as session, session.begin():
        row = await session.get(db.FlowVersion, (SAMPLE, number), populate_existing=True)
        assert row is not None
        return row


async def through_test(
    sessions: Sessions,
    owner: Sessions,
    repo: Repo,
    runner: FlowRunner,
    settings: FlowApiSettings,
    number: int,
) -> db.FlowVersion:
    """Sync, unit test, deploy (admin1), TEST pipeline and both scenarios."""
    async with sessions() as session, session.begin():
        synced = await api.sync(session, ADMIN1, repo.repository(), settings, now())
    assert [r.version for r in synced.registered] == [number]
    report = await runner.test_and_store(SAMPLE, number)
    assert report is not None
    assert report.sufficient, report
    row = await version_row(owner, number)
    assert row.status is FlowVersionStatus.TESTED
    async with sessions() as session, session.begin():
        await api.deploy(
            session,
            ADMIN1,
            SAMPLE,
            number,
            FlowDeploy(commit_sha=row.commit_sha),
            repo.repository(),
            now(),
        )
    [outcome] = await pipeline.run_test_pipeline(runner, only=(SAMPLE, number))
    assert outcome.record.environment is RunEnvironment.TEST
    assert (outcome.record.status, outcome.record.rejected_count) == (FlowRunStatus.SUCCEEDED, 0)
    assert outcome.record.output_count == len(decisions.synthetic_items(POINT))
    async with sessions() as session, session.begin():
        started = await api.start_scenario_runs(
            session,
            ADMIN1,
            SAMPLE,
            number,
            ScenarioRunCreate(commit_sha=row.commit_sha),
            repo.repository(),
            settings,
            now(),
        )
    assert len(started) == 2
    results = await scenarios.execute_runs(
        owner,
        RepositorySettings(repository=repo.path),
        [uuid.UUID(r.id) for r in started],
        settings=ScenarioSettings(server_url=SecretStr(server_url()), timeout_seconds=240),
    )
    assert [r.status for r in results] == [ScenarioRunStatus.PASSED] * 2, results
    return row


async def promote(
    sessions: Sessions,
    repo: Repo,
    settings: FlowApiSettings,
    row: db.FlowVersion,
    reviewed: list[str],
) -> None:
    async with sessions() as session, session.begin():
        promoted = await api.promote(
            session,
            ADMIN2,
            SAMPLE,
            row.version,
            FlowPromote(
                commit_sha=row.commit_sha,
                notebook_sha256=row.notebook_sha256,
                test_sha256=row.test_sha256,
                note="Reviewed the diff, the test, the scenarios and the shadow runs",
                reviewed_shadow_run_ids=reviewed,
            ),
            repo.repository(),
            now(),
            settings,
        )
    assert promoted.status is FlowVersionStatus.IN_PROD


async def canary(sessions: Sessions, runner: decisions.DecisionRunner, version: int) -> None:
    definition = default_catalog().for_flow(SAMPLE)
    assert definition is not None

    async def pump() -> None:
        await runner.decide_pending(POINT)

    canaries = CanaryRunner(sessions, UnavailableInjector("decision canaries inject nothing"))
    run = await canaries.run(
        definition, CanaryTrigger.PROMOTION, version=version, pump=pump, poll_seconds=0
    )
    assert run.status is CanaryRunStatus.PASSED, run.steps
    steps = {s.name: s.status for s in run.steps}
    assert steps[CanaryStepName.DECISION_RECORDED] is CanaryStepStatus.PASSED
    assert steps[CanaryStepName.SIGNAL_STORED] is CanaryStepStatus.SKIPPED
    assert run.ticket_id is None


async def decide(
    sessions: Sessions,
    runner: decisions.DecisionRunner,
    subject: str,
    context: dict[str, JsonValue],
) -> Decision:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        await decisions.request(session, POINT, subject, context, now=now())
    await runner.decide_pending(POINT)
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        found = await decisions.latest(session, POINT, subject)
    assert found is not None
    return found


async def test_the_sample_score_flow_goes_through_the_whole_life_cycle(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    """The life cycle in order:

    1. before any flow the KNOTS default decides (S4), and says so;
    2. version 1: sync, test, TEST, scenarios, promotion by another admin, enable, canary;
    3. version 2, a customer change: the review threshold drops from 60 to 50;
    4. the shadow run, started by the second admin, is fed by PROD's own decisions: PROD
       v1 decides, the candidate only compares and stores nothing;
    5. version 2 is promoted and version 1 retires.
    """
    settings = FlowApiSettings(repository=repo.path, shadow_batches=1)
    flows = FlowRunner(sessions, repo.repository(), SandboxSettings())
    runner = decisions.DecisionRunner(flows)

    fallback = await decide(sessions, runner, "user:sample-early", {"failedSignIns": 2})
    assert (fallback.status, fallback.fallback_reason) == (
        DecisionStatus.FALLBACK,
        FallbackReason.NO_FLOW,
    )
    assert fallback.score is not None
    assert fallback.decided_by is None

    repo.copy_flow()
    repo.commit("KNOTS Simple sample score")
    v1 = await through_test(sessions, owner, repo, flows, settings, 1)
    async with owner() as session, session.begin():
        flow = await session.get(db.Flow, SAMPLE)
        assert flow is not None
        assert (flow.stage, flow.decision_point, flow.source_id) == (FlowStage.SCORE, POINT, None)
    await promote(sessions, repo, settings, v1, [])
    async with sessions() as session, session.begin():
        await api.toggle(
            session,
            ADMIN2,
            SAMPLE,
            FlowToggle(reason="KNOTS Simple sample score goes live"),
            enabled=True,
            now=now(),
            settings=settings,
        )
    decided = await decide(
        sessions, runner, "user:sample-admin", {"failedSignIns": 6, "newCountries": 2}
    )
    assert decided.status is DecisionStatus.DECIDED
    assert decided.decided_by is not None
    assert (decided.decided_by.flow_id, decided.decided_by.version) == (SAMPLE, 1)
    assert decided.decided_by.commit_sha == v1.commit_sha
    await canary(sessions, runner, 1)

    notebook = repo.path / "flows" / SAMPLE / "flow.ipynb"
    changed = notebook.read_text().replace("review_threshold = 60", "review_threshold = 50")
    assert changed != notebook.read_text()
    notebook.write_text(changed)
    repo.commit("Review from 50 points")
    v2 = await through_test(sessions, owner, repo, flows, settings, 2)

    async with sessions() as session, session.begin():
        shadow = await api.start_shadow_run(
            session,
            ADMIN2,
            SAMPLE,
            2,
            ShadowRunCreate(commit_sha=v2.commit_sha, batches=1),
            now(),
        )
    TAP.refreshed_at = None
    border = await decide(
        sessions, runner, "user:sample-border", {"failedSignIns": 3, "newCountries": 2}
    )
    await TAP.drain()
    assert border.score is not None
    assert border.score.score == 52
    assert border.score.verdict is Verdict.LOW_RISK
    async with owner() as session, session.begin():
        row = await session.get(db.ShadowRun, uuid.UUID(shadow.id), populate_existing=True)
        assert row is not None
        assert row.status is ShadowRunStatus.COMPLETED, row.error_summary
        assert row.changed >= 1
        assert [f["field"] for f in row.changed_fields] == ["verdict"]
        versions_that_decided = set(await session.scalars(select(db.Decision.flow_version)))
        assert versions_that_decided <= {None, 1}

    await promote(sessions, repo, settings, v2, [shadow.id])
    assert (await version_row(owner, 1)).status is FlowVersionStatus.RETIRED
    await canary(sessions, runner, 2)
    again = await decide(
        sessions, runner, "user:sample-border-2", {"failedSignIns": 3, "newCountries": 2}
    )
    assert again.decided_by is not None
    assert again.decided_by.version == 2
    assert again.score is not None
    assert again.score.verdict is Verdict.REVIEW
