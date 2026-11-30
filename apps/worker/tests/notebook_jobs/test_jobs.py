"""NB-016 acceptance: the jobs fill the run rows the API created, from the notebook's
folder at the version's commit (hashes checked), and write nothing else to the database
(a test counts the rows of every table before and after)."""

import json
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Final

import procrastinate
import pytest
from knots.repository import LocalGitRepository
from procrastinate.testing import InMemoryConnector
from sqlalchemy import delete, select

from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.connector_content import (
    ConnectorRunStatus,
    ConnectorTestEnvironment,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.content_tests import ScenarioEnvironment, ScenarioRunStatus
from vibesoar_contracts.enums import Capability, Role
from vibesoar_contracts.flows import (
    DecisionPoint,
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_db import models as db
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.notebooks import jobs, requests
from vibesoar_worker.notebooks.folder import NotebookUnderTest
from vibesoar_worker.notebooks.jobs import JobContext

from .conftest import (
    AUTHOR,
    DECIDE,
    FAST,
    INTAKE,
    INTAKE_CODE,
    INTAKE_TEST,
    REQUESTS,
    Folder,
    Repo,
    Sessions,
    decide_folder,
    detection,
    table_counts,
)

NOW: Final = datetime(2026, 11, 6, 9, 0, tzinfo=UTC)
FLOW_ID: Final = "ueba-decide-sample-score"
RUN_TABLES: Final = frozenset(
    {"connector_test_runs", "connector_scenario_runs", "scenario_runs", "flow_runs"}
)


def context(sessions: Sessions, repo: Repo, server: str | None = None) -> JobContext:
    return JobContext(
        sessions,
        LocalGitRepository(repo.path),
        sandbox=SandboxSettings(),
        connector=FAST,
        scenario_server=server,
        now=lambda: NOW,
    )


async def add_users(owner: Sessions) -> None:
    async with owner() as session, session.begin():
        for login in (AUTHOR, "admin2"):
            if await session.get(db.User, login) is None:
                session.add(
                    db.User(id=login, display_name=login, roles=[Role.PLATFORM_ADMIN.value])
                )


async def add_connector_version(
    owner: Sessions, notebook: NotebookUnderTest, commit: str
) -> db.ConnectorVersion:
    """The version row of a notebook as the API registers it (ND13): the notebook's chain
    ``<capability>--<stem>`` (NB-015's storage), its commit, the notebook file's hash and its
    compiled definition."""
    compilation = notebook.compilation.compilation
    assert compilation is not None
    capability, _, stem = notebook.notebook_id.partition("/")
    storage = f"{capability}--{stem}"
    async with owner() as session, session.begin():
        number = 1 + len(
            list(
                await session.scalars(
                    select(db.ConnectorVersion.id).where(
                        db.ConnectorVersion.connector_id == storage
                    )
                )
            )
        )
        row = db.ConnectorVersion(
            id=uuid.uuid4(),
            connector_id=storage,
            version=number,
            origin=ConnectorVersionOrigin.COMMIT,
            commit_sha=commit,
            content_sha256=notebook.sha256,
            compiled=json.loads(compilation.canonical_json),
            compiled_sha256=compilation.sha256,
            script_hashes=[],
            schema_version=1,
            reads_changed=False,
            actions_changed=False,
            owner_approval_required=False,
            status=ConnectorVersionStatus.VALIDATED,
            author_id=AUTHOR,
            contributor_ids=[],
            committed_at=NOW,
            synced_at=NOW,
        )
        session.add(row)
    return row


async def add_test_run(owner: Sessions, row: db.ConnectorVersion) -> uuid.UUID:
    run_id = uuid.uuid4()
    async with owner() as session, session.begin():
        session.add(
            db.ConnectorTestRun(
                id=run_id,
                version_id=row.id,
                environment=ConnectorTestEnvironment.TEST,
                status=ConnectorRunStatus.RUNNING,
                compiled_sha256=row.compiled_sha256 or "",
                requested_by=AUTHOR,
                guardrail_failures=0,
                tests_total=0,
                tests_passed=0,
                tests_failed=0,
                failed_test_ids=[],
                started_at=NOW,
            )
        )
    return run_id


async def add_check_runs(
    owner: Sessions, row: db.ConnectorVersion, notebook: NotebookUnderTest
) -> list[uuid.UUID]:
    ids: list[uuid.UUID] = []
    async with owner() as session, session.begin():
        for planned in requests.check_jobs(notebook):
            ids.append(uuid.uuid4())
            session.add(
                db.ConnectorScenarioRun(
                    id=ids[-1],
                    version_id=row.id,
                    commit_sha=row.commit_sha or "",
                    check=planned.check,
                    scenario_id=planned.scenario_id,
                    scenario_sha256=planned.scenario_sha256,
                    request_names=planned.request_names,
                    action_ids=planned.action_ids,
                    status=ConnectorRunStatus.RUNNING,
                    failures=[],
                    requested_by=AUTHOR,
                    started_at=NOW,
                )
            )
    return ids


async def test_the_jobs_of_a_requests_notebook_fill_their_runs_and_nothing_else(
    owner: Sessions, sessions: Sessions, repo: Repo, folder: Folder
) -> None:
    """A second job for finished runs does nothing."""
    notebook = detection(folder).under_test(REQUESTS)
    commit = repo.commit(folder)
    row = await add_connector_version(owner, notebook, commit)
    test_run = await add_test_run(owner, row)
    check_runs = await add_check_runs(owner, row, notebook)
    assert len(check_runs) >= 2
    before = await table_counts(owner)
    ctx = context(sessions, repo)
    tested = await jobs.execute_test_runs(ctx, notebook.notebook_id, [test_run])
    statuses = await jobs.execute_scenario_runs(ctx, notebook.notebook_id, check_runs)
    assert await table_counts(owner) == before
    assert [(t.status, t.failed_test_ids, t.coverage_percent) for t in tested] == [
        (ConnectorRunStatus.PASSED, (), 100.0)
    ]
    assert statuses == [ConnectorRunStatus.PASSED] * len(check_runs)
    async with owner() as session:
        run = await session.get(db.ConnectorTestRun, test_run)
        version = await session.get(db.ConnectorVersion, row.id)
        found = list(
            await session.scalars(
                select(db.ConnectorScenarioRun).where(db.ConnectorScenarioRun.id.in_(check_runs))
            )
        )
    assert run is not None
    assert version is not None
    assert (run.status, run.tests_failed, run.script_coverage_percent) == (
        ConnectorRunStatus.PASSED,
        0,
        100.0,
    )
    assert run.tests_total > 1
    assert run.finished_at == NOW
    assert version.status is ConnectorVersionStatus.VALIDATED
    assert {r.status for r in found} == {ConnectorRunStatus.PASSED}
    assert await jobs.execute_test_runs(ctx, notebook.notebook_id, [test_run]) == []


async def test_a_notebook_below_full_coverage_fails_its_test_run_by_name(
    owner: Sessions, sessions: Sessions, repo: Repo, folder: Folder
) -> None:
    metas = folder.source("defender-xdr")
    folder.notebook(INTAKE, metas[INTAKE], INTAKE_CODE, INTAKE_TEST)
    notebook = folder.under_test(INTAKE)
    row = await add_connector_version(owner, notebook, repo.commit(folder))
    test_run = await add_test_run(owner, row)
    [outcome] = await jobs.execute_test_runs(
        context(sessions, repo), notebook.notebook_id, [test_run]
    )
    assert outcome.status is ConnectorRunStatus.FAILED
    assert outcome.failed_test_ids == ("unit_test:coverage",)
    assert outcome.coverage_percent is not None
    assert outcome.coverage_percent < 100.0


async def test_files_that_do_not_hash_as_registered_are_an_error(
    owner: Sessions, sessions: Sessions, repo: Repo, folder: Folder
) -> None:
    notebook = detection(folder).under_test(REQUESTS)
    commit = repo.commit(folder)
    row = await add_connector_version(owner, notebook, commit)
    test_run = await add_test_run(owner, row)
    other = folder.under_test(INTAKE)
    [outcome] = await jobs.execute_test_runs(context(sessions, repo), other.notebook_id, [test_run])
    assert (outcome.status, outcome.failed_test_ids) == (
        ConnectorRunStatus.ERROR,
        ("error:hash_mismatch",),
    )


async def add_flow_version(owner: Sessions, notebook: NotebookUnderTest, commit: str) -> None:
    await add_users(owner)
    async with owner() as session, session.begin():
        session.add(
            db.Flow(
                id=FLOW_ID,
                name="KNOTS Simple sample score",
                stage=FlowStage.SCORE,
                decision_point=DecisionPoint.SAMPLE_SCORE,
                repository_path=f"capabilities/ueba/{file_of(DECIDE)}",
                enabled=False,
                capability_id=Capability.UEBA,
                notebook_kind=NotebookKind.DECIDE,
                notebook_stem=DECIDE,
            )
        )
        await session.flush()
        session.add(
            db.FlowVersion(
                flow_id=FLOW_ID,
                version=1,
                commit_sha=commit,
                branch="main",
                notebook_sha256=notebook.sha256,
                test_sha256=notebook.test_sha256 or "",
                author_id=AUTHOR,
                committed_at=NOW,
                status=FlowVersionStatus.DRAFT,
                created_at=NOW,
            )
        )


async def add_scenario_runs(
    owner: Sessions, notebook: NotebookUnderTest, commit: str
) -> list[uuid.UUID]:
    from vibesoar_worker.notebooks.flowkinds import flow_scenarios

    ids: list[uuid.UUID] = []
    async with owner() as session, session.begin():
        for loaded in flow_scenarios(notebook, FLOW_ID):
            ids.append(uuid.uuid4())
            session.add(
                db.ScenarioRun(
                    id=ids[-1],
                    flow_id=FLOW_ID,
                    version=1,
                    commit_sha=commit,
                    scenario_id=loaded.scenario.id,
                    scenario_sha256=loaded.scenario.sha256,
                    environment=ScenarioEnvironment.TEST,
                    status=ScenarioRunStatus.RUNNING,
                    started_at=NOW,
                    failures=[],
                )
            )
    return ids


async def deploy_to_test(owner: Sessions) -> None:
    """What the API does once the report is sufficient: tested, then deployed to TEST."""
    async with owner() as session, session.begin():
        row = await session.get(db.FlowVersion, (FLOW_ID, 1))
        assert row is not None
        row.status = FlowVersionStatus.TESTED
        await session.flush()
        row.status, row.environment = FlowVersionStatus.IN_TEST, FlowEnvironment.TEST
        row.deployed_by, row.deployed_at = "admin2", NOW


@pytest.mark.parametrize("in_child", [True, False])
async def test_the_jobs_of_a_decide_notebook_fill_their_runs_and_nothing_else(
    owner: Sessions,
    sessions: Sessions,
    repo: Repo,
    folder: Folder,
    server_url: str,
    tmp_path: Path,
    in_child: bool,
) -> None:
    notebook = decide_folder(folder).under_test(DECIDE)
    commit = repo.commit(folder)
    async with owner() as session, session.begin():
        for model in (db.ScenarioRun, db.FlowRun, db.FlowVersion, db.Flow):
            await session.execute(delete(model))
    await add_flow_version(owner, notebook, commit)
    scenario_runs = await add_scenario_runs(owner, notebook, commit)
    assert len(scenario_runs) == 2
    ctx = context(sessions, repo, server_url)
    ctx.flow_child = in_child
    before = await table_counts(owner)

    report = await jobs.unit_test_flow_version(ctx, notebook.notebook_id, 1)
    assert report is not None
    assert report.sufficient, report
    statuses = await jobs.execute_scenario_runs(ctx, notebook.notebook_id, scenario_runs)
    assert statuses == [ScenarioRunStatus.PASSED, ScenarioRunStatus.PASSED]
    assert await table_counts(owner) == before

    await deploy_to_test(owner)
    status = await jobs.run_flow_test_pipeline(ctx, notebook.notebook_id, 1)
    assert status is FlowRunStatus.SUCCEEDED
    after = await table_counts(owner)
    changed = {t for t in after if after[t] != before[t]}
    assert changed == {"flow_runs"}
    assert after["flow_runs"] == before["flow_runs"] + 1
    async with owner() as session:
        version = await session.get(db.FlowVersion, (FLOW_ID, 1))
        run = await session.scalar(select(db.FlowRun))
    assert version is not None
    assert run is not None
    assert (version.test_passed, version.coverage_percent) == (True, Decimal("100.00"))
    assert run.environment is RunEnvironment.TEST
    assert changed <= RUN_TABLES


def test_the_four_tasks_register_once_on_the_notebooks_queue() -> None:
    app = procrastinate.App(connector=InMemoryConnector())
    jobs.register_tasks(app)
    jobs.register_tasks(app)
    names = {
        jobs.TESTS_TASK,
        jobs.SCENARIOS_TASK,
        jobs.TEST_VERSION_TASK,
        jobs.PIPELINE_TASK,
    }
    assert names <= set(app.tasks)
    assert {app.tasks[n].queue for n in names} == {"notebooks"}


async def test_a_job_with_invalid_arguments_runs_nothing() -> None:
    await jobs.run_tests_task("detection/../bronze-x", [str(uuid.uuid4())])
    await jobs.run_scenarios_task("detection/bronze-defender-xdr", ["not-a-uuid"])
    await jobs.test_version_task("detection/gold", 0)
    await jobs.run_test_pipeline_task("nowhere/gold", 1)
