"""CN-022: the ``run_tests`` and ``run_scenarios`` jobs fill CN-020's ``running`` rows, write
the ``replay`` check, make a version ``invalid`` when its replay or its purity proof
fails, and write nothing else to PROD tables (rows counted)."""

import uuid

import procrastinate
from procrastinate.testing import InMemoryConnector
from sqlalchemy import select

from vibesoar_connector_sdk.content import Compilation
from vibesoar_contracts.connector_content import (
    AUDIT_VALIDATED,
    ConnectorCheckKind,
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorVersionStatus,
)
from vibesoar_db import models as db
from vibesoar_worker.connectors import replay, scenarios
from vibesoar_worker.connectors.replay import FileSettings
from vibesoar_worker.connectors.scenarios import (
    CheckJob,
    ScenarioResult,
    in_process_world,
    planned_jobs,
    run_check,
)

from .conftest import (
    FAST,
    NOW,
    ActingDryRuns,
    Repo,
    Sessions,
    add_scenario_runs,
    add_test_run,
    add_version,
    baseline_files,
    compile_files,
    table_counts,
    with_endpoint,
)

ENDPOINT = "defender-endpoint"


def _jobs(files: dict[str, bytes]) -> tuple[Compilation, list[CheckJob]]:
    compilation = compile_files(ENDPOINT, files)
    return compilation, planned_jobs(
        compilation.compiled, compilation.canonical_json, compilation.sha256, files
    )


async def _version(owner: Sessions, row: db.ConnectorVersion) -> db.ConnectorVersion:
    async with owner() as session:
        found = await session.get(db.ConnectorVersion, row.id)
        assert found is not None
        return found


async def _events(owner: Sessions, row: db.ConnectorVersion) -> list[db.OutboxEvent]:
    async with owner() as session:
        return list(
            await session.scalars(
                select(db.OutboxEvent).where(
                    db.OutboxEvent.aggregate_id == f"{row.connector_id}:{row.version}"
                )
            )
        )


async def _checks(owner: Sessions, row: db.ConnectorVersion) -> list[db.ConnectorCheck]:
    async with owner() as session:
        return list(
            await session.scalars(
                select(db.ConnectorCheck).where(db.ConnectorCheck.version_id == row.id)
            )
        )


async def test_a_passing_test_run_is_filled_with_the_replay_check(
    sessions: Sessions, owner: Sessions, repo: Repo, file_settings: FileSettings
) -> None:
    files = baseline_files(ENDPOINT)
    row = await add_version(sessions, ENDPOINT, 2, files, repo.commit(ENDPOINT, files))
    run_id = await add_test_run(sessions, row)
    before = await table_counts(owner)
    [outcome] = await replay.execute_test_runs(
        sessions, [run_id], settings=file_settings, now=lambda: NOW
    )
    assert outcome.status is ConnectorRunStatus.PASSED
    async with owner() as session:
        run = await session.get(db.ConnectorTestRun, run_id)
        assert run is not None
        assert (run.status, run.tests_failed, run.guardrail_failures) == (
            ConnectorRunStatus.PASSED,
            0,
            0,
        )
        assert run.tests_total == run.tests_passed == 16
        assert run.finished_at is not None
        assert run.script_coverage_percent is None
        [check] = await _checks(owner, row)
        assert (check.kind, check.passed, check.compiled_sha256) == (
            ConnectorCheckKind.REPLAY,
            True,
            row.compiled_sha256,
        )
    assert (await _version(owner, row)).status is ConnectorVersionStatus.VALIDATED
    after = await table_counts(owner)
    assert {k: after[k] - before[k] for k in after if after[k] != before[k]} == {
        "connector_checks": 1
    }


async def test_a_failing_replay_makes_the_version_invalid_with_one_audit_record(
    sessions: Sessions, owner: Sessions, repo: Repo, file_settings: FileSettings
) -> None:
    files = {
        **baseline_files(ENDPOINT),
        "fixtures/machines.json": b'{"value": [{"id": "no annotation"}]}',
    }
    prod = await add_version(
        sessions,
        ENDPOINT,
        30,
        baseline_files(ENDPOINT),
        repo.commit(ENDPOINT, baseline_files(ENDPOINT)),
    )
    row = await add_version(sessions, ENDPOINT, 3, files, repo.commit(ENDPOINT, files))
    async with sessions() as session, session.begin():
        session.add(
            db.ConnectorShadowRun(
                id=uuid.uuid4(),
                version_id=row.id,
                prod_version_id=prod.id,
                kind=ConnectorShadowKind.READ,
                status=ConnectorShadowStatus.RUNNING,
                started_at=NOW,
            )
        )
    run_id = await add_test_run(sessions, row)
    [outcome] = await replay.execute_test_runs(
        sessions, [run_id], settings=file_settings, now=lambda: NOW
    )
    assert (outcome.status, outcome.invalidated) == (ConnectorRunStatus.FAILED, True)
    async with owner() as session:
        run = await session.get(db.ConnectorTestRun, run_id)
        assert run is not None
        assert run.failed_test_ids == ["replay:connector:inventory"]
        assert (run.tests_failed, run.tests_passed) == (1, run.tests_total - 1)
        [check] = await _checks(owner, row)
        assert not check.passed
        assert check.failures == [
            {"testId": "replay:connector:inventory", "reason": "record_invalid", "guardrail": "CG8"}
        ]
        [shadow] = await session.scalars(
            select(db.ConnectorShadowRun).where(db.ConnectorShadowRun.version_id == row.id)
        )
        assert shadow.status is ConnectorShadowStatus.ABORTED
    assert (await _version(owner, row)).status is ConnectorVersionStatus.INVALID
    [event] = await _events(owner, row)
    assert event.event_type == AUDIT_VALIDATED
    assert event.aggregate_id == f"{ENDPOINT}:3"
    assert event.payload["status"] == "invalid"
    assert event.payload["check"] == "replay"
    assert "no annotation" not in str(event.payload)


async def test_files_that_no_longer_hash_the_same_are_an_error_never_invalid(
    sessions: Sessions, owner: Sessions, repo: Repo, file_settings: FileSettings
) -> None:
    files = baseline_files(ENDPOINT)
    commit = repo.commit(ENDPOINT, files)
    row = await add_version(sessions, ENDPOINT, 4, {**files, "fixtures/x.json": b"{}"}, commit)
    run_id = await add_test_run(sessions, row)
    [outcome] = await replay.execute_test_runs(
        sessions, [run_id], settings=file_settings, now=lambda: NOW
    )
    assert outcome.status is ConnectorRunStatus.ERROR
    [check] = await _checks(owner, row)
    assert check.failures == [{"testId": "replay", "reason": "hash_mismatch"}]
    assert (await _version(owner, row)).status is ConnectorVersionStatus.VALIDATED
    assert await _events(owner, row) == []


async def test_a_finished_run_is_left_alone(
    sessions: Sessions, repo: Repo, file_settings: FileSettings
) -> None:
    files = baseline_files(ENDPOINT)
    row = await add_version(sessions, ENDPOINT, 5, files, repo.commit(ENDPOINT, files))
    run_id = await add_test_run(sessions, row)
    await replay.execute_test_runs(sessions, [run_id], settings=file_settings, now=lambda: NOW)
    assert (
        await replay.execute_test_runs(
            sessions, [run_id, uuid.uuid4()], settings=file_settings, now=lambda: NOW
        )
        == []
    )


async def _in_process(job: CheckJob, budget_seconds: float) -> ScenarioResult:
    world = in_process_world()
    try:
        return await run_check(job, world, FAST)
    finally:
        await world.aclose()


async def _acting(job: CheckJob, budget_seconds: float) -> ScenarioResult:
    world = in_process_world(with_endpoint(ActingDryRuns))
    try:
        return await run_check(job, world, FAST)
    finally:
        await world.aclose()


async def test_the_scenario_job_fills_every_run_and_writes_nothing_else(
    sessions: Sessions, owner: Sessions, repo: Repo, file_settings: FileSettings
) -> None:
    files = {
        **baseline_files(ENDPOINT),
        "scenarios/health-only.yaml": (
            b"name: Health\nsteps:\n  - {id: health-read, fetch: inventory,"
            b" expect: {worldChanged: false}}\n"
        ),
    }
    _, jobs = _jobs(files)
    row = await add_version(sessions, ENDPOINT, 6, files, repo.commit(ENDPOINT, files))
    run_ids = await add_scenario_runs(sessions, row, jobs)
    before = await table_counts(owner)
    outcomes = await scenarios.execute_scenario_runs(
        sessions, run_ids, settings=FAST, files=file_settings, runner=_in_process, now=lambda: NOW
    )
    assert [o.status for o in outcomes] == [ConnectorRunStatus.PASSED] * len(jobs)
    assert {o.check for o in outcomes} == set(ConnectorScenarioCheck)
    assert await table_counts(owner) == before
    async with owner() as session:
        runs = list(
            await session.scalars(
                select(db.ConnectorScenarioRun).where(db.ConnectorScenarioRun.version_id == row.id)
            )
        )
        assert all(r.status is ConnectorRunStatus.PASSED and r.failures == [] for r in runs)
        assert all(r.finished_at is not None for r in runs)


async def test_a_broken_purity_proof_makes_the_version_invalid(
    sessions: Sessions, owner: Sessions, repo: Repo, file_settings: FileSettings
) -> None:
    files = baseline_files(ENDPOINT)
    _, jobs = _jobs(files)
    purity = [j for j in jobs if j.check is ConnectorScenarioCheck.READ_PURITY]
    row = await add_version(sessions, ENDPOINT, 7, files, repo.commit(ENDPOINT, files))
    [run_id] = await add_scenario_runs(sessions, row, purity)
    [outcome] = await scenarios.execute_scenario_runs(
        sessions, [run_id], settings=FAST, files=file_settings, runner=_acting, now=lambda: NOW
    )
    assert (outcome.status, outcome.invalidated) == (ConnectorRunStatus.FAILED, True)
    async with owner() as session:
        run = await session.get(db.ConnectorScenarioRun, run_id)
        assert run is not None
        assert {f["reason"] for f in run.failures} == {"state_changed"}
        assert {f["expectationId"] for f in run.failures} >= {"purity-action-endpoint-isolate"}
    assert (await _version(owner, row)).status is ConnectorVersionStatus.INVALID
    [event] = await _events(owner, row)
    assert event.payload["check"] == "read_purity"


async def test_a_check_runs_in_a_confined_child(
    sessions: Sessions, owner: Sessions, repo: Repo, file_settings: FileSettings
) -> None:
    """The generated check and the shipped author scenarios (CN-024) each pass in the child."""
    files = baseline_files("defender-xdr")
    compilation = compile_files("defender-xdr", files)
    jobs = planned_jobs(compilation.compiled, compilation.canonical_json, compilation.sha256, files)
    row = await add_version(sessions, "defender-xdr", 2, files, repo.commit("defender-xdr", files))
    run_ids = await add_scenario_runs(sessions, row, jobs)
    child = FAST.model_copy(update={"in_child": True})
    outcomes = await scenarios.execute_scenario_runs(
        sessions, run_ids, settings=child, files=file_settings, now=lambda: NOW
    )
    assert len(jobs) > 1
    assert [o.status for o in outcomes] == [ConnectorRunStatus.PASSED] * len(jobs)


async def test_a_job_with_invalid_ids_runs_nothing() -> None:
    await scenarios.run_tests_task(["not-a-uuid"])
    await scenarios.run_scenarios_task([])


def test_both_tasks_register_once_on_the_connectors_queue() -> None:
    app = procrastinate.App(connector=InMemoryConnector())
    scenarios.register_tasks(app)
    scenarios.register_tasks(app)
    assert {n: app.tasks[n].queue for n in (scenarios.TEST_TASK, scenarios.SCENARIO_TASK)} == {
        "vibesoar.connectors.run_tests": "connectors",
        "vibesoar.connectors.run_scenarios": "connectors",
    }
