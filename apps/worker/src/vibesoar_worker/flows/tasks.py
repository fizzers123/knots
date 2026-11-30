"""Procrastinate tasks of flows and automations (queue ``flows``).

- ``vibesoar.flows.test_version``: queued by ``syncFlowVersions`` for each new version;
  runs its test in the sandbox and stores the report (``tested`` at 100 %).
- ``vibesoar.flows.test_pending`` (every minute): the same for versions whose test has
  not run yet (a lost job).
- ``vibesoar.flows.run_test_pipeline``: queued by ``deployFlowVersionToTest``, and every
  15 minutes for every version in TEST: the TEST pipeline on synthetic batches.
- ``vibesoar.flows.automations`` (every 10 s): the built-in rules (switched off) if
  missing, then every enabled rule on the events it has not seen.
- ``vibesoar.flows.run_scenarios`` (LV-012): queued by ``startFlowScenarioRuns`` and
  ``startAutomationScenarioRuns`` with the ``running`` scenario runs; each runs in a
  child process with a scratch database of its own (``scenarios.py``).
- ``vibesoar.flows.content_tests_expire`` (every 5 min): scenario runs whose job was lost
  become ``error`` (``Lost``), shadow runs without enough PROD batches after
  ``VIBESOAR_FLOWS_SHADOW_MAX_AGE_HOURS`` become ``failed``, and scratch databases and
  run roles older than ``VIBESOAR_SCENARIOS_MAX_AGE_MINUTES`` (60) on the scenario server
  are dropped (LR-8: a worker killed during a run leaves them behind).
- ``vibesoar.flows.reprocess`` (LY-020, LAYERS L9): queued by ``approveReprocessRun``
  with the approved run; reprocesses the rejected Bronze items of its window
  (``reprocess.py``). Importing ``reprocess`` also registers ``vibesoar.flows.replay``,
  queued by ``startFlowShadowRun`` with a recorded window (``replay.py``).

Job arguments are validated here, at the queue boundary (NFR-11).
"""

import uuid
from datetime import UTC, datetime

import structlog
from pydantic import Field, ValidationError

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.ids import Slug, Uuid
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.actions import defer_execution
from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.app import app
from vibesoar_worker.flows import (
    automations,
    pipeline,
    reprocess,
    runtime,
    scenarios,
    shadow,
    store,
)
from vibesoar_worker.flows.runner import RepositorySettings
from vibesoar_worker.playbooks import runtime as playbooks_runtime
from vibesoar_worker.playbooks.loader import PlaybookLibrary

TEST_TASK = "vibesoar.flows.test_version"
PENDING_TASK = "vibesoar.flows.test_pending"
PIPELINE_TASK = "vibesoar.flows.run_test_pipeline"
PIPELINE_PERIODIC_TASK = "vibesoar.flows.test_pipeline_periodic"
AUTOMATIONS_TASK = "vibesoar.flows.automations"
SCENARIOS_TASK = "vibesoar.flows.run_scenarios"
EXPIRE_TASK = "vibesoar.flows.content_tests_expire"
REPROCESS_TASK = "vibesoar.flows.reprocess"
QUEUE = "flows"

log = structlog.get_logger("vibesoar.flows")


class VersionJob(ContractModel):
    flow_id: Slug
    version: int = Field(ge=1)


class ScenarioJob(ContractModel):
    run_ids: list[Uuid] = Field(min_length=1, max_length=50)


class ReprocessJob(ContractModel):
    run_id: Uuid


@app.task(name=TEST_TASK, queue=QUEUE)
async def test_version(flow_id: str, version: int) -> None:
    try:
        job = VersionJob.model_validate({"flow_id": flow_id, "version": version})
    except ValidationError:
        log.warning("flow test job rejected")
        return
    runner = await runtime.get_runner()
    report = await runner.test_and_store(job.flow_id, job.version)
    if report is not None:
        log.info(
            "flow version tested",
            flow=job.flow_id,
            version=job.version,
            passed=report.passed,
            coverage=report.coverage_percent,
        )


@app.periodic(cron="* * * * *", periodic_id="flows-test-pending")
@app.task(name=PENDING_TASK, queue=QUEUE, lock="flows-test-pending")
async def test_pending(timestamp: int) -> None:
    runner = await runtime.get_runner()
    async with runner.sessions() as session, session.begin():
        pending = await store.untested_versions(session, limit=10)
    for flow_id, version in pending:
        await runner.test_and_store(flow_id, version)


@app.task(name=PIPELINE_TASK, queue=QUEUE)
async def run_test_pipeline(flow_id: str, version: int) -> None:
    try:
        job = VersionJob.model_validate({"flow_id": flow_id, "version": version})
    except ValidationError:
        log.warning("flow pipeline job rejected")
        return
    await pipeline.run_test_pipeline(await runtime.get_runner(), only=(job.flow_id, job.version))


@app.periodic(cron="*/15 * * * *", periodic_id="flows-test-pipeline")
@app.task(name=PIPELINE_PERIODIC_TASK, queue=QUEUE, lock="flows-test-pipeline")
async def test_pipeline_periodic(timestamp: int) -> None:
    await pipeline.run_test_pipeline(await runtime.get_runner())


_rules_installed = False


@app.periodic(cron="* * * * * */10", periodic_id="flows-automations")
@app.task(name=AUTOMATIONS_TASK, queue=QUEUE, lock="flows-automations")
async def evaluate_automations(timestamp: int) -> None:
    global _rules_installed
    runner = await runtime.get_runner()
    library = PlaybookLibrary.builtin()
    if not _rules_installed:
        service = await actions_runtime.get_service(defer_execution)
        async with runner.sessions() as session, session.begin():
            await apply_system_scope(session)
            await automations.install_builtin_rules(
                session, library, service.registry.catalog, datetime.now(UTC)
            )
        _rules_installed = True
    engine = await playbooks_runtime.get_engine()
    await automations.evaluate(runner.sessions, engine, library, datetime.now(UTC))


@app.task(name=SCENARIOS_TASK, queue=QUEUE)
async def run_scenarios(run_ids: list[str]) -> None:
    try:
        job = ScenarioJob.model_validate({"run_ids": run_ids})
    except ValidationError:
        log.warning("scenario job rejected")
        return
    runner = await runtime.get_runner()
    await scenarios.execute_runs(
        runner.sessions, RepositorySettings(), [uuid.UUID(i) for i in job.run_ids]
    )


@app.periodic(cron="*/5 * * * *", periodic_id="flows-content-tests-expire")
@app.task(name=EXPIRE_TASK, queue=QUEUE, lock="flows-content-tests-expire")
async def expire_content_tests(timestamp: int) -> None:
    """Expire lost content test runs and sweep stale scratch databases.

    Without a configured or reachable scenario server the sweep has nothing to do.
    """
    runner = await runtime.get_runner()
    now = datetime.now(UTC)
    lost = await scenarios.expire_lost_runs(runner.sessions, now)
    stale = await shadow.expire(runner.sessions, now)
    if lost or stale:
        log.info("content tests expired", scenario_runs=lost, shadow_runs=stale)
    try:
        swept = await scenarios.sweep_scratch(now)
    except Exception as error:
        log.info("scratch sweep skipped", error=type(error).__name__)
        return
    if swept:
        log.warning("stale scratch databases dropped", count=len(swept))


@app.task(name=REPROCESS_TASK, queue=QUEUE)
async def run_reprocess(run_id: str) -> None:
    """One approved reprocess run; a second job for the same run does nothing."""
    try:
        job = ReprocessJob.model_validate({"run_id": run_id})
    except ValidationError:
        log.warning("reprocess job rejected")
        return
    from vibesoar_worker.signals.runtime import get_intake

    runner = await runtime.get_runner()
    await reprocess.execute(runner.sessions, await get_intake(), uuid.UUID(job.run_id))
