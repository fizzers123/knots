"""The notebook jobs of the worker (queue ``notebooks``), queued by the API's life cycle
(NB-015) with the run rows it created. Each job reads the notebook's capability folder at
the version's commit from the content repository (``VIBESOAR_FLOWS_REPOSITORY``,
``capabilities/<capability>/``, never a working copy), checks the hashes registered for the
version, runs the checks of ``checks.py`` and fills **only its run rows**: nothing else is
written to the database, no version changes status, no audit record or activity entry is
written (the API moves the version and audits when it reads the results, BD-001).

- ``vibesoar.notebooks.run_tests(notebookId, runIds)``: Bronze intake, Bronze requests and
  Act. Each ``running`` row of ``connector_test_runs`` gets the ``unit_test`` (its coverage
  as ``scriptCoveragePercent``), the ``replay`` tests and the TEST pipeline (``test_run``)
  of the notebook, counted together, the failed test ids prefixed by their check
  (``unit_test:coverage``, ``replay:connector:query:device``, ``pipeline:source:events``).
  The row's version is a ``connector_versions`` row of the notebook's chain
  ``<capability>--<stem>`` (NB-015) whose ``contentSha256`` is the notebook file's hash at
  its commit (ND13), and the notebook
  compiles to the run's ``compiledSha256``; anything else is an ``error`` run.
- ``vibesoar.notebooks.run_scenarios(notebookId, runIds)``: a notebook that declares
  requests fills ``running`` rows of ``connector_scenario_runs`` (the generated checks and
  its author scenarios, each in a confined child with a fresh TEST tenant, CN-022); a
  notebook of a flow kind fills ``running`` rows of ``scenario_runs`` (its flow scenarios,
  each in a confined child with a scratch database of its own, LV-012).
- ``vibesoar.notebooks.test_version(notebookId, version)``: Silver, Gold, Decide, Enrich.
  The ``unit_test`` report onto the ``flow_versions`` row of the notebook's ``flows`` row
  (``capabilityId``, ``notebookStem``), while it is a ``draft``.
- ``vibesoar.notebooks.run_test_pipeline(notebookId, version)``: Silver, Decide, Enrich in
  TEST: one TEST run on synthetic batches (``flows/pipeline.py``), one ``flow_runs`` row.

Job arguments are validated at the queue boundary (NFR-11). Logs carry ids, statuses and
codes only.
"""

import asyncio
import base64
import contextlib
import json
import os
import sys
import tempfile
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Final

import procrastinate
import structlog
from knots.notebook import sha256
from knots.repository import ContentRepository
from knots.scenario import LoadedScenario, ScenarioError, parse_scenario
from pydantic import Field, SecretStr, StringConstraints, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk.ca_bundle import ConnectorCaFileError, write_child_ca
from vibesoar_connector_sdk.content.capability import CapabilityFolder
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.connector_content import ConnectorRunStatus
from vibesoar_contracts.content_tests import ScenarioRunStatus
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import (
    DecisionPoint,
    FlowRunStatus,
    FlowStage,
    FlowTestReport,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.ids import NotebookId, Slug, Uuid
from vibesoar_contracts.notebooks import REQUEST_KINDS, NotebookKind, kind_of_stem
from vibesoar_db import models as db
from vibesoar_worker.connectors import scenarios as connector_scenarios
from vibesoar_worker.connectors.replay import TestResult
from vibesoar_worker.connectors.scenarios import (
    CheckJob,
    ConnectorScenarioSettings,
    in_process_world,
    run_check,
)
from vibesoar_worker.connectors.scenarios import ScenarioResult as CheckResult
from vibesoar_worker.flows import pipeline
from vibesoar_worker.flows import scenarios as flow_scenarios
from vibesoar_worker.flows import store as flow_store
from vibesoar_worker.flows.confine import child_policy, confine_child
from vibesoar_worker.flows.runner import FlowRunner, RepositorySettings, failed_report
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.store import VersionRef
from vibesoar_worker.notebooks import requests, unit
from vibesoar_worker.notebooks.flowkinds import (
    FLOWS,
    MemorySource,
    NotebookFlowRepository,
    error_result,
    flow_scenario,
)
from vibesoar_worker.notebooks.folder import (
    HASH_MISMATCH,
    NotebookFilesError,
    NotebookUnderTest,
    notebook_at,
    notebook_of,
    read_commit,
)
from vibesoar_worker.silver_records.catalog import is_record_notebook

log = structlog.get_logger("vibesoar.notebooks")

QUEUE: Final = "notebooks"
TESTS_TASK: Final = "vibesoar.notebooks.run_tests"
SCENARIOS_TASK: Final = "vibesoar.notebooks.run_scenarios"
GOLD_STEM: Final = "gold"
"""``<capability>/gold``: the one Gold notebook of a capability (its scenarios, NB-042)."""
TEST_VERSION_TASK: Final = "vibesoar.notebooks.test_version"
PIPELINE_TASK: Final = "vibesoar.notebooks.run_test_pipeline"
MAX_RUNS_PER_JOB: Final = 100
MAX_FAILED_IDS: Final = 1000
NOT_A_REQUEST_KIND: Final = "not_a_request_kind"
NOT_A_FLOW_KIND: Final = "not_a_flow_kind"
VERSION_MISMATCH: Final = "version_mismatch"
CHECK_MISSING: Final = "check_missing"
SCENARIO_MISSING: Final = "ScenarioMissing"

Clock = Callable[[], datetime]


def _now() -> datetime:
    return datetime.now(UTC)


class RunsJob(ContractModel):
    notebook_id: NotebookId
    run_ids: list[Uuid] = Field(min_length=1, max_length=MAX_RUNS_PER_JOB)


class VersionJob(ContractModel):
    notebook_id: NotebookId
    version: int = Field(ge=1)


@dataclass
class JobContext:
    """What a job runs with: the worker's sessions (system scope), the content repository
    and the limits of the sandbox, the TEST tenants and the scratch databases."""

    sessions: async_sessionmaker[AsyncSession]
    repository: ContentRepository
    sandbox: SandboxSettings = field(default_factory=SandboxSettings)
    connector: ConnectorScenarioSettings = field(default_factory=ConnectorScenarioSettings)
    scenarios: flow_scenarios.ScenarioSettings = field(
        default_factory=flow_scenarios.ScenarioSettings
    )
    scenario_server: str | None = None
    """Flow scenarios: the scratch database server; ``None`` resolves it from the settings."""
    flow_child: bool = True
    """Each flow scenario in a confined child process (the worker); off only in tests."""
    now: Clock = _now


def _kind(notebook_id: str) -> bool:
    """Whether ``notebook_id`` is a notebook that declares requests (by its file prefix)."""
    return kind_of_stem(notebook_id.split("/", 1)[1]) in REQUEST_KINDS


@dataclass(frozen=True)
class NotebookTestOutcome:
    run_id: uuid.UUID
    status: ConnectorRunStatus
    tests_total: int
    failed_test_ids: tuple[str, ...]
    coverage_percent: float | None


async def _connector_version(
    session: AsyncSession, version_id: uuid.UUID
) -> db.ConnectorVersion | None:
    return await session.get(db.ConnectorVersion, version_id)


async def _notebook_of_version(
    ctx: JobContext, notebook_id: str, version: db.ConnectorVersion
) -> NotebookUnderTest:
    """The notebook of ``version`` at its commit. NB-015 keeps a Bronze or Act notebook's
    versions under ``<capability>--<stem>``."""
    if version.commit_sha is None:
        raise NotebookFilesError(VERSION_MISMATCH)
    found = await notebook_at(
        ctx.repository, version.commit_sha, notebook_id, notebook_sha256=version.content_sha256
    )
    capability, _, stem = notebook_id.partition("/")
    if not found.declares_requests or version.connector_id != f"{capability}--{stem}":
        raise NotebookFilesError(VERSION_MISMATCH)
    return found


def _compiled_sha256(notebook: NotebookUnderTest) -> str | None:
    compilation = notebook.compilation.compilation
    return None if compilation is None else compilation.sha256


async def _run_tests(
    ctx: JobContext, notebook: NotebookUnderTest
) -> tuple[FlowTestReport, list[TestResult]]:
    report = await unit.run_unit_test(notebook, ctx.sandbox, now=ctx.now)
    results = [TestResult(t, "failed") for t in unit.unit_failures(report)]
    replayed = await requests.run_replay(notebook)
    results += replayed.tests
    if requests.pipeline_operations(notebook):
        world = in_process_world()
        try:
            results += await requests.run_pipeline(notebook, ctx.sandbox, world)
        finally:
            await world.aclose()
    return report, results


async def _fill_test_run(
    ctx: JobContext,
    run_id: uuid.UUID,
    status: ConnectorRunStatus,
    *,
    total: int = 0,
    failed: Sequence[str] = (),
    coverage: float | None = None,
) -> NotebookTestOutcome | None:
    async with ctx.sessions() as session, session.begin():
        run = await session.get(db.ConnectorTestRun, run_id, with_for_update=True)
        if run is None or run.status is not ConnectorRunStatus.RUNNING:
            return None
        failed_ids = list(dict.fromkeys(failed))[:MAX_FAILED_IDS]
        counted = 0 if status is ConnectorRunStatus.ERROR else len(failed_ids)
        total = max(total, counted)
        run.status = status
        run.guardrail_failures = 0
        run.tests_total = total
        run.tests_failed = counted
        run.tests_passed = total - counted
        run.failed_test_ids = [i[:128] for i in failed_ids]
        run.script_coverage_percent = coverage
        run.finished_at = max(ctx.now(), run.started_at)
    return NotebookTestOutcome(run_id, status, total, tuple(failed_ids), coverage)


async def _test_run(
    ctx: JobContext, notebook_id: str, run_id: uuid.UUID
) -> NotebookTestOutcome | None:
    async with ctx.sessions() as session, session.begin():
        run = await session.get(db.ConnectorTestRun, run_id)
        if run is None or run.status is not ConnectorRunStatus.RUNNING:
            return None
        version = await _connector_version(session, run.version_id)
        expected = run.compiled_sha256
    if version is None:
        return await _fill_test_run(
            ctx, run_id, ConnectorRunStatus.ERROR, failed=["error:version_missing"]
        )
    try:
        notebook = await _notebook_of_version(ctx, notebook_id, version)
        if _compiled_sha256(notebook) != expected:
            raise NotebookFilesError(HASH_MISMATCH)
    except NotebookFilesError as error:
        return await _fill_test_run(
            ctx, run_id, ConnectorRunStatus.ERROR, failed=[f"error:{error.code}"]
        )
    report, results = await _run_tests(ctx, notebook)
    failed = [t.test_id for t in results if not t.passed]
    total = max(report.tests_run, 1) + len(
        [t for t in results if not t.test_id.startswith("unit_test:")]
    )
    status = ConnectorRunStatus.FAILED if failed else ConnectorRunStatus.PASSED
    outcome = await _fill_test_run(
        ctx, run_id, status, total=total, failed=failed, coverage=report.coverage_percent
    )
    log.info(
        "notebook test run finished",
        run=str(run_id),
        notebook=notebook_id,
        status=status.value,
        failed=len(failed),
    )
    return outcome


async def execute_test_runs(
    ctx: JobContext, notebook_id: str, run_ids: Sequence[uuid.UUID]
) -> list[NotebookTestOutcome]:
    """Fill the ``running`` test runs ``run_ids`` of a notebook that declares requests."""
    if not _kind(notebook_id):
        log.warning("notebook test job rejected", notebook=notebook_id, code=NOT_A_REQUEST_KIND)
        return []
    done: list[NotebookTestOutcome] = []
    for run_id in list(run_ids)[:MAX_RUNS_PER_JOB]:
        outcome = await _test_run(ctx, notebook_id, run_id)
        if outcome is not None:
            done.append(outcome)
    return done


async def _fill_check_run(ctx: JobContext, run_id: uuid.UUID, result: CheckResult) -> bool:
    async with ctx.sessions() as session, session.begin():
        run = await session.get(db.ConnectorScenarioRun, run_id, with_for_update=True)
        if run is None or run.status is not ConnectorRunStatus.RUNNING:
            return False
        status = result.status
        if status is ConnectorRunStatus.FAILED and not result.failures:
            status = ConnectorRunStatus.ERROR
        run.status = status
        run.failures = [
            f.model_dump(mode="json", by_alias=True, exclude_none=True) for f in result.failures
        ]
        run.finished_at = max(ctx.now(), run.started_at)
    return True


def _error(summary: str) -> CheckResult:
    return CheckResult(status=ConnectorRunStatus.ERROR, error_summary=summary[:200])


def _job_for(notebook: NotebookUnderTest, run: db.ConnectorScenarioRun) -> CheckJob | None:
    for job in requests.check_jobs(notebook):
        if job.check is not run.check:
            continue
        if job.scenario_id is not None and (
            job.scenario_id != run.scenario_id or job.scenario_sha256 != run.scenario_sha256
        ):
            continue
        return job.model_copy(
            update={
                "request_names": list(run.request_names)[:50],
                "action_ids": list(run.action_ids)[:50],
            }
        )
    return None


async def _check_run(ctx: JobContext, notebook_id: str, run_id: uuid.UUID) -> CheckResult | None:
    async with ctx.sessions() as session, session.begin():
        run = await session.get(db.ConnectorScenarioRun, run_id)
        if run is None or run.status is not ConnectorRunStatus.RUNNING:
            return None
        version = await _connector_version(session, run.version_id)
        check = run.check.value
    if version is None or version.commit_sha != run.commit_sha:
        result = _error(VERSION_MISMATCH)
    else:
        try:
            notebook = await _notebook_of_version(ctx, notebook_id, version)
        except NotebookFilesError as error:
            result = _error(error.code)
        else:
            job = _job_for(notebook, run)
            if job is None:
                result = _error(CHECK_MISSING)
            elif ctx.connector.in_child:
                result = await connector_scenarios.run_in_child(job, ctx.connector.timeout_seconds)
            else:
                world = in_process_world()
                try:
                    result = await run_check(job, world, ctx.connector)
                finally:
                    await world.aclose()
    await _fill_check_run(ctx, run_id, result)
    log.info(
        "notebook check run finished",
        run=str(run_id),
        notebook=notebook_id,
        check=check,
        status=result.status.value,
    )
    return result


@dataclass(frozen=True)
class FlowVersion:
    flow_id: str
    ref: VersionRef


async def _flow_version(
    session: AsyncSession, notebook_id: str, flow_id: str | None, number: int | None
) -> FlowVersion | None:
    """The flow version of a notebook of a flow kind: its ``flows`` row names the notebook."""
    capability, _, stem = notebook_id.partition("/")
    query = select(db.Flow, db.FlowVersion).join(
        db.FlowVersion, db.FlowVersion.flow_id == db.Flow.id
    )
    query = query.where(
        db.Flow.capability_id == Capability(capability), db.Flow.notebook_stem == stem
    )
    if flow_id is not None:
        query = query.where(db.Flow.id == flow_id)
    row = (await session.execute(query.where(db.FlowVersion.version == number))).first()
    if row is None:
        return None
    flow, version = row[0], row[1]
    ref = VersionRef(
        flow_id=flow.id,
        version=version.version,
        commit_sha=version.commit_sha,
        notebook_sha256=version.notebook_sha256,
        test_sha256=version.test_sha256,
        stage=flow.stage,
        source_id=flow.source_id,
        status=version.status,
        decision_point=flow.decision_point,
    )
    return FlowVersion(flow.id, ref)


async def _flow_notebook(ctx: JobContext, notebook_id: str, ref: VersionRef) -> NotebookUnderTest:
    found = await notebook_at(
        ctx.repository,
        ref.commit_sha,
        notebook_id,
        notebook_sha256=ref.notebook_sha256,
        test_sha256=ref.test_sha256,
    )
    if found.declares_requests:
        raise NotebookFilesError(NOT_A_FLOW_KIND)
    return found


B64 = Annotated[str, StringConstraints(max_length=3 * 1024 * 1024, pattern=r"^[A-Za-z0-9+/=]*$")]
ScenarioPath = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_./-]{0,150}$")]


class ScenarioChildJob(ContractModel):
    """What the worker hands a flow scenario's child on stdin (validated there, NFR-11):
    the scratch database, the version's files and its scenario; no PROD database."""

    database_url: SecretStr
    flow_id: Slug
    version: int = Field(ge=1)
    commit_sha: str = Field(pattern=r"^[0-9a-f]{40}([0-9a-f]{24})?$")
    stage: FlowStage
    source_id: Slug | None = None
    decision_point: DecisionPoint | None = None
    name: str = Field(min_length=1, max_length=100)
    notebook: B64
    test: B64
    scenario_id: Slug
    scenario_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    scenario_files: dict[ScenarioPath, B64] = Field(max_length=200)
    """``flows/<flow id>/scenarios/...`` to the bytes, base64."""
    result_path: str = Field(min_length=1, max_length=1000)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def scenario_child_job(
    notebook: NotebookUnderTest, ref: VersionRef, scenario_id: str, scenario_sha256: str, url: str
) -> ScenarioChildJob:
    flow_id = ref.flow_id
    files = {
        f"{FLOWS}/{flow_id}/scenarios/{path}": _b64(data)
        for path, data in notebook.scenario_files().items()
    }
    return ScenarioChildJob(
        database_url=SecretStr(url),
        flow_id=flow_id,
        version=ref.version,
        commit_sha=ref.commit_sha,
        stage=ref.stage,
        source_id=ref.source_id,
        decision_point=ref.decision_point,
        name=notebook.stem,
        notebook=_b64(notebook.data),
        test=_b64(notebook.test or b""),
        scenario_id=scenario_id,
        scenario_sha256=scenario_sha256,
        scenario_files=files,
        result_path="-",
    )


def _child_subject(job: ScenarioChildJob) -> tuple[flow_scenarios.Subject, NotebookFlowRepository]:
    notebook, test = base64.b64decode(job.notebook), base64.b64decode(job.test)
    ref = VersionRef(
        flow_id=job.flow_id,
        version=job.version,
        commit_sha=job.commit_sha,
        notebook_sha256=sha256(notebook),
        test_sha256=sha256(test),
        stage=job.stage,
        source_id=job.source_id,
        status=FlowVersionStatus.IN_PROD,
        decision_point=job.decision_point,
    )
    repository = NotebookFlowRepository({(job.commit_sha, job.flow_id): (notebook, test)})
    return flow_scenarios.Subject(ref=ref, name=job.name), repository


async def _scenario_child(job: ScenarioChildJob) -> flow_scenarios.ScenarioResult:
    try:
        source = MemorySource({p: base64.b64decode(d) for p, d in job.scenario_files.items()})
        loaded = parse_scenario(
            source, f"{FLOWS}/{job.flow_id}", f"{job.scenario_id}.yaml", flow_id=job.flow_id
        )
    except (ScenarioError, ValueError):
        return error_result("ScenarioInvalid")
    if loaded.scenario.sha256 != job.scenario_sha256:
        return error_result("HashMismatch: scenario")
    subject, repository = _child_subject(job)
    return await flow_scenarios.run_scenario(
        subject,
        loaded,
        database_url=job.database_url.get_secret_value(),
        world=flow_scenarios.scenario_world(),
        repository=repository,
    )


def scenario_child_main() -> int:
    """``python -m vibesoar_worker.notebooks scenario-child``: Landlock first (the code,
    its private directory, the scratch database's port), then the one scenario."""
    try:
        job = ScenarioChildJob.model_validate_json(sys.stdin.buffer.read(16 * 1024 * 1024))
    except ValidationError:
        return 2
    private = Path.cwd()
    policy = child_policy(
        database_url=job.database_url.get_secret_value(),
        repository=private,
        private=private,
        env=os.environ,
    )
    refused = confine_child(policy)
    result = error_result(refused) if refused is not None else asyncio.run(_scenario_child(job))
    Path(job.result_path).write_text(result.model_dump_json(), encoding="utf-8")
    return 0


async def run_scenario_child(
    job: ScenarioChildJob, budget_seconds: float
) -> flow_scenarios.ScenarioResult:
    """One flow scenario in a child process with a private directory; killed after
    ``budget_seconds``. Only its result file is read, and validated. The child trusts a
    copy of this process's checked connector CA bundle in that directory (AN-052)."""
    with tempfile.TemporaryDirectory(prefix="knots-notebook-scenario-") as private:
        try:
            ca = write_child_ca(Path(private))
        except ConnectorCaFileError as error:
            return error_result(f"ConnectorCaRefused: {error.reason.value}")
        result_path = Path(private) / "result.json"
        payload = job.model_copy(update={"result_path": str(result_path)})
        raw = json.dumps(
            {
                **payload.model_dump(mode="json", by_alias=True),
                "databaseUrl": payload.database_url.get_secret_value(),
            }
        ).encode()
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-m",
            "vibesoar_worker.notebooks",
            "scenario-child",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            cwd=private,
            env={**flow_scenarios.child_environment(), **ca, "HOME": private, "TMPDIR": private},
            start_new_session=True,
        )
        try:
            async with asyncio.timeout(budget_seconds):
                await process.communicate(raw)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            return error_result("Timeout")
        try:
            return flow_scenarios.ScenarioResult.model_validate_json(
                await asyncio.to_thread(result_path.read_bytes)
            )
        except (OSError, ValidationError):
            return error_result(f"RunnerCrashed: exit {process.returncode}")


async def _flow_scenario_run(
    ctx: JobContext, notebook_id: str, run_id: uuid.UUID, server: str | None
) -> flow_scenarios.ScenarioResult | None:
    async with ctx.sessions() as session, session.begin():
        run = await session.get(db.ScenarioRun, run_id)
        if run is None or run.status is not ScenarioRunStatus.RUNNING or run.flow_id is None:
            return None
        found = await _flow_version(session, notebook_id, run.flow_id, run.version)
        commit, scenario_id, scenario_sha = run.commit_sha, run.scenario_id, run.scenario_sha256
    result: flow_scenarios.ScenarioResult
    if found is None or found.ref.commit_sha != commit:
        result = error_result(VERSION_MISMATCH)
    elif is_record_notebook(found.ref.stage, found.ref.source_id):
        result = await _silver_scenario(ctx, notebook_id, found.ref, scenario_id, scenario_sha)
    elif notebook_id.endswith(f"/{GOLD_STEM}"):
        result = await _gold_scenario(ctx, notebook_id, found.ref, scenario_id, scenario_sha)
    elif server is None:
        result = error_result("ScratchUnavailable: NoScenarioServer")
    else:
        try:
            notebook = await _flow_notebook(ctx, notebook_id, found.ref)
            loaded = flow_scenario(notebook, found.flow_id, scenario_id)
        except NotebookFilesError as error:
            result = error_result(error.code)
        except ScenarioError:
            result = error_result(SCENARIO_MISSING)
        else:
            result = await _flow_scenario(ctx, notebook, found.ref, loaded, scenario_sha, server)
    await flow_scenarios.finish_run(ctx.sessions, run_id, result, ctx.now())
    log.info(
        "notebook scenario run finished",
        run=str(run_id),
        notebook=notebook_id,
        scenario=scenario_id,
        status=result.status.value,
    )
    return result


async def _silver_scenario(
    ctx: JobContext, notebook_id: str, ref: VersionRef, scenario_id: str, scenario_sha: str
) -> flow_scenarios.ScenarioResult:
    """A Silver record notebook's scenario (NB-036): the Silver runtime's runner, in the
    flow sandbox, on the scenario's sealed items; no scratch database."""
    from vibesoar_worker.silver_records.catalog import RecordNotebookError
    from vibesoar_worker.silver_records.pipeline import record_notebook
    from vibesoar_worker.silver_records.scenarios import run_scenario as run_silver_scenario

    try:
        notebook = await _flow_notebook(ctx, notebook_id, ref)
        loaded = flow_scenario(notebook, ref.flow_id, scenario_id)
        subject = record_notebook(notebook, ref.flow_id, ref.version)
        intake = notebook_of(notebook.folder, f"bronze-{subject.source}")
    except NotebookFilesError as error:
        return error_result(error.code)
    except ScenarioError:
        return error_result(SCENARIO_MISSING)
    except RecordNotebookError as error:
        return error_result(f"NotebookInvalid: {error.code}")
    if loaded.scenario.sha256 != scenario_sha:
        return error_result("HashMismatch: scenario")
    return await run_silver_scenario(subject, intake.meta, loaded, sandbox=ctx.sandbox)


async def _gold_scenario(
    ctx: JobContext, notebook_id: str, ref: VersionRef, scenario_id: str, scenario_sha: str
) -> flow_scenarios.ScenarioResult:
    """A Gold notebook's scenario (NB-042): one tick of a fresh sandboxed kernel over the
    scenario's Silver records; no scratch database."""
    from vibesoar_worker.notebooks.gold import run_gold_scenario

    try:
        notebook = await _flow_notebook(ctx, notebook_id, ref)
        loaded = flow_scenario(notebook, ref.flow_id, scenario_id)
    except NotebookFilesError as error:
        return error_result(error.code)
    except ScenarioError:
        return error_result(SCENARIO_MISSING)
    if loaded.scenario.sha256 != scenario_sha:
        return error_result("HashMismatch: scenario")
    return await run_gold_scenario(notebook_id, notebook.data, loaded)


async def _flow_scenario(
    ctx: JobContext,
    notebook: NotebookUnderTest,
    ref: VersionRef,
    loaded: LoadedScenario,
    scenario_sha: str,
    server: str,
) -> flow_scenarios.ScenarioResult:
    if loaded.scenario.sha256 != scenario_sha:
        return error_result("HashMismatch: scenario")
    try:
        async with flow_scenarios.scratch_database(server, ctx.scenarios) as url:
            if ctx.flow_child:
                job = scenario_child_job(notebook, ref, loaded.scenario.id, scenario_sha, url)
                return await run_scenario_child(job, ctx.scenarios.timeout_seconds)
            repository = NotebookFlowRepository.of(notebook, ref.flow_id, ref.commit_sha)
            return await flow_scenarios.run_scenario(
                flow_scenarios.Subject(ref=ref, name=notebook.stem),
                loaded,
                database_url=url,
                world=flow_scenarios.InProcessWorld(),
                repository=repository,
                sandbox=ctx.sandbox,
            )
    except flow_scenarios.ScenarioRunError as error:
        return error_result(error.summary)


async def execute_scenario_runs(
    ctx: JobContext, notebook_id: str, run_ids: Sequence[uuid.UUID]
) -> list[ConnectorRunStatus | ScenarioRunStatus]:
    """Fill the ``running`` scenario runs ``run_ids`` of a notebook, one after the other:
    connector scenario runs for the kinds that declare requests, flow scenario runs else."""
    statuses: list[ConnectorRunStatus | ScenarioRunStatus] = []
    ids = list(run_ids)[:MAX_RUNS_PER_JOB]
    if _kind(notebook_id):
        for run_id in ids:
            checked = await _check_run(ctx, notebook_id, run_id)
            if checked is not None:
                statuses.append(checked.status)
        return statuses
    server = ctx.scenario_server
    if server is None:
        try:
            server = await flow_scenarios.resolve_server(ctx.scenarios)
        except flow_scenarios.ScenarioRunError:
            server = None
    for run_id in ids:
        result = await _flow_scenario_run(ctx, notebook_id, run_id, server)
        if result is not None:
            statuses.append(result.status)
    return statuses


async def unit_test_flow_version(
    ctx: JobContext, notebook_id: str, number: int
) -> FlowTestReport | None:
    """The unit test of a notebook of a flow kind onto its ``draft`` version: ``tested``
    when the report is sufficient, as ``flows.store.store_report`` does for a flow (the
    API deploys only a ``tested`` version); no audit record (the API's)."""
    if _kind(notebook_id):
        return None
    async with ctx.sessions() as session, session.begin():
        found = await _flow_version(session, notebook_id, None, number)
    if found is None or found.ref.status is not FlowVersionStatus.DRAFT:
        return None
    try:
        notebook = await _flow_notebook(ctx, notebook_id, found.ref)
    except NotebookFilesError as error:
        report = failed_report(f"FilesUnavailable: {error.code}", ctx.now())
    else:
        report = await unit.run_unit_test(notebook, ctx.sandbox, now=ctx.now)
    async with ctx.sessions() as session, session.begin():
        row = await session.scalar(
            select(db.FlowVersion)
            .where(db.FlowVersion.flow_id == found.flow_id, db.FlowVersion.version == number)
            .with_for_update()
        )
        if row is None or row.status is not FlowVersionStatus.DRAFT:
            return None
        row.test_passed = report.passed
        row.tests_run = report.tests_run
        row.tests_failed = report.tests_failed
        row.coverage_percent = Decimal(str(round(report.coverage_percent, 2)))
        row.uncovered_lines = list(report.uncovered_lines)
        row.test_summary = report.summary
        row.test_ran_at = report.ran_at
        if report.sufficient:
            row.status = FlowVersionStatus.TESTED
    log.info(
        "notebook version tested",
        notebook=notebook_id,
        version=number,
        passed=report.passed,
        coverage=report.coverage_percent,
    )
    return report


async def run_flow_test_pipeline(
    ctx: JobContext, notebook_id: str, number: int
) -> FlowRunStatus | None:
    """One TEST run of a notebook of a flow kind in TEST: synthetic batches, a Silver
    record notebook's TEST tenant reads (NB-036), or a Gold notebook on its inputs' Silver
    of those reads (NB-040); ``None`` when it is not in TEST."""
    if _kind(notebook_id):
        return None
    async with ctx.sessions() as session, session.begin():
        found = await _flow_version(session, notebook_id, None, number)
    if found is None or found.ref.status is not FlowVersionStatus.IN_TEST:
        return None
    try:
        notebook = await _flow_notebook(ctx, notebook_id, found.ref)
    except NotebookFilesError as error:
        log.warning("notebook pipeline files refused", notebook=notebook_id, code=error.code)
        return None
    if is_record_notebook(found.ref.stage, found.ref.source_id):
        return await _silver_pipeline(ctx, notebook, found.ref)
    if notebook.kind is NotebookKind.GOLD:
        return await _gold_pipeline(ctx, notebook, found.ref)
    runner = FlowRunner(
        ctx.sessions,
        NotebookFlowRepository.of(notebook, found.flow_id, found.ref.commit_sha),
        ctx.sandbox,
        now=ctx.now,
        shadow=False,
    )
    outcome = await pipeline.run_test_version(runner, found.ref)
    return None if outcome is None else outcome.record.status


async def _silver_pipeline(
    ctx: JobContext, notebook: NotebookUnderTest, ref: VersionRef
) -> FlowRunStatus:
    """A Silver record notebook's TEST pipeline (NB-036): its source's intake reads on a
    fresh TEST tenant, the notebook on those sealed items; one ``flow_runs`` row (TEST,
    counts only). A record the store refuses fails the run."""
    from vibesoar_worker.connectors.scenarios import in_process_world
    from vibesoar_worker.silver_records.pipeline import run_pipeline

    started = ctx.now()
    world = in_process_world()
    try:
        result = await run_pipeline(
            notebook, world, flow_id=ref.flow_id, version=ref.version, sandbox=ctx.sandbox
        )
    finally:
        await world.aclose()
    status = result.status if result.passed else FlowRunStatus.FAILED
    summary = result.summary
    if result.refused:
        refused = ", ".join(f"{k} {v}" for k, v in sorted(result.refused.items()))
        summary = f"refused records: {refused}"[:500]
    run = flow_store.RunRecord(
        flow_id=ref.flow_id,
        version=ref.version,
        environment=RunEnvironment.TEST,
        started_at=started,
        ended_at=max(ctx.now(), started),
        status=status,
        input_count=result.items,
        output_count=result.records,
        rejected_count=result.rejected + sum(result.refused.values()),
        error_summary=summary,
    )
    async with ctx.sessions() as session, session.begin():
        await flow_store.insert_run(session, run)
    return status


async def _gold_pipeline(
    ctx: JobContext, notebook: NotebookUnderTest, ref: VersionRef
) -> FlowRunStatus:
    """A Gold notebook's TEST pipeline (NB-040): its inputs' Silver notebooks, read from
    their home folders at the version's commit, on a fresh TEST tenant's reads, then the
    Gold notebook on that Silver; one ``flow_runs`` row (TEST, counts only). A record the
    contract refuses fails the run."""
    from vibesoar_worker.connectors.scenarios import in_process_world
    from vibesoar_worker.notebooks.gold_pipeline import run_gold_pipeline

    started = ctx.now()

    async def folders(capability: Capability) -> CapabilityFolder:
        return await read_commit(ctx.repository, ref.commit_sha, capability)

    result = await run_gold_pipeline(notebook, folders, in_process_world, sandbox=ctx.sandbox)
    status = result.status if result.passed else FlowRunStatus.FAILED
    summary = result.summary
    if result.refused:
        refused = ", ".join(f"{k} {v}" for k, v in sorted(result.refused.items()))
        summary = f"refused records: {refused}"[:500]
    run = flow_store.RunRecord(
        flow_id=ref.flow_id,
        version=ref.version,
        environment=RunEnvironment.TEST,
        started_at=started,
        ended_at=max(ctx.now(), started),
        status=status,
        input_count=result.inputs,
        output_count=result.records,
        rejected_count=sum(result.refused.values()),
        error_summary=None if status is FlowRunStatus.SUCCEEDED else summary,
    )
    async with ctx.sessions() as session, session.begin():
        await flow_store.insert_run(session, run)
    log.info(
        "gold test pipeline",
        notebook=notebook.notebook_id,
        version=ref.version,
        status=status.value,
        inputs=result.inputs,
        records=result.records,
    )
    return status


_CONTEXT: list[JobContext] = []


def worker_context() -> JobContext:
    if not _CONTEXT:
        _CONTEXT.append(
            JobContext(connector_scenarios.worker_sessions(), RepositorySettings().open())
        )
    return _CONTEXT[0]


def _runs(notebook_id: str, run_ids: list[str]) -> RunsJob | None:
    try:
        return RunsJob.model_validate({"notebook_id": notebook_id, "run_ids": run_ids})
    except ValidationError:
        log.warning("notebook job rejected")
        return None


def _version(notebook_id: str, version: int) -> VersionJob | None:
    try:
        return VersionJob.model_validate({"notebook_id": notebook_id, "version": version})
    except ValidationError:
        log.warning("notebook job rejected")
        return None


async def run_tests_task(notebook_id: str, run_ids: list[str]) -> None:
    job = _runs(notebook_id, run_ids)
    if job is not None:
        await execute_test_runs(
            worker_context(), job.notebook_id, [uuid.UUID(i) for i in job.run_ids]
        )


async def run_scenarios_task(notebook_id: str, run_ids: list[str]) -> None:
    job = _runs(notebook_id, run_ids)
    if job is not None:
        await execute_scenario_runs(
            worker_context(), job.notebook_id, [uuid.UUID(i) for i in job.run_ids]
        )


async def test_version_task(notebook_id: str, version: int) -> None:
    job = _version(notebook_id, version)
    if job is not None:
        await unit_test_flow_version(worker_context(), job.notebook_id, job.version)


async def run_test_pipeline_task(notebook_id: str, version: int) -> None:
    job = _version(notebook_id, version)
    if job is not None:
        await run_flow_test_pipeline(worker_context(), job.notebook_id, job.version)


def register_tasks(app: procrastinate.App | None = None) -> None:
    """Register the four tasks on the worker's app (idempotent)."""
    if app is None:
        from vibesoar_worker.app import app as worker_app

        app = worker_app
    if TESTS_TASK not in app.tasks:
        app.task(name=TESTS_TASK, queue=QUEUE)(run_tests_task)
    if SCENARIOS_TASK not in app.tasks:
        app.task(name=SCENARIOS_TASK, queue=QUEUE)(run_scenarios_task)
    if TEST_VERSION_TASK not in app.tasks:
        app.task(name=TEST_VERSION_TASK, queue=QUEUE)(test_version_task)
    if PIPELINE_TASK not in app.tasks:
        app.task(name=PIPELINE_TASK, queue=QUEUE)(run_test_pipeline_task)


__all__ = [
    "PIPELINE_TASK",
    "QUEUE",
    "SCENARIOS_TASK",
    "TESTS_TASK",
    "TEST_VERSION_TASK",
    "JobContext",
    "NotebookTestOutcome",
    "RunsJob",
    "ScenarioChildJob",
    "VersionJob",
    "execute_scenario_runs",
    "execute_test_runs",
    "register_tasks",
    "run_flow_test_pipeline",
    "run_scenario_child",
    "scenario_child_job",
    "scenario_child_main",
    "unit_test_flow_version",
]
