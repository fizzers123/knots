"""Run a flow version: read it from its commit, check both hashes, run it in the sandbox,
validate what it emits, and record the run (counts only).

Before **every** run, and before every test, the notebook and the test file are read from
the version's commit (never from a working copy) and their SHA-256 compared with the
hashes registered for the version. A mismatch, an unreadable repository, a notebook that
fails the static checks or parameters that do not match the ``parameters`` cell fail
the run before a kernel starts. So does a process close to its file descriptor limit
(``SandboxUnavailable: fd_budget``); a run that runs out of descriptors (or memory, or
processes) on the way fails as ``SandboxUnavailable: <errno>``. Either way only that run
fails, it is recorded, and the next run starts normally once resources are back.
"""

import asyncio
import json
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol, runtime_checkable

import zmq
from knots.notebook import Notebook, NotebookError, ParameterError, sha256
from knots.repository import NOTEBOOK, TEST, FlowRepository, LocalGitRepository, RepositoryError
from pydantic import Field, JsonValue, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.flows import FlowRunStatus, FlowTestReport, RunEnvironment
from vibesoar_policy.classification import rank
from vibesoar_worker.flows import store
from vibesoar_worker.flows.lookups import LookupSource, no_lookups, scope_for
from vibesoar_worker.flows.metrics import fd_budget_refusal
from vibesoar_worker.flows.records import JsonObject, RunSink
from vibesoar_worker.flows.sandbox import (
    RunStatus,
    SandboxSettings,
    error_summary,
    execute_notebook,
    resource_summary,
    run_flow_test,
)
from vibesoar_worker.flows.store import RunRecord, VersionRef

Clock = Callable[[], datetime]


@runtime_checkable
class PathReader(Protocol):
    """A repository that also reads files by path (``knots.repository.ContentRepository``):
    the notebook versions of the flow kinds live in ``capabilities/`` (ND13)."""

    def read_path(self, commit: str, path: str) -> bytes: ...


class _InFlight:
    """Recorded PROD runs in progress in this process (every loop and thread). Shadow
    candidates start only while few are (``shadow.ShadowSettings.max_prod_runs``), so
    they never compete with PROD for the sandbox's memory, CPU and descriptors (LR-7)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._count = 0

    @property
    def count(self) -> int:
        return self._count

    def __enter__(self) -> None:
        with self._lock:
            self._count += 1

    def __exit__(self, *_exc: object) -> None:
        with self._lock:
            self._count -= 1


PROD_IN_FLIGHT = _InFlight()


def utcnow() -> datetime:
    return datetime.now(UTC)


class RepositorySettings(BaseSettings):
    """``VIBESOAR_FLOWS_*``: where the flow repository is (the local git mock)."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_FLOWS_", env_file=".env", extra="ignore", frozen=True
    )

    repository: Path = Path()
    """The git repository; flows live in ``<repository>/<folder>/<flow id>/``."""
    branch: str = Field(default="main", max_length=200)
    folder: str = Field(default="flows", pattern=r"^[a-z][a-z0-9_-]{0,63}$")

    def open(self) -> LocalGitRepository:
        return LocalGitRepository(self.repository, branch=self.branch, subdir=self.folder)


class FlowFilesError(Exception):
    """The version's files cannot be used; ``summary`` says why, without content."""

    def __init__(self, summary: str) -> None:
        super().__init__(summary)
        self.summary = summary


@dataclass
class RunOutcome:
    record: RunRecord
    sink: RunSink
    executed: bool
    """A kernel ran the notebook (it may still have failed)."""
    run_id: uuid.UUID | None = None
    """The ``flow_runs`` row, when the run was recorded."""


def _read_first(reader: PathReader, commit: str, paths: tuple[str | None, ...]) -> bytes:
    """The notebook at the first of ``paths`` the commit holds (FT-012: its kind's folder,
    then the flat path of a commit from before the move). Raises ``RepositoryError``."""
    error: RepositoryError | None = None
    for path in paths:
        if path is None:
            continue
        try:
            return reader.read_path(commit, path)
        except RepositoryError as found:
            error = found
    raise error or RepositoryError("no notebook path")


@dataclass
class FlowRunner:
    sessions: async_sessionmaker[AsyncSession]
    repository: FlowRepository
    sandbox: SandboxSettings = field(default_factory=SandboxSettings)
    now: Clock = utcnow
    shadow: bool = True
    """Offer recorded, successful PROD runs to running shadow runs (``shadow.TAP``,
    LV-012). Scenario runs switch it off; the tap itself never slows or fails PROD."""

    async def files(self, ref: VersionRef) -> tuple[bytes, bytes]:
        """Notebook and test at the version's commit, both hashes checked. A notebook
        version of a flow kind (ND13) is read from its capability folder; that needs a
        repository that reads by path (``ContentRepository.read_path``, as the git one)."""
        try:
            if ref.notebook_path is not None and ref.test_path is not None:
                if not isinstance(self.repository, PathReader):
                    raise RepositoryError("the repository reads no paths")
                reader = self.repository
                paths = (ref.notebook_path, ref.legacy_notebook_path)
                notebook, test = await asyncio.gather(
                    asyncio.to_thread(_read_first, reader, ref.commit_sha, paths),
                    asyncio.to_thread(reader.read_path, ref.commit_sha, ref.test_path),
                )
            else:
                notebook, test = await asyncio.gather(
                    asyncio.to_thread(self.repository.read, ref.commit_sha, ref.flow_id, NOTEBOOK),
                    asyncio.to_thread(self.repository.read, ref.commit_sha, ref.flow_id, TEST),
                )
        except RepositoryError:
            raise FlowFilesError(error_summary("RepositoryUnavailable")) from None
        if sha256(notebook) != ref.notebook_sha256 or sha256(test) != ref.test_sha256:
            raise FlowFilesError(error_summary("HashMismatch"))
        return notebook, test

    async def run(
        self,
        ref: VersionRef,
        environment: RunEnvironment,
        batch: list[JsonObject],
        *,
        parameters: JsonObject | None = None,
        lookups: LookupSource | None = None,
        record: bool = True,
        cap: Classification | None = None,
        sandbox: SandboxSettings | None = None,
    ) -> RunOutcome:
        """Run ``ref`` once on ``batch``. ``parameters`` may name more than the notebook
        declares (the worker's standard context); only declared names are passed, each
        checked against the type of its default. ``cap`` lowers the lookup cap of a PROD
        run below the notebook's own (a shadow candidate gets the PROD version's, LR-2);
        it never raises it. ``sandbox`` replaces the runner's limits for this run."""
        if environment is RunEnvironment.PROD and record:
            with PROD_IN_FLIGHT:
                return await self._run(
                    ref, environment, batch, parameters, lookups, record, cap, sandbox
                )
        return await self._run(ref, environment, batch, parameters, lookups, record, cap, sandbox)

    async def _run(
        self,
        ref: VersionRef,
        environment: RunEnvironment,
        batch: list[JsonObject],
        parameters: JsonObject | None,
        lookups: LookupSource | None,
        record: bool,
        cap_limit: Classification | None,
        sandbox: SandboxSettings | None,
    ) -> RunOutcome:
        """Run the version once in the sandbox and record the run.

        The descriptor budget is checked before the git read, which needs descriptors too.
        The shadow tap is imported here, not at the top: the shadow module imports this one.
        """
        limits = sandbox if sandbox is not None else self.sandbox
        started = self.now()
        sink = RunSink.for_batch(batch)
        status, summary, executed = FlowRunStatus.FAILED, None, False
        cap = Classification.INTERNAL
        try:
            refused = fd_budget_refusal(limits.fd_reserve)
            if refused is not None:
                raise FlowFilesError(refused)
            notebook_bytes, _ = await self.files(ref)
            notebook = Notebook.parse(notebook_bytes)
            if notebook.lint():
                raise FlowFilesError(error_summary("LintFailed"))
            declared = notebook.parameter_defaults()
            given = {k: v for k, v in (parameters or {}).items() if k in declared}
            checked = notebook.check_parameters(given)
            if environment is RunEnvironment.PROD:
                cap = Classification(notebook.max_classification())
                if cap_limit is not None and rank(cap_limit) < rank(cap):
                    cap = cap_limit
            handler = (lookups or no_lookups())(scope_for(batch, cap))
            execution = await execute_notebook(
                notebook_bytes,
                notebook,
                batch=batch,
                parameters=checked,
                sink=sink,
                lookups=handler,
                settings=limits,
            )
            executed = True
            status = {
                RunStatus.SUCCEEDED: FlowRunStatus.SUCCEEDED,
                RunStatus.FAILED: FlowRunStatus.FAILED,
                RunStatus.TIMED_OUT: FlowRunStatus.TIMED_OUT,
            }[execution.status]
            summary = execution.error_summary
        except FlowFilesError as error:
            summary = error.summary
        except NotebookError:
            summary = error_summary("NotebookInvalid")
        except ParameterError:
            summary = error_summary("ParameterError")
        except (OSError, zmq.ZMQError) as error:
            summary = resource_summary(error)
        if sink.rejected and status is FlowRunStatus.SUCCEEDED:
            parts = ", ".join(f"{k} {v}" for k, v in sorted(sink.reasons.items()))
            summary = f"rejected records: {parts}"[:500]
        ended = max(self.now(), started)
        run = RunRecord(
            flow_id=ref.flow_id,
            version=ref.version,
            environment=environment,
            started_at=started,
            ended_at=ended,
            status=status,
            input_count=len(batch),
            output_count=sink.output_count,
            rejected_count=sink.rejected,
            error_summary=summary,
        )
        run_id = None
        if record:
            async with self.sessions() as session, session.begin():
                run_id = await store.insert_run(session, run)
            if (
                self.shadow
                and environment is RunEnvironment.PROD
                and status is FlowRunStatus.SUCCEEDED
            ):
                from vibesoar_worker.flows.shadow import TAP

                await TAP.offer(self, ref, batch, sink, parameters=parameters, cap=cap)
        return RunOutcome(run, sink, executed, run_id)

    async def test(self, ref: VersionRef) -> FlowTestReport:
        """Run the version's test in the sandbox; a run without a valid report fails."""
        ran_at = self.now()
        refused = fd_budget_refusal(self.sandbox.fd_reserve)
        if refused is not None:
            return failed_report(refused, ran_at)
        try:
            notebook, test = await self.files(ref)
        except FlowFilesError as error:
            return failed_report(error.summary, ran_at)
        outcome = await run_flow_test(notebook, test, settings=self.sandbox)
        return report_of(outcome.report, outcome.error_summary, ran_at)

    async def test_and_store(self, flow_id: str, number: int) -> FlowTestReport | None:
        async with self.sessions() as session, session.begin():
            ref = await store.version(session, flow_id, number)
        if ref is None:
            return None
        report = await self.test(ref)
        async with self.sessions() as session, session.begin():
            await store.store_report(session, flow_id, number, report)
        return report


def failed_report(summary: str, ran_at: datetime) -> FlowTestReport:
    return FlowTestReport(
        passed=False, tests_run=0, coverage_percent=0.0, summary=summary, ran_at=ran_at
    )


def report_of(raw: JsonObject | None, summary: str | None, ran_at: datetime) -> FlowTestReport:
    """The runner's report validated as ``FlowTestReport``; anything else is a failure."""
    if raw is None:
        return failed_report(summary or error_summary("NoReport"), ran_at)
    try:
        payload: dict[str, JsonValue] = {**raw, "ranAt": ran_at.isoformat()}
        return FlowTestReport.model_validate_json(json.dumps(payload))
    except ValidationError:
        return failed_report(error_summary("InvalidReport"), ran_at)
