"""The kernels of Bronze notebook candidates in TEST: read and request shadows (NB-023,
ADR 0018 K7, ADR 0021 section 6).

While a Bronze intake or requests notebook is ``in_test``, NB-015's deploy-test opens one
``running`` ``read`` row of ``connector_shadow_runs`` on its ``<capability>--<stem>`` row
against the PROD version (which may be the source's connector definition). This module
runs the candidate; :mod:`vibesoar_worker.connectors.shadow` decides when, compares and
counts:

- :func:`running_candidates` reads those rows (system scope), :func:`load_candidate` reads
  the notebook at its commit from the content repository, checks the notebook's hash and
  the compiled definition's hash against the row (fail closed: a candidate that does not
  verify never runs) and gives a :class:`CandidateSpec`;
- :class:`NotebookShadows` keeps one :class:`ShadowKernel` per candidate and hands the
  recorder a :class:`~vibesoar_worker.connectors.shadow.NotebookReadCandidate` or a
  :class:`~vibesoar_worker.connectors.shadow.RequestCandidate`;
- the candidate's broker is ``read_only`` and sends a non-``GET`` read only when the
  version's own read purity check proved it on its commit (:func:`proofs`, the broker
  factory's ``proven`` argument, CG7, NB-025): every query of a product that answers
  queries on a ``POST`` needs it;
- a candidate tick runs in **its own sandboxed kernel** (``knots.sandbox kernel``, the
  confinement of NB-014), never in the PROD kernel, with a :class:`SealingPort`: every
  fetch goes through the candidate's own broker (``read_only``) and is **sealed with step
  ``shadow``** before the kernel sees it (ND3). Nothing it fetched is delivered: no
  outcome, no signal, no entity, no work item. A cursor it proposes beyond what it sealed
  is refused (``cursor_ahead``) and the tick counts as an error;
- :func:`observe_requests` is the kernel host's observer for a requests kernel's PROD
  answers (its cited ids go to the request shadow, in the process that holds the PROD
  kernel; the API never runs one, K4).

A candidate kernel is not a host's kernel: it takes no lease, serves no kernel call, has
no queue and shows in none of the host's metrics. It starts at its first shadow tick, one
tick at a time (a tick that finds it busy does not run), is killed after a missed tick, a
broken channel or the RSS limit (and starts again at the next shadow tick), stops after
``VIBESOAR_KERNELS_IDLE_MINUTES`` without a tick, and is replaced when its version or file
changes. Its limits are the host's (``VIBESOAR_KERNELS_*``).

Nothing here logs a value: notebook ids, versions, counts and codes only.
"""

import asyncio
import contextlib
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final
from uuid import UUID

import structlog
from knots.protocol import Kind, TickOperation
from knots.repository import ContentRepository
from prometheus_client import Counter
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk import ConnectorEvent, InventoryItem
from vibesoar_connector_sdk.broker import Inputs, RequestBroker
from vibesoar_connector_sdk.broker.seal import (
    Build,
    SealedRead,
    SealedSet,
    Sealer,
    SealFailedError,
    SealSink,
)
from vibesoar_connector_sdk.content import DefinitionRefusedError
from vibesoar_connector_sdk.errors import (
    ConnectorError,
    RateLimitedError,
    RetryableConnectorError,
)
from vibesoar_connector_sdk.plan import CompiledDefinition, RecordMapping
from vibesoar_contracts.connector_content import (
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorVersionStatus,
)
from vibesoar_contracts.layers import BronzeStep
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_db import models as db
from vibesoar_worker.connectors import budgets as rate_budgets
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.replay import stored_compiled
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.kernels.channel import Done, ProtocolError
from vibesoar_worker.kernels.process import KernelProcess, KernelStartError
from vibesoar_worker.kernels.settings import KernelSettings
from vibesoar_worker.kernels.spec import KernelKind, KernelSpec, SpecError
from vibesoar_worker.kernels.tick import (
    Code,
    Fetched,
    JsonObject,
    PortRefusedError,
    Query,
    TickOutcome,
    TickPort,
    TickRequest,
    TickStatus,
)
from vibesoar_worker.notebooks.folder import NotebookFilesError, notebook_at

log = structlog.get_logger(__name__)

SEPARATOR: Final = "--"
"""``<capability>--<stem>``: a notebook's ``connector_versions`` id (NB-015's storage)."""
SHADOW_KINDS: Final = frozenset({NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS})

SHADOW_TICKS: Final = Counter(
    "knots_shadow_ticks_total",
    "Candidate ticks of Bronze notebooks in TEST, by kind and outcome (done, failed, or the "
    "code of a tick that did not run).",
    ["kind", "outcome"],
)


class ShadowTickError(Exception):
    """A candidate tick that did not finish: ``code`` only, never a value."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class _Plan:
    base_path: str
    mapping: RecordMapping | None
    inventory: bool


def _plans(compiled: CompiledDefinition) -> dict[str, _Plan]:
    """The list reads a notebook of ``compiled`` may fetch, by request name."""
    found: dict[str, _Plan] = {}
    for block in (compiled.source, compiled.connector):
        if block is None:
            continue
        if block.events is not None:
            found[block.events.request] = _Plan(block.base_path, block.events.record, False)
        if block.inventory is not None:
            found[block.inventory.request] = _Plan(block.base_path, block.inventory.record, True)
    connector = compiled.connector
    if connector is not None:
        for request in connector.queries.values():
            found.setdefault(request, _Plan(connector.base_path, None, False))
    return found


def _moment(text: JsonValue) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        found = datetime.fromisoformat(text)
    except ValueError:
        return None
    return found if found.tzinfo is not None else None


class SealingPort(TickPort):
    """One candidate tick's port: ``fetch`` sends the declared request through the
    candidate's broker and seals every item (``step``, by default ``shadow``) before the
    kernel gets the delivered ones. Keeps what the comparison needs: the delivered events
    and inventory items, the hash of every sealed id. ``advance`` refuses a cursor beyond
    the newest sealed item (``cursor_ahead``); nothing is ever committed.

    Also the PROD port of the tests (step ``intake``): the same sealing as NB-021's.
    The candidate draws from PROD's rate budgets of its source (NB-094), and a ``since``
    other than the request's is refused (``cursor_ahead``): the cursor is KNOTS' (ND5,
    NB-080)."""

    def __init__(
        self,
        compiled: CompiledDefinition,
        broker: RequestBroker,
        sealer: Sealer,
        request: TickRequest,
        *,
        step: BronzeStep = BronzeStep.SHADOW,
        budgets: rate_budgets.RateBudgets | None = None,
    ) -> None:
        self._compiled = compiled
        self._broker = broker
        self._sealer = sealer
        self._request = request
        self._step = step
        self._budgets = budgets if budgets is not None else rate_budgets.current()
        self._slot: rate_budgets.Slot | None = None
        self._plans = _plans(compiled)
        self.reads: list[SealedSet] = []
        self.events: list[ConnectorEvent] = []
        self.inventory: list[InventoryItem] = []
        self.hashes: dict[str, str] = {}
        self.advanced: str | None = None
        self.refused: str | None = None

    def __repr__(self) -> str:
        return f"SealingPort(step={self._step.value}, reads={len(self.reads)})"

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        plan = self._plans.get(name)
        if plan is None:
            raise PortRefusedError("not_offered")
        query = self._request.query
        try:
            self._slot = await self._budgets.slot(
                self._compiled.id, name, query.kind if query is not None else None
            )
        except rate_budgets.RateBudgetSkippedError:
            self.refused = rate_budgets.RATE_BUDGET
            raise PortRefusedError(rate_budgets.RATE_BUDGET) from None
        try:
            if plan.mapping is not None:
                since = _moment(params.get("since"))
                if "since" in params and since != _moment(self._request.since):
                    self.refused = "cursor_ahead"
                    raise PortRefusedError("cursor_ahead")
                inputs = Inputs(cursor_since=since) if since is not None else Inputs()
                if plan.inventory:
                    built_inventory = await self._collect(
                        name, inputs, plan, self._sealer.inventory(plan.mapping)
                    )
                    self.inventory.extend(built_inventory.value)
                    return self._wire(name, built_inventory, list(built_inventory.value))
                built_events = await self._collect(
                    name, inputs, plan, self._sealer.events(plan.mapping)
                )
                self.events.extend(built_events.value)
                return self._wire(name, built_events, list(built_events.value))
            kind = query.kind if query is not None else name
            inputs = Inputs(params=dict(query.params) if query is not None else {}, query_kind=kind)
            raw = await self._collect(name, inputs, plan, self._sealer.raw(kind))
            return self._wire(name, raw, list(raw.value))
        except SealFailedError:
            self.refused = "seal_failed"
            raise PortRefusedError("seal_failed") from None
        except RateLimitedError as error:
            if self._slot is not None:
                self._slot.throttled(error.retry_after_seconds)
            raise PortRefusedError("rate_limited") from None
        except RetryableConnectorError:
            raise PortRefusedError("unavailable") from None
        except ConnectorError:
            raise PortRefusedError("invalid_response") from None

    async def _collect[T](
        self, name: str, inputs: Inputs, plan: _Plan, build: Build[T]
    ) -> SealedRead[list[T]]:
        read = await self._sealer.collect(
            self._broker.reader(),
            name,
            inputs,
            base_path=plan.base_path,
            step=self._step,
            build=build,
        )
        if self._slot is not None:
            self._slot.pages(read.pages)
        self.reads.append(read.sealed)
        for entry in read.sealed.entries:
            self.hashes[str(entry.item_id)] = entry.sha256
        return read

    def _wire(
        self,
        name: str,
        read: SealedRead[list[ConnectorEvent]]
        | SealedRead[list[InventoryItem]]
        | SealedRead[list[dict[str, JsonValue]]],
        values: Sequence[ConnectorEvent | InventoryItem | dict[str, JsonValue]],
    ) -> Fetched:
        items: list[JsonObject] = []
        for entry, value in zip(read.sealed.delivered(), values, strict=True):
            record: JsonValue = None
            data: JsonValue
            if isinstance(value, ConnectorEvent):
                data = dict(value.payload)
                record = value.model_dump(mode="json", by_alias=True, exclude={"payload"})
            elif isinstance(value, InventoryItem):
                data = value.model_dump(mode="json", by_alias=True)
                record = data
            else:
                data = value
            items.append(
                {
                    "id": str(entry.item_id),
                    "sha256": entry.sha256,
                    "request": name,
                    "data": data,
                    "record": record,
                }
            )
        return Fetched(items, truncated=read.truncated)

    def newest(self) -> datetime | None:
        times = [t for t in (s.newest() for s in self.reads) if t is not None]
        return max(times) if times else None

    async def advance(self, to: str) -> None:
        proposed = _moment(to)
        newest = self.newest()
        if proposed is None or newest is None or proposed > newest:
            self.refused = "cursor_ahead"
            raise PortRefusedError("cursor_ahead")
        self.advanced = to

    def summary(self) -> JsonObject:
        """Counts only (a candidate's tick never leaves this process)."""
        return {
            "fetches": len(self.reads),
            "sealed": sum(len(s.entries) for s in self.reads),
            "delivered": sum(len(s.delivered()) for s in self.reads),
        }


def _outcome(kernel_id: str, done: Done, seconds: float, port: TickPort) -> TickOutcome:
    state = done.state
    return TickOutcome(
        kernel_id=kernel_id,
        status=TickStatus.DONE if done.error is None else TickStatus.FAILED,
        number=state.number,
        error=done.error,
        advanced=state.advanced,
        answer=state.answer,
        fetched=tuple(state.fetched),
        seconds=seconds,
        port=port.summary(),
    )


class ShadowKernel:
    """The sandboxed kernel of one candidate version: started at its first tick, one tick
    at a time, killed after a missed tick, a broken channel or the RSS limit."""

    def __init__(
        self,
        spec: KernelSpec,
        settings: KernelSettings,
        sandbox: SandboxSettings | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.spec = spec
        self._settings = settings
        self._sandbox = sandbox
        self._clock = clock
        self._process: KernelProcess | None = None
        self._lock = asyncio.Lock()
        self.last_used = clock()
        self.ticks = 0

    def __repr__(self) -> str:
        return f"ShadowKernel({self.spec.notebook_id!r}, version={self.spec.version})"

    @property
    def running(self) -> bool:
        return self._process is not None and self._process.alive

    @property
    def pid(self) -> int | None:
        return self._process.pid if self._process is not None and self._process.alive else None

    def idle(self) -> bool:
        return (
            not self._lock.locked()
            and self._clock() - self.last_used >= self._settings.idle_minutes * 60
        )

    async def tick(
        self,
        request: TickRequest,
        port: TickPort,
        timeout: float,  # noqa: ASYNC109 - the candidate tick's own deadline
    ) -> TickOutcome:
        kernel_id = self.spec.kernel_id
        if self._lock.locked():
            return TickOutcome.not_run(kernel_id, Code.KERNEL_BUSY)
        async with self._lock:
            self.last_used = self._clock()
            try:
                return await self._tick(request, port, timeout)
            finally:
                self.last_used = self._clock()

    async def _tick(
        self,
        request: TickRequest,
        port: TickPort,
        timeout: float,  # noqa: ASYNC109 - the candidate tick's own deadline
    ) -> TickOutcome:
        kernel_id = self.spec.kernel_id
        if self._process is not None and not self._process.alive:
            await self._kill()
        if self._process is None:
            process = KernelProcess(self.spec, self._settings, self._sandbox)
            try:
                await process.start()
            except KernelStartError as error:
                log.warning(
                    "kernels.shadow_start_failed",
                    notebook=self.spec.notebook_id,
                    version=self.spec.version,
                    code=error.code,
                )
                return TickOutcome.not_run(kernel_id, Code.KERNEL_UNAVAILABLE)
            self._process = process
        process = self._process
        started = time.monotonic()
        try:
            done = await process.tick(request, port, timeout)
        except TimeoutError:
            await self._kill()
            return TickOutcome.not_run(kernel_id, Code.TICK_TIMEOUT, time.monotonic() - started)
        except ProtocolError:
            await self._kill()
            return TickOutcome.not_run(kernel_id, Code.KERNEL_LOST, time.monotonic() - started)
        self.ticks += 1
        outcome = _outcome(kernel_id, done, time.monotonic() - started, port)
        rss = process.rss_bytes()
        if rss is not None and rss > self._settings.rss_limit_bytes:
            log.warning("kernels.shadow_memory_limit", notebook=self.spec.notebook_id)
            await self._kill()
        return outcome

    async def _kill(self) -> None:
        process, self._process = self._process, None
        if process is not None:
            await process.close()

    async def aclose(self) -> None:
        """Stop the kernel (``stop``, then a kill); waits for a tick in progress."""
        async with self._lock:
            process, self._process = self._process, None
            if process is not None:
                await process.stop()


@dataclass(frozen=True)
class CandidateSpec:
    """One Bronze notebook version in TEST and the PROD version its shadow runs against."""

    version_id: UUID
    prod_version_id: UUID
    kernel: KernelSpec
    compiled: CompiledDefinition = field(repr=False)
    proven: frozenset[str] = frozenset()
    """The requests this version's own read purity check proved (CG7, NB-025): the only
    non-``GET`` reads its read-only broker sends (the broker factory's second argument)."""

    def __post_init__(self) -> None:
        if self.kernel.kind not in (KernelKind.INTAKE, KernelKind.REQUESTS):
            raise SpecError("only Bronze intake and requests notebooks have this shadow")
        if self.kernel.meta.source is None or self.kernel.meta.source != self.compiled.id:
            raise SpecError("the compiled definition is not the notebook's source")

    @property
    def notebook_id(self) -> str:
        return self.kernel.notebook_id

    @property
    def version(self) -> int:
        return self.kernel.version

    @property
    def source_id(self) -> str:
        return self.compiled.id

    @property
    def kind(self) -> KernelKind:
        return self.kernel.kind

    def same_run(self, other: "CandidateSpec") -> bool:
        return (
            self.prod_version_id == other.prod_version_id
            and self.kernel.same_run(other.kernel)
            and self.compiled == other.compiled
            and self.proven == other.proven
        )


@dataclass
class CandidateRuntime:
    """A candidate's kernel with its broker and sealer: the
    :class:`~vibesoar_worker.connectors.shadow.NotebookReader` and
    :class:`~vibesoar_worker.connectors.shadow.NotebookAnswerer` the recorder calls."""

    spec: CandidateSpec
    kernel: ShadowKernel
    broker: RequestBroker
    sealer: Sealer
    timeout_seconds: float
    budgets: rate_budgets.RateBudgets | None = None
    """The rate budgets the candidate draws from: its PROD runtime's (NB-094)."""

    def __repr__(self) -> str:
        return f"CandidateRuntime({self.spec.notebook_id!r}, version={self.spec.version})"

    async def _tick(self, request: TickRequest) -> tuple[SealingPort, TickOutcome]:
        port = SealingPort(
            self.spec.compiled, self.broker, self.sealer, request, budgets=self.budgets
        )
        outcome = await self.kernel.tick(request, port, self.timeout_seconds)
        label = outcome.status.value if outcome.code is None else outcome.code.value
        SHADOW_TICKS.labels(self.spec.kind.value, label).inc()
        if outcome.status is not TickStatus.DONE:
            code = (
                outcome.error.code
                if outcome.error is not None
                else (outcome.code.value if outcome.code is not None else "not_run")
            )
            raise ShadowTickError(code)
        return port, outcome

    async def read_events(self, since: datetime) -> list[ConnectorEvent]:
        port, _ = await self._tick(TickRequest(TickOperation.EVENTS, since=since.isoformat()))
        return port.events

    async def read_inventory(self) -> list[InventoryItem]:
        port, _ = await self._tick(TickRequest(TickOperation.INVENTORY))
        return port.inventory

    async def answer(self, kind: str, params: Mapping[str, JsonValue]) -> dict[str, str]:
        request = TickRequest(TickOperation.QUERY, query=Query(kind, dict(params)))
        port, outcome = await self._tick(request)
        answer = outcome.answer
        if answer is None:
            raise ShadowTickError("answer_missing")
        return {ref: port.hashes[ref] for ref in answer.refs if ref in port.hashes}

    async def answer_records(
        self, kind: str, params: Mapping[str, JsonValue]
    ) -> list[dict[str, JsonValue]]:
        """The candidate's records for one query a connector PROD answered (NB-025,
        :class:`~vibesoar_worker.connectors.shadow.NotebookRecordAnswerer`): compared with
        the connector's records, never kept and never returned to anyone."""
        request = TickRequest(TickOperation.QUERY, query=Query(kind, dict(params)))
        _, outcome = await self._tick(request)
        answer = outcome.answer
        if answer is None:
            raise ShadowTickError("answer_missing")
        return [dict(record) for record in answer.records]


type BrokerFactory = Callable[[CompiledDefinition, frozenset[str]], RequestBroker]
"""The candidate's broker: its compiled definition on the source's instance, ``read_only``,
with the requests its own read purity check proved (``CandidateSpec.proven``, CG7)."""


class NotebookShadows:
    """The candidate kernels of this process and the recorder they feed."""

    def __init__(
        self,
        recorder: shadow.ShadowRecorder,
        *,
        brokers: BrokerFactory,
        sink: SealSink,
        settings: KernelSettings | None = None,
        sandbox: SandboxSettings | None = None,
        clock: Callable[[], float] = time.monotonic,
        budgets: rate_budgets.RateBudgets | None = None,
    ) -> None:
        """``budgets``: the PROD runtime's rate budgets, which the candidates draw from
        (NB-094); ``None``: the process's."""
        self.recorder = recorder
        self._budgets = budgets
        self._brokers = brokers
        self._sink = sink
        self._settings = settings or KernelSettings()
        self._sandbox = sandbox
        self._clock = clock
        self._runtimes: dict[UUID, CandidateRuntime] = {}

    def __repr__(self) -> str:
        return f"NotebookShadows(candidates={len(self._runtimes)})"

    def runtime(self, version_id: UUID) -> CandidateRuntime | None:
        return self._runtimes.get(version_id)

    async def set_candidates(self, specs: Sequence[CandidateSpec]) -> None:
        """The candidates that should shadow now: new ones get a runtime, changed ones a
        new kernel, removed ones stop. One candidate per source and kind (the newest). A
        candidate without a broker never runs."""
        wanted: dict[tuple[str, KernelKind], CandidateSpec] = {}
        for spec in sorted(specs, key=lambda s: s.version):
            wanted[spec.source_id, spec.kind] = spec
        keep = {s.version_id: s for s in wanted.values()}
        for version_id, runtime in list(self._runtimes.items()):
            kept = keep.get(version_id)
            if kept is None or not runtime.spec.same_run(kept):
                del self._runtimes[version_id]
                await runtime.kernel.aclose()
        for version_id, spec in keep.items():
            if version_id in self._runtimes:
                continue
            try:
                broker = self._brokers(spec.compiled, spec.proven)
            except Exception as error:
                log.warning(
                    "kernels.shadow_broker_refused",
                    notebook=spec.notebook_id,
                    version=spec.version,
                    error_type=type(error).__name__,
                )
                continue
            if not broker.read_only:
                log.warning("kernels.shadow_broker_not_read_only", notebook=spec.notebook_id)
                continue
            self._runtimes[version_id] = CandidateRuntime(
                spec=spec,
                kernel=ShadowKernel(spec.kernel, self._settings, self._sandbox, clock=self._clock),
                broker=broker,
                sealer=Sealer(self._sink, connector_version=spec.version),
                timeout_seconds=self.recorder.settings.timeout_seconds,
                budgets=self._budgets,
            )
        self._publish()

    def _publish(self) -> None:
        reads: dict[str, shadow.NotebookReadCandidate] = {}
        requests: dict[str, shadow.RequestCandidate] = {}
        for runtime in self._runtimes.values():
            spec = runtime.spec
            if spec.kind is KernelKind.INTAKE:
                reads[spec.source_id] = shadow.NotebookReadCandidate(
                    spec.source_id,
                    spec.notebook_id,
                    spec.version_id,
                    spec.version,
                    spec.prod_version_id,
                    runtime,
                )
            else:
                requests[spec.source_id] = shadow.RequestCandidate(
                    spec.source_id,
                    spec.notebook_id,
                    spec.version_id,
                    spec.version,
                    spec.prod_version_id,
                    runtime,
                )
        self.recorder.set_notebook_candidates(reads, requests)

    async def sweep(self) -> None:
        """Stop the kernels idle for ``VIBESOAR_KERNELS_IDLE_MINUTES``; the next shadow
        tick starts them again."""
        for runtime in self._runtimes.values():
            if runtime.kernel.running and runtime.kernel.idle():
                await runtime.kernel.aclose()

    async def aclose(self) -> None:
        self.recorder.set_notebook_candidates({}, {})
        runtimes, self._runtimes = list(self._runtimes.values()), {}
        for runtime in runtimes:
            await runtime.kernel.aclose()

    async def refresh(self, session: AsyncSession, repository: ContentRepository) -> None:
        """One poll: the running shadows of the database, each candidate read at its commit
        and verified; a candidate that does not verify is left out, never half run. A
        candidate whose proof passed since it was loaded is loaded again, for a new
        broker."""
        rows = await running_candidates(session)
        specs: list[CandidateSpec] = []
        for row in rows:
            known = self._runtimes.get(row.version_id)
            if (
                known is not None
                and known.spec.prod_version_id == row.prod_version_id
                and known.spec.proven == row.proven
            ):
                specs.append(known.spec)
                continue
            try:
                specs.append(await load_candidate(repository, row))
            except CandidateRefusedError as error:
                log.warning(
                    "kernels.shadow_candidate_refused",
                    connector=row.connector_id,
                    version=row.version,
                    code=error.code,
                )
        await self.set_candidates(specs)


class CandidateRefusedError(Exception):
    """A candidate that cannot run: ``code`` only."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class CandidateRow:
    """A Bronze notebook version ``in_test`` with a running read shadow (ids and hashes)."""

    version_id: UUID
    connector_id: str
    version: int
    commit_sha: str | None
    content_sha256: str
    compiled: bytes | None = field(repr=False)
    """The stored compiled value in its canonical form (``replay.stored_compiled``)."""
    compiled_sha256: str | None
    prod_version_id: UUID
    proven: frozenset[str] = frozenset()
    """The request names of this version's passed read purity runs (:func:`proofs`)."""

    @property
    def notebook_id(self) -> str | None:
        capability, separator, stem = self.connector_id.partition(SEPARATOR)
        if not separator or not stem.startswith("bronze-"):
            return None
        return f"{capability}/{stem}"


async def running_candidates(session: AsyncSession) -> list[CandidateRow]:
    """Every Bronze notebook row ``in_test`` with a ``running`` ``read`` shadow."""
    found = await session.execute(
        select(db.ConnectorVersion, db.ConnectorShadowRun.prod_version_id)
        .join(db.ConnectorShadowRun, db.ConnectorShadowRun.version_id == db.ConnectorVersion.id)
        .where(
            db.ConnectorVersion.connector_id.like(f"%{SEPARATOR}bronze-%"),
            db.ConnectorVersion.status == ConnectorVersionStatus.IN_TEST,
            db.ConnectorShadowRun.kind == ConnectorShadowKind.READ,
            db.ConnectorShadowRun.status == ConnectorShadowStatus.RUNNING,
        )
        .order_by(db.ConnectorVersion.connector_id, db.ConnectorVersion.version)
        .execution_options(populate_existing=True)
    )
    versions = list(found)
    proven = await proofs(session, [v for v, _ in versions])
    rows: list[CandidateRow] = []
    for version, prod_id in versions:
        rows.append(
            CandidateRow(
                version_id=version.id,
                connector_id=version.connector_id,
                version=version.version,
                commit_sha=version.commit_sha,
                content_sha256=version.content_sha256,
                compiled=stored_compiled(version),
                compiled_sha256=version.compiled_sha256,
                prod_version_id=prod_id,
                proven=proven.get(version.id, frozenset()),
            )
        )
    return rows


async def proofs(
    session: AsyncSession, versions: Sequence[db.ConnectorVersion]
) -> dict[UUID, frozenset[str]]:
    """Per version, the request names its own read purity check proved (CG7, NB-025): the
    finished, passed ``read_purity`` runs of exactly that version row on its commit. A
    ``connector_scenario_runs`` row names no compiled hash; the version row's compiled
    value and hash are written once (``connector_versions_guard``), so the version id and
    its commit bind the proof to that compiled value. A run of another version (an earlier
    one of the same notebook too), of another commit, failed, errored or unfinished
    proves nothing."""
    commits = {v.id: v.commit_sha for v in versions if v.commit_sha is not None}
    if not commits:
        return {}
    found = await session.execute(
        select(
            db.ConnectorScenarioRun.version_id,
            db.ConnectorScenarioRun.commit_sha,
            db.ConnectorScenarioRun.request_names,
        ).where(
            db.ConnectorScenarioRun.version_id.in_(list(commits)),
            db.ConnectorScenarioRun.check == ConnectorScenarioCheck.READ_PURITY,
            db.ConnectorScenarioRun.status == ConnectorRunStatus.PASSED,
            db.ConnectorScenarioRun.finished_at.is_not(None),
        )
    )
    proven: dict[UUID, set[str]] = {}
    for version_id, commit_sha, names in found:
        if commits.get(version_id) == commit_sha:
            proven.setdefault(version_id, set()).update(names)
    return {k: frozenset(v) for k, v in proven.items()}


async def load_candidate(repository: ContentRepository, row: CandidateRow) -> CandidateSpec:
    """The candidate of ``row``: its notebook at its commit (hash checked), compiled again
    and equal to the row's compiled value (hash checked), as a kernel spec."""
    notebook_id = row.notebook_id
    if notebook_id is None or row.commit_sha is None:
        raise CandidateRefusedError("not_a_notebook")
    if row.compiled is None or row.compiled_sha256 is None:
        raise CandidateRefusedError("no_compiled_value")
    try:
        found = await notebook_at(
            repository, row.commit_sha, notebook_id, notebook_sha256=row.content_sha256
        )
    except NotebookFilesError as error:
        raise CandidateRefusedError(error.code) from None
    if found.kind not in SHADOW_KINDS or found.compilation.compilation is None:
        raise CandidateRefusedError("not_a_bronze_notebook")
    try:
        compiled = found.compilation.verify(row.compiled, row.compiled_sha256)
    except DefinitionRefusedError:
        raise CandidateRefusedError("compiled_mismatch") from None
    if found.compilation.compilation.sha256 != row.compiled_sha256:
        raise CandidateRefusedError("compiled_mismatch")
    try:
        kernel = KernelSpec(notebook_id=notebook_id, version=row.version, notebook=found.data)
        return CandidateSpec(
            row.version_id, row.prod_version_id, kernel, compiled, proven=row.proven
        )
    except SpecError:
        raise CandidateRefusedError("notebook_invalid") from None


def observe_requests(spec: KernelSpec, request: TickRequest, outcome: TickOutcome) -> None:
    """The kernel host's observer of a PROD tick (``KernelHost(observe=...)``): a requests
    kernel's answered query goes to the request shadow with the ids it cites. Never raises,
    never waits: the PROD call never depends on the shadow."""
    try:
        if (
            spec.meta.kind is not Kind.BRONZE_REQUESTS
            or outcome.status is not TickStatus.DONE
            or outcome.answer is None
            or request.query is None
            or spec.meta.source is None
        ):
            return
        cited: dict[str, str | None] = dict.fromkeys(outcome.answer.refs)
        shadow.after_query(spec.meta.source, request.query.kind, request.query.params, cited)
    except Exception as error:
        log.warning("kernels.shadow_observe_failed", error_type=type(error).__name__)


async def drain(shadows: NotebookShadows) -> None:
    """Wait for the candidate ticks in flight (tests, shutdown)."""
    with contextlib.suppress(Exception):
        await shadows.recorder.drain()


__all__ = [
    "SHADOW_TICKS",
    "BrokerFactory",
    "CandidateRefusedError",
    "CandidateRow",
    "CandidateRuntime",
    "CandidateSpec",
    "NotebookShadows",
    "SealingPort",
    "ShadowKernel",
    "ShadowTickError",
    "drain",
    "load_candidate",
    "observe_requests",
    "proofs",
    "running_candidates",
]
