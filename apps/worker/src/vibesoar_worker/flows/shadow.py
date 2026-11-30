"""Shadow runs (LIVE L7 level 3, ADR 0015): the candidate on real PROD batches, no effects.

While a version is ``in_test`` and an admin started a shadow run for it
(``startFlowShadowRun``, a ``running`` row in ``shadow_runs``), every PROD batch of its
flow is also given to the candidate in the flow sandbox:

- **Where:** :meth:`ShadowTap.offer` is called by ``FlowRunner.run`` after each recorded,
  successful PROD run (the intake's ``FlowNormaliser`` and the enrichment's
  ``FlowServiceLinker`` both go through it). It never raises and never waits for the
  candidate: which flows have a running shadow run is cached for
  ``refresh_seconds`` and read with a one-second budget; a matching batch is handed to a
  background task on the same event loop and ``offer`` returns. At most
  ``queue`` batches wait per process (more are dropped, not counted), one candidate runs
  at a time, each with its own timeout. PROD's own outcome is already final then.
- **What runs:** the candidate's commit, hashes checked, with PROD's parameters, **no
  lookups** and at most the **PROD version's classification cap** (never the cap its own
  notebook declares, LR-2), not recorded in ``flow_runs``. Its output is compared with
  PROD's and then dropped: nothing reaches the signal store, a work item, the inventory
  or a log.
- **Never at PROD's expense** (LR-7): a candidate starts only while fewer than
  ``max_prod_runs`` recorded PROD runs are in flight in the process and more than
  ``fd_reserve`` descriptors are left (a stricter reserve than PROD's), with its own
  memory limit; otherwise the batch is dropped (``vibesoar_flows_shadow_dropped_total``)
  and does not count. Candidates are always dropped first.
- **Decision flows** (SIMPLE S3): a decision is compared on its verdict, risk class,
  score bucket and finding kinds (``decision_view``), a detection on its rule and
  severity; never on exact scores, field values or messages.
- **What is kept:** per record ``same``, ``changed`` (with the **names** of the changed
  fields and a count each), ``new`` (only the candidate emitted it) or ``missing`` (only
  PROD emitted it); records are a batch item's outcome (signal, or "ignored"/"rejected"
  with its reason code), each emitted entity by its id, each context section by its kind.
  No value, sample or record leaves the sandbox run.
- **Published once, coarse** (LR-2): the totals add up on the row while the run runs,
  but nobody reads them then (the API shows zeros until ``completed``); at completion
  they are replaced by their order of magnitude (:func:`coarse`: 0, 1, 10, 100, ...), a
  failed run keeps none, and a candidate's failure is ``CandidateFailed: failed`` or
  ``... timed_out`` only (no exception name, cell or line it could choose). What a
  candidate can still signal is bounded per completed run (README, "Shadow runs").
- **Ends:** ``completed`` after ``batches_planned`` batches; ``failed`` when the candidate
  run fails or times out, when the candidate leaves TEST or PROD changes version, or
  after ``max_age_hours`` without enough batches (``vibesoar.flows.shadow_expire``).
- **Recorded runs** (LAYERS L8, ADR 0019 section 3.7, LY-020): a run with ``recorded``
  takes its batches from Bronze, not from this tap. :func:`active_shadows` leaves them
  out, so a live PROD batch never counts for a recorded run; ``vibesoar_worker.flows.replay``
  runs them with the same comparison (:func:`snapshot`, :func:`compare`,
  :func:`record_batch`), the same limits (:func:`candidate_limits`) and the same rule that
  PROD comes first (:func:`pressure`).
"""

import asyncio
import re
import time
import uuid
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Final

import structlog
from prometheus_client import Counter as MetricCounter
from pydantic import Field, JsonValue
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.content_tests import MAX_SUMMARY, ShadowFieldChange, ShadowRunStatus
from vibesoar_contracts.decisions import AssessmentRecord, ScoreRecord, VerdictRecord, score_bucket
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.flows import (
    IN_PROD_STATUSES,
    FlowRunStatus,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_db import models as db
from vibesoar_worker.flows.metrics import fd_soft_limit, open_fds
from vibesoar_worker.flows.records import JsonObject, RunSink
from vibesoar_worker.flows.store import VersionRef, version_ref
from vibesoar_worker.signals.normalisers import Status

if TYPE_CHECKING:
    from vibesoar_worker.flows.runner import FlowRunner
    from vibesoar_worker.flows.sandbox import SandboxSettings

log = structlog.get_logger("vibesoar.flows.shadow")

FIELD: Final = re.compile(r"^[a-z][A-Za-z0-9]{1,63}$")
OTHER_FIELD: Final = "other"
MAX_CHANGED_FIELDS: Final = 100


class ShadowSettings(BaseSettings):
    """``VIBESOAR_FLOWS_SHADOW_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_FLOWS_SHADOW_", env_file=".env", extra="ignore", frozen=True
    )

    enabled: bool = True
    refresh_seconds: float = Field(default=10.0, gt=0, le=600)
    lookup_budget_seconds: float = Field(default=1.0, gt=0, le=10)
    queue: int = Field(default=2, ge=1, le=20)
    """Batches waiting for the candidate per process; further ones are dropped."""
    run_timeout_seconds: float = Field(default=120.0, gt=0, le=900)
    max_age_hours: int = Field(default=24, ge=1, le=24 * 14)
    max_prod_runs: int = Field(default=2, ge=1, le=100)
    """A candidate starts only while fewer recorded PROD runs are in flight."""
    fd_reserve: int = Field(default=512, ge=0, le=65536)
    """A candidate starts only while more descriptors than this are left (PROD's reserve
    is ``VIBESOAR_FLOWS_FD_RESERVE``, 128: candidates are refused long before PROD)."""
    memory_mb: int = Field(default=1024, ge=256, le=16384)
    """The candidate kernel's memory limit (its own, not PROD's)."""


DROPPED: Final = MetricCounter(
    "vibesoar_flows_shadow_dropped_total",
    "PROD batches not given to a shadow candidate, by reason (they do not count).",
    ["reason"],
)


@dataclass(frozen=True)
class Snapshot:
    """What one run produced, by record key: emitted records, and for every batch item
    without a signal its status and reason code."""

    records: dict[str, JsonObject]
    outcomes: dict[str, tuple[str, str]]


def decision_view(record: ScoreRecord | AssessmentRecord | VerdictRecord) -> JsonObject:
    """What a shadow run compares of a decision (SIMPLE S3): the verdict, the risk class,
    the score's bucket and the kinds of findings (for a score: the factors that added
    points). Never the exact score, a field value or a message."""
    view: JsonObject = {}
    if record.verdict is not None:
        view["verdict"] = record.verdict.value
    if isinstance(record, AssessmentRecord):
        view["riskClass"] = record.risk_class.value
    if isinstance(record, ScoreRecord):
        view["scoreBucket"] = score_bucket(record.score)
        factors: list[JsonValue] = [*sorted({f.name for f in record.factors if f.points > 0})]
        view["factors"] = factors
    else:
        kinds: list[JsonValue] = [*sorted({f.kind for f in record.findings})]
        view["findingKinds"] = kinds
    return view


def _decision_snapshot(sink: RunSink, ids: Sequence[str]) -> Snapshot:
    records: dict[str, JsonObject] = {}
    outcomes: dict[str, tuple[str, str]] = {}
    for item in ids:
        decided = sink.decisions.get(item)
        if decided is not None:
            records[f"decision:{item}"] = decision_view(decided)
        for detection in sink.detections.get(item, []):
            key = f"detection:{item}:{detection.rule_id}"
            records[key] = {"severity": detection.severity.value}
        if decided is None and item not in sink.detections:
            skipped = sink.outcomes.get(item)
            if item in sink.rejected_items:
                outcomes[f"item:{item}"] = ("rejected", "record_schema")
            elif skipped is not None:
                outcomes[f"item:{item}"] = (skipped.status.value, skipped.reason or "")
            else:
                outcomes[f"item:{item}"] = ("no_record", "")
    return Snapshot(records, outcomes)


def snapshot(sink: RunSink, ids: Sequence[str]) -> Snapshot:
    """What a run made of the items ``ids``; a sink with subjects is a decision flow's batch."""
    is_decision_batch = bool(sink.subjects)
    if is_decision_batch:
        return _decision_snapshot(sink, ids)
    records: dict[str, JsonObject] = {}
    outcomes: dict[str, tuple[str, str]] = {}
    for outcome in sink.outcomes_for(list(ids)):
        key = f"item:{outcome.event_id}"
        if outcome.status is Status.EMITTED and outcome.record is not None:
            records[key] = dict(outcome.record)
        else:
            outcomes[key] = (outcome.status.value, outcome.reason or "")
    for entity, item in sink.entities:
        records[f"entity:{entity.id}:{item or ''}"] = entity.model_dump(mode="json", by_alias=True)
    for section, item in sink.sections:
        dumped = section.model_dump(mode="json", by_alias=True)
        records[f"section:{section.kind.value}:{item or ''}"] = dumped
    return Snapshot(records, outcomes)


@dataclass
class Diff:
    same: int = 0
    changed: int = 0
    new: int = 0
    missing: int = 0
    fields: Counter[str] = field(default_factory=Counter)

    def add(self, other: "Diff") -> None:
        self.same += other.same
        self.changed += other.changed
        self.new += other.new
        self.missing += other.missing
        self.fields.update(other.fields)


def _name(key: str) -> str:
    return key if FIELD.match(key) else OTHER_FIELD


def changed_fields(a: Mapping[str, JsonValue], b: Mapping[str, JsonValue]) -> list[str]:
    """The top-level field names whose values differ (never the values)."""
    return sorted({_name(k) for k in set(a) | set(b) if a.get(k) != b.get(k)})


def compare(prod: Snapshot, candidate: Snapshot) -> Diff:
    """Record by record: ``same``, ``changed`` (field names counted), ``new``, ``missing``."""
    diff = Diff()
    for key in sorted(set(prod.records) | set(candidate.records)):
        p, c = prod.records.get(key), candidate.records.get(key)
        if p is not None and c is not None:
            differs = changed_fields(p, c)
            if differs:
                diff.changed += 1
                diff.fields.update(differs)
            else:
                diff.same += 1
        elif c is not None:
            diff.new += 1
        else:
            diff.missing += 1
    for key in sorted(set(prod.outcomes) & set(candidate.outcomes)):
        (ps, pr), (cs, cr) = prod.outcomes[key], candidate.outcomes[key]
        differs = [n for n, x, y in (("status", ps, cs), ("reason", pr, cr)) if x != y]
        if differs:
            diff.changed += 1
            diff.fields.update(differs)
        else:
            diff.same += 1
    return diff


def coarse(count: int) -> int:
    """The order of magnitude a completed shadow run publishes: 0, 1, 10, 100, ...
    (``0 <= coarse(n) <= n``, monotonic). Never the exact count (LR-2)."""
    return 0 if count <= 0 else 10 ** (len(str(count)) - 1)


def coarse_fields(stored: Sequence[object]) -> list[dict[str, object]]:
    """``changed_fields`` with every count replaced by :func:`coarse`."""
    changes = [ShadowFieldChange.model_validate(e) for e in stored if isinstance(e, dict)]
    ordered = sorted(changes, key=lambda c: (-c.count, c.field))
    return [
        ShadowFieldChange(field=c.field, count=coarse(c.count)).model_dump(
            mode="json", by_alias=True
        )
        for c in ordered
    ]


def merged_fields(stored: Sequence[object], diff: Diff) -> list[dict[str, object]]:
    """The row's ``changed_fields`` plus this batch's, as ``ShadowFieldChange``s."""
    counts: Counter[str] = Counter()
    for entry in stored:
        if isinstance(entry, dict):
            change = ShadowFieldChange.model_validate(entry)
            counts[change.field] += change.count
    counts.update(diff.fields)
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_CHANGED_FIELDS]
    return [
        ShadowFieldChange(field=name, count=count).model_dump(mode="json", by_alias=True)
        for name, count in ordered
    ]


@dataclass(frozen=True)
class ActiveShadow:
    run_id: uuid.UUID
    candidate: VersionRef
    prod_version: int


def _utcnow() -> datetime:
    return datetime.now(UTC)


async def active_shadows(session: AsyncSession) -> dict[str, list[ActiveShadow]]:
    """The running live shadow runs by flow; recorded runs take their batches from Bronze
    (``replay.py``), never from the tap."""
    rows = await session.execute(
        select(db.ShadowRun, db.FlowVersion, db.Flow)
        .join(
            db.FlowVersion,
            (db.FlowVersion.flow_id == db.ShadowRun.flow_id)
            & (db.FlowVersion.version == db.ShadowRun.candidate_version),
        )
        .join(db.Flow, db.Flow.id == db.ShadowRun.flow_id)
        .where(db.ShadowRun.status == ShadowRunStatus.RUNNING, db.ShadowRun.recorded.is_(False))
    )
    found: dict[str, list[ActiveShadow]] = {}
    for run, version, flow in rows:
        ref = version_ref(flow, version)
        found.setdefault(flow.id, []).append(ActiveShadow(run.id, ref, run.prod_version))
    return found


NO_COUNTS: Final[dict[str, object]] = {
    "same": 0,
    "changed": 0,
    "new": 0,
    "missing": 0,
    "changed_fields": [],
}
"""A failed shadow run keeps no counts (LR-2): only that, and why, in coarse terms."""


async def fail(
    sessions: async_sessionmaker[AsyncSession], run_id: uuid.UUID, summary: str, now: datetime
) -> None:
    async with sessions() as session, session.begin():
        await session.execute(
            update(db.ShadowRun)
            .where(db.ShadowRun.id == run_id, db.ShadowRun.status == ShadowRunStatus.RUNNING)
            .values(
                status=ShadowRunStatus.FAILED,
                error_summary=summary[:MAX_SUMMARY],
                ended_at=now,
                **NO_COUNTS,
            )
        )


def publish(row: db.ShadowRun) -> None:
    """Replace the running totals with what a completed run publishes."""
    row.same, row.changed = coarse(row.same), coarse(row.changed)
    row.new, row.missing = coarse(row.new), coarse(row.missing)
    row.changed_fields = coarse_fields(row.changed_fields)


def forget(row: db.ShadowRun) -> None:
    row.same = row.changed = row.new = row.missing = 0
    row.changed_fields = []


async def still_valid(session: AsyncSession, row: db.ShadowRun) -> str | None:
    candidate = await session.get(db.FlowVersion, (row.flow_id, row.candidate_version))
    if candidate is None or candidate.status is not FlowVersionStatus.IN_TEST:
        return "CandidateLeftTest"
    prod = await session.scalar(
        select(db.FlowVersion.version).where(
            db.FlowVersion.flow_id == row.flow_id,
            db.FlowVersion.status.in_(list(IN_PROD_STATUSES)),
        )
    )
    return None if prod == row.prod_version else "ProdVersionChanged"


async def record_batch(
    sessions: async_sessionmaker[AsyncSession], run_id: uuid.UUID, diff: Diff, now: datetime
) -> ShadowRunStatus | None:
    """Add one compared batch to a running shadow run; complete it after the last one."""
    async with sessions() as session, session.begin():
        row = await session.get(db.ShadowRun, run_id, with_for_update=True)
        if row is None or row.status is not ShadowRunStatus.RUNNING:
            return None
        problem = await still_valid(session, row)
        if problem is not None:
            row.status, row.error_summary = ShadowRunStatus.FAILED, problem
            row.ended_at = max(now, row.started_at)
            forget(row)
            return row.status
        row.batches += 1
        row.same += diff.same
        row.changed += diff.changed
        row.new += diff.new
        row.missing += diff.missing
        row.changed_fields = merged_fields(row.changed_fields, diff)
        if row.batches >= row.batches_planned:
            row.status, row.ended_at = ShadowRunStatus.COMPLETED, max(now, row.started_at)
            publish(row)
        return row.status


async def expire(
    sessions: async_sessionmaker[AsyncSession],
    now: datetime,
    settings: ShadowSettings | None = None,
) -> int:
    """Fail running shadow runs older than ``max_age_hours`` (a quiet source)."""
    config = settings if settings is not None else ShadowSettings()
    cutoff = now - timedelta(hours=config.max_age_hours)
    async with sessions() as session, session.begin():
        result = await session.execute(
            update(db.ShadowRun)
            .where(db.ShadowRun.status == ShadowRunStatus.RUNNING, db.ShadowRun.started_at < cutoff)
            .values(
                status=ShadowRunStatus.FAILED,
                error_summary="NotEnoughBatches",
                ended_at=now,
                **NO_COUNTS,
            )
            .returning(db.ShadowRun.id)
        )
        return len(list(result))


def pressure(settings: ShadowSettings) -> str | None:
    """Why a candidate (live or recorded) must not start now, or ``None``: PROD comes
    first (LR-7). ``prod_busy`` while ``max_prod_runs`` recorded PROD runs are in flight in
    this process, ``fd_budget`` while fewer than ``fd_reserve`` descriptors are left.
    The runner is imported here: it imports this module lazily."""
    from vibesoar_worker.flows.runner import PROD_IN_FLIGHT

    if PROD_IN_FLIGHT.count >= settings.max_prod_runs:
        return "prod_busy"
    limit, used = fd_soft_limit(), open_fds()
    if limit is not None and used is not None and used + settings.fd_reserve >= limit:
        return "fd_budget"
    return None


def candidate_limits(runner: "FlowRunner", settings: ShadowSettings) -> "SandboxSettings":
    """The sandbox limits of a shadow run: its own memory limit and a stricter descriptor
    reserve than PROD's."""
    return runner.sandbox.model_copy(
        update={
            "memory_mb": settings.memory_mb,
            "fd_reserve": max(runner.sandbox.fd_reserve, settings.fd_reserve),
        }
    )


class ShadowTap:
    """One per process (:data:`TAP`). See the module docstring for the guarantees."""

    def __init__(self, settings: ShadowSettings | None = None) -> None:
        self.settings = settings if settings is not None else ShadowSettings()
        self.active: dict[str, list[ActiveShadow]] = {}
        self.refreshed_at: float | None = None
        self.pending = 0
        self.dropped = 0
        self.compared = 0
        self._tasks: set[asyncio.Task[None]] = set()
        self._semaphores: dict[int, asyncio.Semaphore] = {}

    def _semaphore(self) -> asyncio.Semaphore:
        loop = id(asyncio.get_running_loop())
        found = self._semaphores.get(loop)
        if found is None:
            found = self._semaphores[loop] = asyncio.Semaphore(1)
        return found

    async def _refresh(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        now = time.monotonic()
        if (
            self.refreshed_at is not None
            and now - self.refreshed_at < self.settings.refresh_seconds
        ):
            return
        self.refreshed_at = now
        async with asyncio.timeout(self.settings.lookup_budget_seconds):
            async with sessions() as session, session.begin():
                self.active = await active_shadows(session)

    async def offer(
        self,
        runner: "FlowRunner",
        ref: VersionRef,
        batch: list[JsonObject],
        sink: RunSink,
        *,
        parameters: JsonObject | None,
        cap: Classification,
    ) -> None:
        """Hand a finished PROD batch to the candidates shadowing ``ref``. Never raises.
        ``cap`` is the PROD run's classification cap: the candidate's ceiling. PROD never
        waits for or fails because of a shadow."""
        if not self.settings.enabled:
            return
        try:
            await self._refresh(runner.sessions)
            shadows = [s for s in self.active.get(ref.flow_id, []) if s.prod_version == ref.version]
            if not shadows:
                return
            ids = [str(i.get("id")) for i in batch if isinstance(i.get("id"), str)]
            prod = snapshot(sink, ids)
            for shadow in shadows:
                if self.pending >= self.settings.queue:
                    self._drop("queue_full")
                    continue
                self.pending += 1
                task = asyncio.get_running_loop().create_task(
                    self._compare(runner, shadow, list(batch), ids, prod, parameters, cap)
                )
                self._tasks.add(task)
                task.add_done_callback(self._done)
        except Exception as error:
            log.warning("shadow offer skipped", error=type(error).__name__)

    def _drop(self, reason: str) -> None:
        self.dropped += 1
        DROPPED.labels(reason).inc()

    def pressure(self) -> str | None:
        """Why a candidate must not start now (PROD comes first), or ``None``."""
        return pressure(self.settings)

    def _done(self, task: "asyncio.Task[None]") -> None:
        self._tasks.discard(task)
        self.pending = max(0, self.pending - 1)

    async def _compare(
        self,
        runner: "FlowRunner",
        shadow: ActiveShadow,
        batch: list[JsonObject],
        ids: list[str],
        prod: Snapshot,
        parameters: JsonObject | None,
        cap: Classification,
    ) -> None:
        """Run the candidate on one PROD batch and record the difference (LR-2).

        The candidate gets no PROD lookups: its code is unreviewed. A failed candidate is
        recorded by its status only: the exception, cell and line are the candidate's
        choice and would carry bits out of the batch. The log has no counts: they are
        published once, coarse, at completion. A broken comparison fails only that
        shadow run.
        """
        try:
            async with self._semaphore():
                busy = self.pressure()
                if busy is not None:
                    self._drop(busy)
                    return
                limits = candidate_limits(runner, self.settings)
                try:
                    async with asyncio.timeout(self.settings.run_timeout_seconds):
                        outcome = await runner.run(
                            shadow.candidate,
                            RunEnvironment.PROD,
                            batch,
                            parameters=parameters,
                            lookups=None,
                            record=False,
                            cap=cap,
                            sandbox=limits,
                        )
                except TimeoutError:
                    await fail(runner.sessions, shadow.run_id, "Timeout", _utcnow())
                    return
                if outcome.record.status is not FlowRunStatus.SUCCEEDED:
                    summary = f"CandidateFailed: {outcome.record.status.value}"
                    await fail(runner.sessions, shadow.run_id, summary, _utcnow())
                    return
                diff = compare(prod, snapshot(outcome.sink, ids))
                status = await record_batch(runner.sessions, shadow.run_id, diff, _utcnow())
                self.compared += 1
                if status is not ShadowRunStatus.RUNNING:
                    self.refreshed_at = None
                log.info(
                    "shadow batch compared",
                    flow=shadow.candidate.flow_id,
                    candidate=shadow.candidate.version,
                    status=None if status is None else status.value,
                )
        except Exception as error:
            log.warning("shadow batch failed", error=type(error).__name__)
            try:
                await fail(
                    runner.sessions,
                    shadow.run_id,
                    f"ShadowError: {type(error).__name__}",
                    _utcnow(),
                )
            except Exception as again:
                log.warning("shadow run not updated", error=type(again).__name__)

    async def drain(self) -> None:
        """Wait for the batches handed over so far (tests, shutdown)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)


TAP: Final = ShadowTap()
"""The process-wide tap ``FlowRunner.run`` offers PROD batches to."""
