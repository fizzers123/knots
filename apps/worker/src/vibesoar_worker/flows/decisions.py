"""Decision flows of the KNOTS Simple capabilities (SIMPLE S2 to S6, ADR 0016).

A capability that delegates a decision (a :class:`~vibesoar_contracts.flows.
DecisionPoint`) does three things, all in this module:

1. **Register** its :class:`DecisionSpec` at import (:func:`register`): the Python
   default that decides without a flow (S4), the catalog of finding kinds, message keys
   and factor names a flow may use, and the synthetic inputs of the TEST pipeline.
2. **Request** a decision (:func:`request`) with the subject and the context it builds
   from KNOTS' own data. The row is ``pending`` (S5: the UI shows "Assessment pending"),
   and :func:`defer` queues the capability's task.
3. **Read** the result (:func:`latest`, :func:`get`): a ``Decision`` with the record and
   the ``DecisionRef`` of the flow version that produced it, or the fallback reason.

:class:`DecisionRunner` decides pending requests per point: it **claims** a batch (a
lease: ``attempts`` + 1 and ``not_before`` in the future, committed before the run, so a
crashed worker loses nothing and another one retries after the lease), runs the point's
one enabled PROD flow in the sandbox (PROD lookups, the flow's own cap; recorded in
``flow_runs``, offered to running shadow runs), validates every record (contract,
point, catalog) and stores each decision with one ``decision.recorded`` outbox event.

**Held, then fail closed** (LR-7, S4): when the run fails as a whole, the batch stays
``pending`` and is retried, each item on its own after the first failure (so one item
that breaks the flow does not take the others with it), with a backoff; only after
``max_attempts`` does an item fall back. An item the flow said nothing about, skipped,
or answered with a rejected record falls back at once. Two enabled PROD flows for one
point (the API refuses that, LR-3) run neither: every item falls back.

**The fallback** (:func:`fallback_record`): a ``fail_closed`` point always records
``unknown`` with risk ``high``; a ``knots_default`` point uses its registered default,
and without one (or when it cannot decide) an assessment or verdict is ``unknown``/
``high`` and a score or detections are ``failed``.

Logs and events carry ids, statuses, counts and the flow version, never inputs, records
or field values (NFR-07).
"""

import hashlib
import json
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Final

import structlog
from knots.decisions import RecordError, check_point, validate_record
from prometheus_client import Counter
from pydantic import Field, JsonValue, TypeAdapter, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.decisions import (
    AUDIT_DECISION_RECORDED,
    DECISION_POINTS,
    MAX_CONTEXT_BYTES,
    MAX_INPUT_REFS,
    AssessmentRecord,
    Decision,
    DecisionInput,
    DecisionRecord,
    DecisionRecordKind,
    DecisionRef,
    DecisionStatus,
    DetectionRecord,
    FallbackMode,
    FallbackReason,
    Finding,
    InputRef,
    ScoreRecord,
    Verdict,
    VerdictRecord,
    subject_kind,
)
from vibesoar_contracts.enums import Classification, RiskClass
from vibesoar_contracts.flows import (
    DECISION_STAGES,
    DecisionPoint,
    FlowRunStatus,
    RunEnvironment,
)
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.flows import store
from vibesoar_worker.flows.lookups import (
    LookupSource,
    StaticInventory,
    database_lookups,
    scope_for,
    static_lookups,
)
from vibesoar_worker.flows.records import JsonObject, RunSink
from vibesoar_worker.flows.runner import FlowRunner, RunOutcome
from vibesoar_worker.flows.store import VersionRef

log = structlog.get_logger("vibesoar.flows.decisions")

AGGREGATE: Final = "decision"
FALLBACK_MESSAGE_PREFIX: Final = "decision.fallback"
"""``decision.fallback.<reason>``: the platform's own message keys (always allowed)."""
FALLBACK_FINDING: Final = "no_decision"

DECISIONS: Final = Counter(
    "vibesoar_decisions_total",
    "Finished decisions by point, status and fallback reason (testing ones excluded).",
    ["point", "status", "reason"],
)


def utcnow() -> datetime:
    return datetime.now(UTC)


class DecisionSettings(BaseSettings):
    """``VIBESOAR_DECISIONS_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_DECISIONS_", env_file=".env", extra="ignore", frozen=True
    )

    batch: int = Field(default=50, ge=1, le=500)
    """Pending decisions of one point per flow run."""
    max_attempts: int = Field(default=3, ge=1, le=20)
    """Failed runs of an item before it falls back (the batch is held until then)."""
    retry_seconds: float = Field(default=10.0, ge=0, le=3600)
    """Backoff after a failed run, doubled per attempt."""
    lease_seconds: float = Field(default=300.0, ge=10, le=3600)
    """A claimed item another worker may retry after this, if its claimer died."""


Default = Callable[[DecisionInput], DecisionRecord | Sequence[DetectionRecord] | None]
"""A capability's built-in Python default: the record for an input (for ``detect``: the
detections, possibly none), or ``None`` when it cannot decide either. If it raises or
returns something else, the decision fails closed."""

Fallback = ScoreRecord | AssessmentRecord | VerdictRecord | tuple[DetectionRecord, ...]


@dataclass(frozen=True)
class DecisionSpec:
    """What a capability registers for one of its decision points."""

    point: DecisionPoint
    default: Default | None = None
    finding_kinds: frozenset[str] = frozenset()
    message_keys: frozenset[str] = frozenset()
    """The i18n keys findings and factors may use (``<capability>.<...>``); the web
    catalog has a text for each. ``decision.fallback.*`` is always allowed."""
    factor_names: frozenset[str] = frozenset()
    synthetic_inputs: tuple[tuple[str, JsonObject], ...] = ()
    """``(subject, context)`` pairs for the TEST pipeline: synthetic data only."""
    synthetic_lookups: StaticInventory = field(default_factory=StaticInventory)
    parameters: Callable[[], JsonObject] | None = None
    """The parameters the point's PROD flow runs with, from the configuration in force
    (AN-032: ``detection_rules`` gets ``cti_rule`` from the ``detection`` domain's
    ``cti.yaml``); a notebook takes only those its parameters cell declares."""


_REGISTRY: dict[DecisionPoint, DecisionSpec] = {}

SPEC_MODULE: Final = "decision_spec"
"""Each capability registers its specs in ``vibesoar_worker.<package>.decision_spec``.
``spec_for`` imports every such module once, so every process sees the same catalog:
the worker, and the scenario child (``python -I -m vibesoar_worker.flows.scenarios``),
which imports nothing of the capabilities itself. Keep these modules (and their
package's ``__init__``) light: they run in the confined scenario child."""
_discovered = False


def register(spec: DecisionSpec) -> None:
    """Register (or replace) the spec of a decision point; capabilities call this at
    import of their ``decision_spec`` module, like the signal normalisers."""
    _REGISTRY[spec.point] = spec


def discover_specs() -> None:
    """Import every ``vibesoar_worker.<package>.decision_spec`` module, once. A module
    that fails to import registers nothing: its points keep the empty spec, so a flow's
    findings are rejected and the decision falls back (fail closed), and it is logged by
    the error's class only."""
    global _discovered
    if _discovered:
        return
    _discovered = True
    import importlib
    import pkgutil
    from pathlib import Path

    import vibesoar_worker

    for root in vibesoar_worker.__path__:
        for info in pkgutil.iter_modules([root]):
            if not info.ispkg or not (Path(root) / info.name / f"{SPEC_MODULE}.py").is_file():
                continue
            name = f"vibesoar_worker.{info.name}.{SPEC_MODULE}"
            try:
                importlib.import_module(name)
            except Exception as error:
                log.error("decisions.spec_import_failed", module=name, error=type(error).__name__)


def spec_for(point: DecisionPoint) -> DecisionSpec:
    """The registered spec, or an empty one (no default, an empty catalog: a flow can
    then give no findings or factors, and the fallback fails closed)."""
    discover_specs()
    return _REGISTRY.get(point, DecisionSpec(point))


def registered() -> dict[DecisionPoint, DecisionSpec]:
    discover_specs()
    return dict(_REGISTRY)


def catalog_problems(spec: DecisionSpec, record: DecisionRecord) -> tuple[str, ...]:
    """Field paths of ``record`` outside the point's catalog (names, never values)."""
    problems: list[str] = []

    def allowed_key(key: str | None) -> bool:
        return key is None or key in spec.message_keys

    if isinstance(record, ScoreRecord):
        for index, factor in enumerate(record.factors):
            if factor.name not in spec.factor_names:
                problems.append(f"factors.{index}.name")
            if not allowed_key(factor.message_key):
                problems.append(f"factors.{index}.messageKey")
    elif isinstance(record, AssessmentRecord | VerdictRecord):
        for index, finding in enumerate(record.findings):
            if finding.kind not in spec.finding_kinds:
                problems.append(f"findings.{index}.kind")
            if not allowed_key(finding.message_key):
                problems.append(f"findings.{index}.messageKey")
    return tuple(problems[:10])


def _unknown(point: DecisionPoint, subject: str, reason: FallbackReason) -> DecisionRecord | None:
    """``unknown`` with risk ``high`` (fail closed); ``None`` for scores and detections."""
    record_kind = DECISION_POINTS[point].record
    finding = Finding(
        kind=FALLBACK_FINDING,
        severity=RiskClass.HIGH,
        message_key=f"{FALLBACK_MESSAGE_PREFIX}.{reason.value}",
    )
    if record_kind is DecisionRecordKind.ASSESSMENT:
        return AssessmentRecord(
            subject=subject, verdict=Verdict.UNKNOWN, risk_class=RiskClass.HIGH, findings=[finding]
        )
    if record_kind is DecisionRecordKind.VERDICT:
        return VerdictRecord(subject=subject, verdict=Verdict.UNKNOWN, findings=[finding])
    return None


def _checked_default(item: DecisionInput, found: object) -> Fallback | None:
    if isinstance(found, DetectionRecord):
        found = (found,)
    if isinstance(found, ScoreRecord | AssessmentRecord | VerdictRecord):
        check_point(item.point, found)
        return found if found.subject == item.subject else None
    if isinstance(found, Sequence) and not isinstance(found, str):
        detections = tuple(d for d in found if isinstance(d, DetectionRecord))
        if len(detections) != len(found):
            return None
        for detection in detections:
            check_point(item.point, detection)
        if all(d.subject == item.subject for d in detections):
            return detections
    return None


def fallback_record(item: DecisionInput, reason: FallbackReason) -> Fallback | None:
    """What KNOTS records for ``item`` without a usable flow result (S4). A broken default
    fails closed, never the worker."""
    spec = DECISION_POINTS[item.point]
    default = spec_for(item.point).default
    if spec.fallback is FallbackMode.KNOTS_DEFAULT and default is not None:
        try:
            checked = _checked_default(item, default(item))
            if checked is not None:
                return checked
        except Exception as error:
            log.error("decision default failed", point=item.point.value, error=type(error).__name__)
    unknown = _unknown(item.point, item.subject, reason)
    return unknown if isinstance(unknown, AssessmentRecord | VerdictRecord) else None


@dataclass(frozen=True)
class Resolved:
    """How one decision input ended."""

    item: DecisionInput
    status: DecisionStatus
    ref: DecisionRef | None = None
    reason: FallbackReason | None = None
    record: ScoreRecord | AssessmentRecord | VerdictRecord | None = None
    detections: tuple[DetectionRecord, ...] = ()
    rejected_fields: tuple[str, ...] = ()
    """For ``record_rejected``: the schema or catalog paths that failed (no values)."""


def fall_back(
    item: DecisionInput, reason: FallbackReason, rejected: tuple[str, ...] = ()
) -> Resolved:
    record = fallback_record(item, reason)
    if record is None:
        return Resolved(item, DecisionStatus.FAILED, reason=reason, rejected_fields=rejected)
    if isinstance(record, tuple):
        return Resolved(
            item,
            DecisionStatus.FALLBACK,
            reason=reason,
            detections=record,
            rejected_fields=rejected,
        )
    return Resolved(
        item, DecisionStatus.FALLBACK, reason=reason, record=record, rejected_fields=rejected
    )


def resolve(ref: VersionRef, sink: RunSink, items: Sequence[DecisionInput]) -> list[Resolved]:
    """Each item's outcome of a successful run of ``ref``."""
    if ref.decision_point is None:
        msg = "not a decision flow"
        raise ValueError(msg)
    point = ref.decision_point
    spec = spec_for(point)
    decided_by = DecisionRef(flow_id=ref.flow_id, version=ref.version, commit_sha=ref.commit_sha)
    detect = DECISION_POINTS[point].record is DecisionRecordKind.DETECTION
    found: list[Resolved] = []
    for item in items:
        key = str(item.id)
        if key in sink.rejected_items:
            found.append(fall_back(item, FallbackReason.RECORD_REJECTED, sink.rejected_items[key]))
            continue
        skipped = sink.outcomes.get(key)
        if skipped is not None:
            found.append(fall_back(item, FallbackReason.SKIPPED))
            continue
        if detect:
            fired = tuple(sink.detections.get(key, []))
            found.append(Resolved(item, DecisionStatus.DECIDED, decided_by, detections=fired))
            continue
        record = sink.decisions.get(key)
        if record is None:
            found.append(fall_back(item, FallbackReason.NO_RECORD))
            continue
        problems: tuple[str, ...] = ()
        try:
            check_point(point, record)
        except RecordError as error:
            problems = error.fields
        problems = problems or catalog_problems(spec, record)
        if problems:
            found.append(fall_back(item, FallbackReason.RECORD_REJECTED, problems))
            continue
        found.append(Resolved(item, DecisionStatus.DECIDED, decided_by, record=record))
    return found


def batch_of(items: Sequence[DecisionInput]) -> list[JsonObject]:
    return [i.model_dump(mode="json", by_alias=True) for i in items]


async def evaluate(
    flows: FlowRunner,
    ref: VersionRef,
    items: Sequence[DecisionInput],
    *,
    environment: RunEnvironment,
    lookups: LookupSource | None,
    record: bool = True,
    parameters: JsonObject | None = None,
) -> tuple[RunOutcome, list[Resolved] | None]:
    """Run ``ref`` on ``items``; the resolved items, or ``None`` if the run failed."""
    outcome = await flows.run(
        ref, environment, batch_of(items), lookups=lookups, record=record, parameters=parameters
    )
    if outcome.record.status is not FlowRunStatus.SUCCEEDED:
        return outcome, None
    return outcome, resolve(ref, outcome.sink, items)


def _record_json(resolved: Resolved) -> dict[str, object] | None:
    if resolved.status in (DecisionStatus.PENDING, DecisionStatus.FAILED):
        return None
    if resolved.record is not None:
        dumped: dict[str, object] = resolved.record.model_dump(mode="json", by_alias=True)
        return dumped
    return {"detections": [d.model_dump(mode="json", by_alias=True) for d in resolved.detections]}


def decision_of(row: db.Decision) -> Decision:
    """The contract view of a row (the record re-validated, never trusted blindly)."""
    spec = DECISION_POINTS[row.point]
    kind = spec.record
    score = assessment = verdict = None
    detections: list[DetectionRecord] = []
    raw = row.record or {}
    if row.record is not None:
        if kind is DecisionRecordKind.DETECTION:
            listed = raw.get("detections")
            detections = (
                [DetectionRecord.model_validate(d) for d in listed if isinstance(d, dict)]
                if isinstance(listed, list)
                else []
            )
        elif kind is DecisionRecordKind.SCORE:
            score = ScoreRecord.model_validate(raw)
        elif kind is DecisionRecordKind.ASSESSMENT:
            assessment = AssessmentRecord.model_validate(raw)
        else:
            verdict = VerdictRecord.model_validate(raw)
    ref = None
    if row.flow_id is not None and row.flow_version is not None and row.commit_sha is not None:
        ref = DecisionRef(flow_id=row.flow_id, version=row.flow_version, commit_sha=row.commit_sha)
    return Decision(
        id=str(row.id),
        point=row.point,
        capability=spec.capability,
        stage=spec.stage,
        subject=row.subject,
        status=row.status,
        requested_at=row.requested_at,
        decided_at=row.decided_at,
        decided_by=ref,
        fallback_reason=row.fallback_reason,
        score=score,
        assessment=assessment,
        verdict=verdict,
        detections=detections,
        testing=row.testing,
    )


def input_of(row: db.Decision) -> DecisionInput | None:
    """The pending row's input, validated again at the queue boundary (NFR-11)."""
    try:
        return DecisionInput.model_validate(
            {
                "id": str(row.id),
                "point": row.point.value,
                "subject": row.subject,
                "context": (row.input or {}).get("context", {}),
                "requestedAt": row.requested_at.isoformat(),
            }
        )
    except ValidationError:
        return None


class DecisionRequestError(ValueError):
    """A request KNOTS cannot accept (wrong subject kind, context too large, ...)."""


_INPUT_REF: Final = TypeAdapter(InputRef)


def _is_ref(value: str) -> bool:
    try:
        _INPUT_REF.validate_python(value)
    except ValidationError:
        return False
    return True


def input_refs(subject: str, context: Mapping[str, JsonValue]) -> list[str]:
    """What a decision reads, as ids only (the lineage, ADR 0019 section 4): the subject,
    then every ``<kind>:<key>`` id in the context, found by the same extraction as a run's
    lookup scope (:func:`vibesoar_worker.flows.lookups.scope_for`), sorted, de-duplicated,
    and only those an ``InputRef`` accepts, at most :data:`MAX_INPUT_REFS`. Never a value:
    a string of the context counts only when it has the shape of an id."""
    found = scope_for([dict(context)], Classification.INTERNAL).entity_ids
    refs = [subject] if _is_ref(subject) else []
    refs.extend(ref for ref in sorted(found) if ref != subject and _is_ref(ref))
    return refs[:MAX_INPUT_REFS]


async def request(
    session: AsyncSession,
    point: DecisionPoint,
    subject: str,
    context: Mapping[str, JsonValue],
    *,
    now: datetime,
    requested_by: str | None = None,
    canary_run_id: uuid.UUID | None = None,
) -> uuid.UUID:
    """A pending decision about ``subject`` with ``context`` (built by the caller from
    KNOTS data). A pending request for the same point and subject is reused (its context
    replaced). Commit, then :func:`defer` the point.

    A new row records its :func:`input_refs` (ids only). They are written at insert only
    (``app_rw`` cannot update ``decisions.input_refs``, migration 0021), so a reused
    pending row keeps the refs of its first request."""
    try:
        data = json.dumps(dict(context), allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError):
        msg = "the context is not plain JSON"
        raise DecisionRequestError(msg) from None
    if len(data.encode()) > MAX_CONTEXT_BYTES:
        msg = "the context is too large"
        raise DecisionRequestError(msg)
    decision_id = uuid.uuid4()
    try:
        item = DecisionInput.model_validate(
            {
                "id": str(decision_id),
                "point": point.value,
                "subject": subject,
                "context": json.loads(data),
                "requestedAt": now.isoformat(),
            }
        )
    except ValidationError:
        msg = "the subject is not a decision subject"
        raise DecisionRequestError(msg) from None
    if subject_kind(item.subject) not in DECISION_POINTS[point].subjects:
        msg = "the decision point does not decide about this kind of subject"
        raise DecisionRequestError(msg)
    testing = canary_run_id is not None
    existing = await session.scalar(
        select(db.Decision)
        .where(
            db.Decision.point == point,
            db.Decision.subject == item.subject,
            db.Decision.testing.is_(testing),
            db.Decision.status == DecisionStatus.PENDING,
        )
        .with_for_update()
    )
    stored: dict[str, object] = {"context": item.context}
    if existing is not None:
        existing.input = stored
        await session.flush()
        return existing.id
    session.add(
        db.Decision(
            id=decision_id,
            point=point,
            subject=item.subject,
            status=DecisionStatus.PENDING,
            requested_at=now,
            requested_by=requested_by,
            input=stored,
            attempts=0,
            testing=testing,
            canary_run_id=canary_run_id,
            input_refs=input_refs(item.subject, item.context),
        )
    )
    await session.flush()
    return decision_id


async def defer(point: DecisionPoint) -> bool:
    """Queue the capability's decision task for ``point``. Best effort: without an open
    queue (tests, the API) the minute sweep picks the request up. ``True`` if queued.

    The sweep is the backstop (S5): usually seconds, at most a minute."""
    from vibesoar_worker.flows import decision_tasks

    try:
        await decision_tasks.defer_point(point)
    except Exception as error:
        log.info("decision task not queued", point=point.value, error=type(error).__name__)
        return False
    return True


async def get(session: AsyncSession, decision_id: uuid.UUID) -> Decision | None:
    row = await session.get(db.Decision, decision_id)
    return None if row is None else decision_of(row)


async def latest(
    session: AsyncSession, point: DecisionPoint, subject: str, *, testing: bool = False
) -> Decision | None:
    """The newest decision of ``point`` about ``subject`` (pending or not)."""
    row = await session.scalar(
        select(db.Decision)
        .where(
            db.Decision.point == point,
            db.Decision.subject == subject,
            db.Decision.testing.is_(testing),
        )
        .order_by(db.Decision.requested_at.desc(), db.Decision.id.desc())
        .limit(1)
    )
    return None if row is None else decision_of(row)


@dataclass
class DecisionRunner:
    """Decides pending requests of one point at a time (the capability's queue task)."""

    flows: FlowRunner
    settings: DecisionSettings = field(default_factory=DecisionSettings)
    lookups: LookupSource | None = None
    """PROD lookups; default the database (scoped and capped, ``lookups.py``)."""

    @property
    def sessions(self) -> async_sessionmaker[AsyncSession]:
        return self.flows.sessions

    def now(self) -> datetime:
        return self.flows.now()

    async def pending_points(self) -> list[DecisionPoint]:
        now = self.now()
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            rows = await session.scalars(
                select(db.Decision.point)
                .where(
                    db.Decision.status == DecisionStatus.PENDING,
                    or_(db.Decision.not_before.is_(None), db.Decision.not_before <= now),
                )
                .distinct()
            )
            return sorted(set(rows), key=lambda p: p.value)

    async def _claim(self, point: DecisionPoint, *, fresh: bool, limit: int) -> list[db.Decision]:
        """Lease up to ``limit`` due rows: fresh ones (never tried) or retries."""
        now = self.now()
        lease = now + timedelta(seconds=self.settings.lease_seconds)
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            due = select(db.Decision.id).where(
                db.Decision.point == point,
                db.Decision.status == DecisionStatus.PENDING,
                or_(db.Decision.not_before.is_(None), db.Decision.not_before <= now),
                (db.Decision.attempts == 0) if fresh else (db.Decision.attempts > 0),
            )
            ids = list(
                await session.scalars(
                    due.order_by(db.Decision.requested_at, db.Decision.id)
                    .limit(limit)
                    .with_for_update(skip_locked=True)
                )
            )
            if not ids:
                return []
            await session.execute(
                update(db.Decision)
                .where(db.Decision.id.in_(ids))
                .values(attempts=db.Decision.attempts + 1, not_before=lease)
            )
            rows = list(
                await session.scalars(
                    select(db.Decision)
                    .where(db.Decision.id.in_(ids))
                    .order_by(db.Decision.requested_at, db.Decision.id)
                    .execution_options(populate_existing=True)
                )
            )
            return rows

    async def _active(self, point: DecisionPoint) -> list[VersionRef]:
        async with self.sessions() as session, session.begin():
            versions = await store.prod_versions(session)
        return [v for v in versions if v.decision_point is point and v.stage in DECISION_STAGES]

    async def decide_pending(self, point: DecisionPoint, *, rounds: int = 20) -> int:
        """Decide what is due for ``point``: a batch of fresh requests, then retries one by
        one. Returns how many decisions finished."""
        finished = 0
        fresh = await self._claim(point, fresh=True, limit=self.settings.batch)
        if fresh:
            finished += await self._decide(point, fresh)
        for _ in range(rounds):
            retry = await self._claim(point, fresh=False, limit=1)
            if not retry:
                break
            finished += await self._decide(point, retry)
        return finished

    async def decide_all(self) -> int:
        """Decide every pending point; one point never holds up the others."""
        total = 0
        for point in await self.pending_points():
            try:
                total += await self.decide_pending(point)
            except Exception as error:
                log.error("decisions not decided", point=point.value, error=type(error).__name__)
        return total

    async def _decide(self, point: DecisionPoint, rows: list[db.Decision]) -> int:
        """Decide the claimed ``rows`` of ``point``. A row whose input cannot even be read
        back fails closed with what is known; a run that could not even be recorded holds
        the rows."""
        items: list[DecisionInput] = []
        unreadable: list[db.Decision] = []
        for row in rows:
            item = input_of(row)
            if item is None:
                unreadable.append(row)
            else:
                items.append(item)
        resolved: list[Resolved] = [_broken(row) for row in unreadable]
        versions = await self._active(point)
        if len(versions) > 1:
            log.error("decision flows ambiguous", point=point.value, flows=len(versions))
            resolved.extend(fall_back(i, FallbackReason.AMBIGUOUS_FLOWS) for i in items)
        elif not versions:
            resolved.extend(fall_back(i, FallbackReason.NO_FLOW) for i in items)
        elif items:
            lookups = self.lookups if self.lookups is not None else database_lookups(self.sessions)
            try:
                given = spec_for(point).parameters
                outcome, done = await evaluate(
                    self.flows,
                    versions[0],
                    items,
                    environment=RunEnvironment.PROD,
                    lookups=lookups,
                    parameters=given() if given is not None else None,
                )
            except Exception as error:
                log.error(
                    "decision run not possible", point=point.value, error=type(error).__name__
                )
                done, outcome = None, None
            if done is None:
                summary = outcome.record.error_summary if outcome is not None else None
                log.warning(
                    "decision run failed",
                    point=point.value,
                    flow=versions[0].flow_id,
                    version=versions[0].version,
                    error=summary,
                    items=len(items),
                )
                held = await self._hold(rows, items)
                resolved.extend(fall_back(i, FallbackReason.RUN_FAILED) for i in held)
            else:
                resolved.extend(done)
        await self._store(resolved)
        return len(resolved)

    async def _hold(
        self, rows: list[db.Decision], items: list[DecisionInput]
    ) -> list[DecisionInput]:
        """Keep the items pending with a backoff (LR-7); returns those out of attempts."""
        attempts = {str(r.id): r.attempts for r in rows}
        exhausted = [i for i in items if attempts.get(str(i.id), 0) >= self.settings.max_attempts]
        keep = [i.id for i in items if i not in exhausted]
        if keep:
            now = self.now()
            async with self.sessions() as session, session.begin():
                await apply_system_scope(session)
                for decision_id in keep:
                    tried = attempts.get(str(decision_id), 1)
                    delay = self.settings.retry_seconds * (2 ** max(0, tried - 1))
                    await session.execute(
                        update(db.Decision)
                        .where(
                            db.Decision.id == uuid.UUID(str(decision_id)),
                            db.Decision.status == DecisionStatus.PENDING,
                        )
                        .values(not_before=now + timedelta(seconds=delay))
                    )
        return exhausted

    async def _store(self, resolved: Sequence[Resolved]) -> None:
        if not resolved:
            return
        now = self.now()
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            for done in resolved:
                row = await session.get(
                    db.Decision, uuid.UUID(str(done.item.id)), with_for_update=True
                )
                if row is None or row.status is not DecisionStatus.PENDING:
                    continue
                row.status = done.status
                row.decided_at = max(now, row.requested_at)
                row.fallback_reason = done.reason
                row.record = _record_json(done)
                row.input = None
                row.not_before = None
                if done.ref is not None:
                    row.flow_id, row.flow_version = done.ref.flow_id, done.ref.version
                    row.commit_sha = done.ref.commit_sha
                session.add(_event(row, done))
                if not row.testing:
                    DECISIONS.labels(
                        row.point.value,
                        done.status.value,
                        done.reason.value if done.reason is not None else "",
                    ).inc()
            await session.flush()


def _broken(row: db.Decision) -> Resolved:
    """A pending row whose stored input no longer validates: decided fail closed."""
    item = DecisionInput.model_validate(
        {
            "id": str(row.id),
            "point": row.point.value,
            "subject": row.subject,
            "context": {},
            "requestedAt": row.requested_at.isoformat(),
        }
    )
    return fall_back(item, FallbackReason.RECORD_REJECTED, ("context",))


def _event(row: db.Decision, done: Resolved) -> db.OutboxEvent:
    payload: dict[str, JsonValue] = {
        "decisionId": str(row.id),
        "point": row.point.value,
        "subject": row.subject,
        "status": done.status.value,
        "fallbackReason": done.reason.value if done.reason is not None else None,
        "flowId": done.ref.flow_id if done.ref is not None else None,
        "version": done.ref.version if done.ref is not None else None,
        "commitSha": done.ref.commit_sha if done.ref is not None else None,
        "rejectedFields": list(done.rejected_fields),
        "testing": row.testing,
    }
    return db.OutboxEvent(
        event_type=AUDIT_DECISION_RECORDED,
        aggregate_type=AGGREGATE,
        aggregate_id=str(row.id),
        actor_id=None,
        payload=payload,
    )


def synthetic_id(*parts: str) -> str:
    """A stable UUID for a synthetic decision input (TEST, scenarios)."""
    digest = hashlib.sha256("\x1f".join(parts).encode()).hexdigest()
    return str(uuid.UUID(digest[:32]))


SYNTHETIC_AT: Final = datetime(2026, 10, 27, 9, tzinfo=UTC)


def synthetic_items(point: DecisionPoint) -> list[DecisionInput]:
    """The TEST pipeline's batch of a decision flow: the point's registered synthetic
    inputs (synthetic data only, never a PROD subject)."""
    spec = spec_for(point)
    return [
        DecisionInput(
            id=synthetic_id("test", point.value, subject, str(index)),
            point=point,
            subject=subject,
            context=dict(context),
            requested_at=SYNTHETIC_AT,
        )
        for index, (subject, context) in enumerate(spec.synthetic_inputs)
    ]


def synthetic_lookups(point: DecisionPoint) -> LookupSource:
    return static_lookups(spec_for(point).synthetic_lookups)


SAMPLE_FACTORS: Final = frozenset({"failed_sign_ins", "new_countries", "privileged"})
SAMPLE_KEYS: Final = frozenset(
    {
        "sample.factor.failed_sign_ins",
        "sample.factor.new_countries",
        "sample.factor.privileged",
    }
)
SAMPLE_WEIGHTS: Final = {"failed_sign_ins": 40.0, "new_countries": 40.0, "privileged": 20.0}


def _count(context: Mapping[str, JsonValue], key: str) -> int:
    value = context.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def sample_default(item: DecisionInput) -> ScoreRecord:
    """The Python default of the sample score (S4): the same rule as the shipped flow's
    defaults, so the fallback and the flow agree until a customer changes the flow."""
    failed = _count(item.context, "failedSignIns")
    countries = _count(item.context, "newCountries")
    privileged = item.context.get("privileged") is True
    points = {
        "failed_sign_ins": min(SAMPLE_WEIGHTS["failed_sign_ins"], 4.0 * failed),
        "new_countries": min(SAMPLE_WEIGHTS["new_countries"], 20.0 * countries),
        "privileged": SAMPLE_WEIGHTS["privileged"] if privileged else 0.0,
    }
    observed = {
        "failed_sign_ins": failed,
        "new_countries": countries,
        "privileged": int(privileged),
    }
    score = round(sum(points.values()))
    return ScoreRecord.model_validate(
        {
            "subject": item.subject,
            "score": score,
            "verdict": Verdict.REVIEW if score >= 60 else Verdict.LOW_RISK,
            "factors": [
                {
                    "name": name,
                    "weight": SAMPLE_WEIGHTS[name],
                    "value": float(observed[name]),
                    "points": points[name],
                    "messageKey": f"sample.factor.{name}",
                }
                for name in sorted(points)
            ],
        }
    )


register(
    DecisionSpec(
        point=DecisionPoint.SAMPLE_SCORE,
        default=sample_default,
        message_keys=SAMPLE_KEYS,
        factor_names=SAMPLE_FACTORS,
        synthetic_inputs=(
            ("user:synthetic-quiet", {"failedSignIns": 0, "newCountries": 0, "privileged": False}),
            ("user:synthetic-busy", {"failedSignIns": 12, "newCountries": 2, "privileged": True}),
        ),
    )
)


__all__ = [
    "DecisionRequestError",
    "DecisionRunner",
    "DecisionSettings",
    "DecisionSpec",
    "Resolved",
    "catalog_problems",
    "decision_of",
    "defer",
    "evaluate",
    "fall_back",
    "fallback_record",
    "get",
    "latest",
    "register",
    "registered",
    "request",
    "resolve",
    "spec_for",
    "synthetic_items",
    "synthetic_lookups",
    "validate_record",
]


class ScenarioLookupsError(ValueError):
    """The scenario's lookups file does not have the expected shape."""


def _objects(value: JsonValue) -> dict[str, JsonObject]:
    if not isinstance(value, dict):
        return {}
    return {k: v for k, v in value.items() if isinstance(v, dict)}


def _lists(value: JsonValue) -> dict[str, list[JsonObject]]:
    if not isinstance(value, dict):
        return {}
    return {
        k: [e for e in v if isinstance(e, dict)] for k, v in value.items() if isinstance(v, list)
    }


LOOKUP_KEYS: Final = frozenset(
    {"hosts", "services", "entities", "edges", "rulebase", "entitlements"}
)


def static_inventory_of(payload: Mapping[str, JsonValue]) -> StaticInventory:
    """A scenario's ``lookupsRef`` file as a synthetic inventory (its own input only)."""
    unknown = set(payload) - LOOKUP_KEYS
    if unknown:
        msg = "the lookups file has keys outside " + ", ".join(sorted(LOOKUP_KEYS))
        raise ScenarioLookupsError(msg)
    return StaticInventory(
        hosts=_objects(payload.get("hosts")),
        services=_objects(payload.get("services")),
        entities=_objects(payload.get("entities")),
        edges=_lists(payload.get("edges")),
        rulebase=_lists(payload.get("rulebase")),
        entitlements=_lists(payload.get("entitlements")),
    )


def scenario_items(
    point: DecisionPoint,
    scenario_id: str,
    inputs: Sequence[tuple[str, Mapping[str, JsonValue]]],
) -> list[DecisionInput]:
    """The decision inputs of a scenario: its subjects and context payloads."""
    return [
        DecisionInput(
            id=synthetic_id("scenario", scenario_id, subject, str(index)),
            point=point,
            subject=subject,
            context=dict(context),
            requested_at=SYNTHETIC_AT,
        )
        for index, (subject, context) in enumerate(inputs)
    ]


@dataclass(frozen=True)
class ObservedResult:
    """What a scenario's check sees of a resolved decision: catalog keys and buckets."""

    subject: str
    status: str
    verdict: str | None
    risk_class: str | None
    score: int | None
    finding_kinds: tuple[str, ...]
    factors: tuple[str, ...]
    rule_ids: tuple[str, ...]


def observed_of(resolved: Resolved) -> ObservedResult:
    record = resolved.record
    verdict = record.verdict.value if record is not None and record.verdict is not None else None
    risk = record.risk_class.value if isinstance(record, AssessmentRecord) else None
    score = record.score if isinstance(record, ScoreRecord) else None
    kinds: tuple[str, ...] = ()
    factors: tuple[str, ...] = ()
    if isinstance(record, AssessmentRecord | VerdictRecord):
        kinds = tuple(sorted({f.kind for f in record.findings}))
    if isinstance(record, ScoreRecord):
        factors = tuple(sorted({f.name for f in record.factors if f.points > 0}))
    return ObservedResult(
        subject=resolved.item.subject,
        status=resolved.status.value,
        verdict=verdict,
        risk_class=risk,
        score=score,
        finding_kinds=kinds,
        factors=factors,
        rule_ids=tuple(sorted({d.rule_id for d in resolved.detections})),
    )
