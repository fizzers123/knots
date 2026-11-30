"""The built-in Bronze store: write, read back, hash (ADR 0019 sections 3.1, 3.2, 3.5).

**Write.** :meth:`BronzeWriter.write` stores the committed items of one intake batch in
the **caller's transaction** (the one that stores the signals and the cursor), so Bronze
is complete for every committed batch by construction. The transaction must be in system
scope (``vibesoar_db.rls.apply_system_scope``) as ``app_rw``. One call:

- skips the sources Bronze never records (``portal``) and items the table cannot hold
  (counted by reason, never raised, so Bronze never fails the intake for an item);
- de-duplicates by id within the batch and within the item's UTC day (a re-read is never
  stored twice in one partition);
- applies the byte budget per source and UTC day: beyond it the row keeps its metadata
  and hash without the payload (``payload_dropped: budget``), counted, and the first drop
  of a source and day writes one ``bronze.budget_exceeded`` audit event;
- inserts the rows (multi-row ``INSERT``), then adds them to ``bronze_counters``.

The payload is stored as :func:`canonical` JSON (UTF-8, sorted keys, no insignificant
whitespace) with its SHA-256, so a replay gives a flow exactly the item PROD got.

**Seal.** The broker's per-item seals (ND3, NB-012) are rows of the same table without an
outcome (:class:`SealRow`), written by :class:`vibesoar_layers.sealing.BronzeSealWriter`
with the same partitions, de-duplication, byte budget, counters and source ceilings as
this writer (the shared helpers below).

**Read.** :func:`read_batches` re-hashes every row it reads and, once the row's hour is
sealed, checks the hour's count and root hash against its seal; any difference raises
:class:`BronzeIntegrityError` (``bronze_integrity``) before a single row is returned. It
reads the rows of the Bronze copy only (:func:`leaves`), a broker's ``intake`` seal with
the outcome the intake recorded for it (NB-026).

Logs and exceptions carry ids, counts, hashes, source ids and codes only (LG13).
"""

import hashlib
import json
import re
from collections import Counter
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from typing import Final
from uuid import UUID

import structlog
from pydantic import JsonValue
from sqlalchemy import ColumnElement, DateTime, and_, exists, func, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import (
    AUDIT_BRONZE_BUDGET_EXCEEDED,
    AUDIT_BRONZE_INTEGRITY_FAILED,
    MAX_ITEM_BYTES,
    TRANSPORT_REJECTS,
    BronzeOutcome,
    BronzeStep,
    PayloadDropped,
)
from vibesoar_db.models import (
    BronzeCounter,
    BronzeEvent,
    BronzeItemOutcome,
    BronzeSeal,
    OutboxEvent,
)
from vibesoar_layers.backend import BronzeBatch, BronzeRow, Window
from vibesoar_layers.ceilings import ceiling, recorded
from vibesoar_layers.settings import BronzeSettings

log = structlog.get_logger("vibesoar.layers")

AGGREGATE: Final = "bronze"
"""``outbox.aggregate_type`` of the Bronze audit events (no work item, no activity note)."""
MAX_TRANSPORT_ID: Final = 200
MAX_EVENT_KIND: Final = 64
MAX_ENTITY_IDS: Final = 100
MAX_REQUEST_NAME: Final = 64
PARTITION_DAYS_BACK: Final = 89
"""``bronze_ensure_partitions`` creates partitions from 90 days back ..."""
PARTITION_DAYS_AHEAD: Final = 7
"""... to 8 days ahead (exclusive)."""
INSERT_CHUNK: Final = 1000
MAX_READ_BATCHES: Final = 500
HOUR: Final = timedelta(hours=1)
DAY: Final = timedelta(days=1)

SOURCE_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
_REASON = re.compile(r"^[a-z][a-z0-9_]{1,39}$")


class Skip(StrEnum):
    """Why an item of a committed batch is not in Bronze (counted, never raised)."""

    EXCLUDED_SOURCE = "excluded_source"
    """``portal``: KNOTS itself (LAYERS L4)."""
    PAYLOAD_TOO_LARGE = "payload_too_large"
    """Above the 64 KiB a row holds (the intake's own cap is configurable)."""
    UNRECORDABLE = "unrecordable"
    """A field longer than its column, too many entities, or not encodable as UTF-8."""
    OUTSIDE_PARTITIONS = "outside_partitions"
    """Received outside the partition range (90 days back to 7 days ahead)."""
    HOUR_SEALED = "hour_sealed"
    """A late write into an hour already sealed would break the seal."""


def canonical(payload: Mapping[str, JsonValue]) -> bytes:
    """UTF-8, sorted keys, no insignificant whitespace. Raises ``ValueError`` for values
    JSON cannot carry (``NaN``, lone surrogates)."""
    try:
        return json.dumps(
            dict(payload),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except UnicodeEncodeError:
        msg = "the payload is not encodable as UTF-8"
        raise ValueError(msg) from None


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def payload_sha256(payload: Mapping[str, JsonValue]) -> str:
    """The SHA-256 of the canonical payload."""
    return sha256_hex(canonical(payload))


def root_hash(pairs: Iterable[tuple[UUID | str, str]]) -> str:
    """The root hash of a seal: SHA-256 over the lines ``<id>:<payload_sha256>\\n`` of the
    rows, ordered by id (lower-case UUID text) and then hash. An empty hour hashes the
    empty string. An external backend reproduces it in SQL for its reconciliation."""
    digest = hashlib.sha256()
    for item_id, sha in sorted((str(i).lower(), s) for i, s in pairs):
        digest.update(f"{item_id}:{sha}\n".encode("ascii"))
    return digest.hexdigest()


def hour_of(moment: datetime) -> datetime:
    """The UTC hour ``moment`` falls in."""
    return moment.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


def day_of(moment: datetime) -> date:
    """The UTC day ``moment`` falls in (its partition)."""
    return moment.astimezone(UTC).date()


def day_start(day: date) -> datetime:
    return datetime(day.year, day.month, day.day, tzinfo=UTC)


def utcnow() -> datetime:
    return datetime.now(UTC)


def _aware(value: datetime, what: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        msg = f"{what} must be timezone aware"
        raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class BronzeItem:
    """One committed item of a batch, as the intake knows it (LAYERS L5).

    The connector event's ``id``, ``kind``, ``occurredAt``, ``entityIds`` and ``payload``,
    plus the outcome of the Silver step and the versions that produced and read it. The
    classification is not passed: it is the source's ceiling (:mod:`vibesoar_layers
    .ceilings`), never lowered. Invariants are checked here; the messages never name a
    value.
    """

    id: UUID
    """The signal's id, ``UUIDv5(source, transport id)``."""
    source_id: str
    event_kind: str
    occurred_at: datetime
    received_at: datetime
    outcome: BronzeOutcome
    step: BronzeStep
    transport_id: str = field(repr=False)
    payload: Mapping[str, JsonValue] = field(repr=False)
    entity_ids: Sequence[str] = field(default=(), repr=False)
    reason: str | None = None
    flow_id: str | None = None
    flow_version: int | None = None
    connector_version: int | None = None
    request_name: str | None = None
    testing: bool = False

    def __post_init__(self) -> None:
        _aware(self.occurred_at, "occurred_at")
        _aware(self.received_at, "received_at")
        if (self.outcome is BronzeOutcome.REJECTED) != (self.reason is not None):
            msg = "a rejected item, and only a rejected item, names its reason"
            raise ValueError(msg)
        if self.reason is not None and (
            self.reason in TRANSPORT_REJECTS or not _REASON.match(self.reason)
        ):
            msg = "transport rejects are never in Bronze, and a reason is a reason code"
            raise ValueError(msg)
        if (self.step is BronzeStep.FLOW) != (self.flow_id is not None) or (
            self.flow_id is None
        ) != (self.flow_version is None):
            msg = "a flow step, and only a flow step, names the flow and its version"
            raise ValueError(msg)
        if self.flow_version is not None and self.flow_version < 1:
            msg = "a flow version is positive"
            raise ValueError(msg)
        if self.connector_version is not None and self.connector_version < 1:
            msg = "a connector version is positive"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class WriteReport:
    """What one :meth:`BronzeWriter.write` stored: counts and source ids only."""

    stored: int = 0
    bytes: int = 0
    """Payload bytes stored (dropped payloads count nothing)."""
    duplicates: int = 0
    """Ids seen twice in the batch, or already stored on the same UTC day."""
    dropped_budget: int = 0
    skipped: Mapping[str, int] = field(default_factory=dict)
    """Items not stored, per :class:`Skip` reason."""
    budget_exceeded: tuple[str, ...] = ()
    """Sources whose budget of the day was first exceeded by this batch."""
    outcomes: Mapping[str, int] = field(default_factory=dict)
    """Rows stored, per outcome (``knots_bronze_rows_total{outcome}``)."""


@dataclass(frozen=True, slots=True)
class SealRow:
    """One row the broker seals (ND3): a :class:`BronzeRow` of a broker step (``intake``,
    ``request``, ``shadow``) without an outcome, that names its request. A metadata-only
    seal has no payload and no drop reason (Bronze recording off, or a value no row holds);
    a transport reject has no payload and its ``reason``; a budget drop is
    ``payload_dropped: budget`` as for every row (migration 0027)."""

    id: UUID
    received_at: datetime
    source_id: str
    event_kind: str
    occurred_at: datetime
    payload_bytes: int
    payload_sha256: str
    classification: Classification
    step: BronzeStep
    request_name: str
    transport_id: str = field(repr=False)
    entity_ids: tuple[str, ...] = field(default=(), repr=False)
    payload: str | None = field(default=None, repr=False)
    payload_dropped: PayloadDropped | None = None
    testing: bool = False
    reason: str | None = None
    connector_version: int | None = None
    outcome: None = None
    flow_id: None = None
    flow_version: None = None


type StoredRow = BronzeRow | SealRow


def _holds_unit_separators(data: bytes) -> bool:
    """Never true of canonical JSON; ``INSERT_SQL`` relies on that."""
    return b"\x1e" in data or b"\x1f" in data


def _row(item: BronzeItem, today: date) -> BronzeRow | Skip:
    """The stored row of ``item``, or why it cannot be stored."""
    if not recorded(item.source_id):
        return Skip.EXCLUDED_SOURCE
    day = day_of(item.received_at)
    if day < today - timedelta(days=PARTITION_DAYS_BACK) or day > today + timedelta(
        days=PARTITION_DAYS_AHEAD
    ):
        return Skip.OUTSIDE_PARTITIONS
    if (
        not SOURCE_PATTERN.match(item.source_id)
        or not 1 <= len(item.transport_id) <= MAX_TRANSPORT_ID
        or not 1 <= len(item.event_kind) <= MAX_EVENT_KIND
        or len(item.entity_ids) > MAX_ENTITY_IDS
        or (item.request_name is not None and len(item.request_name) > MAX_REQUEST_NAME)
        or (item.flow_id is not None and len(item.flow_id) > MAX_EVENT_KIND)
    ):
        return Skip.UNRECORDABLE
    try:
        data = canonical(item.payload)
    except ValueError:
        return Skip.UNRECORDABLE
    if len(data) > MAX_ITEM_BYTES:
        return Skip.PAYLOAD_TOO_LARGE
    if _holds_unit_separators(data):
        return Skip.UNRECORDABLE
    return BronzeRow(
        id=item.id,
        received_at=item.received_at.astimezone(UTC),
        source_id=item.source_id,
        event_kind=item.event_kind,
        occurred_at=item.occurred_at.astimezone(UTC),
        payload_bytes=len(data),
        payload_sha256=sha256_hex(data),
        classification=ceiling(item.source_id),
        outcome=item.outcome,
        step=item.step,
        transport_id=item.transport_id,
        entity_ids=tuple(item.entity_ids),
        payload=data.decode("utf-8"),
        testing=item.testing,
        reason=item.reason,
        flow_id=item.flow_id,
        flow_version=item.flow_version,
        connector_version=item.connector_version,
        request_name=item.request_name,
    )


PARTITION_EXISTS_SQL: Final = text("SELECT to_regclass(:name) IS NOT NULL")
PARTITION_LOCK_SQL: Final = text(
    "SELECT pg_advisory_xact_lock(hashtext('vibesoar.bronze:partitions'))"
)


class Partitions:
    """The daily partitions this process has seen: the hot path asks once per day."""

    def __init__(self) -> None:
        self._days: set[date] = set()

    async def ensure(self, session: AsyncSession, days: set[date]) -> None:
        """Concurrent batches (the intake writes every source at once) would both create a
        missing day and the second would fail: one at a time, until the creating
        transaction commits. A partition created in this transaction is remembered only
        once it was seen as existing, so a rolled back batch never leaves a stale entry
        behind."""
        for day in sorted(days - self._days):
            name = f"bronze_events_p{day:%Y%m%d}"
            if await session.scalar(PARTITION_EXISTS_SQL, {"name": name}):
                self._days.add(day)
                continue
            await session.execute(PARTITION_LOCK_SQL)
            created = await session.scalar(
                text("SELECT bronze_ensure_partitions(CAST(:day AS date), 1)"), {"day": day}
            )
            if created == 0:
                self._days.add(day)


class BronzeWriter:
    """Writes Bronze in the intake's transaction. One per process: it remembers which
    daily partitions exist, so the hot path asks for a partition once per day."""

    def __init__(self, settings: BronzeSettings | None = None) -> None:
        self._budget = (
            settings if settings is not None else BronzeSettings()
        ).max_bytes_per_source_day
        self._partitions = Partitions()

    @property
    def budget(self) -> int:
        """The byte budget per source and UTC day."""
        return self._budget

    async def write(
        self, session: AsyncSession, items: Sequence[BronzeItem], *, now: datetime | None = None
    ) -> WriteReport:
        """Store the committed ``items`` of one batch (see the module docstring)."""
        skipped: Counter[str] = Counter()
        duplicates = 0
        seen: set[UUID] = set()
        rows: list[BronzeRow] = []
        today = day_of(now if now is not None else utcnow())
        for item in items:
            if item.id in seen:
                duplicates += 1
                continue
            seen.add(item.id)
            row = _row(item, today)
            if isinstance(row, Skip):
                skipped[row.value] += 1
            else:
                rows.append(row)
        if not rows:
            return WriteReport(duplicates=duplicates, skipped=dict(skipped))

        await self._partitions.ensure(session, {day_of(r.received_at) for r in rows})
        fresh = await _not_stored(session, rows)
        duplicates += len(rows) - len(fresh)
        open_rows = await unsealed(session, fresh)
        skipped[Skip.HOUR_SEALED.value] += len(fresh) - len(open_rows)
        budgeted, first_drops = await apply_budget(session, open_rows, self._budget)
        inserted = await insert_rows(session, budgeted)
        duplicates += len(budgeted) - len(inserted)
        await add_counters(session, inserted)
        exceeded = budget_exceeded(session, inserted, first_drops, self._budget)
        return WriteReport(
            stored=len(inserted),
            bytes=sum(r.payload_bytes for r in inserted if r.payload is not None),
            duplicates=duplicates,
            dropped_budget=sum(1 for r in inserted if r.payload_dropped),
            skipped={k: v for k, v in skipped.items() if v},
            budget_exceeded=tuple(exceeded),
            outcomes=dict(Counter(str(r.outcome) for r in inserted if r.outcome is not None)),
        )


async def apply_budget[R: (BronzeRow, SealRow)](
    session: AsyncSession, rows: list[R], budget: int
) -> tuple[list[R], set[tuple[str, date]]]:
    """Drop payloads beyond the source's budget of the day; the (source, day) pairs that
    had no drop before this batch. Every row passed must carry its payload."""
    if not rows:
        return rows, set()
    days = {day_of(r.received_at) for r in rows}
    sources = {r.source_id for r in rows}
    used: Counter[tuple[str, date]] = Counter()
    dropped_before: Counter[tuple[str, date]] = Counter()
    counters = await session.execute(
        select(
            BronzeCounter.source_id,
            BronzeCounter.hour,
            BronzeCounter.bytes,
            BronzeCounter.dropped_budget,
        ).where(
            BronzeCounter.source_id.in_(sources),
            BronzeCounter.hour >= day_start(min(days)),
            BronzeCounter.hour < day_start(max(days)) + DAY,
        )
    )
    for source_id, hour, stored_bytes, dropped in counters:
        key = (source_id, day_of(hour))
        used[key] += stored_bytes
        dropped_before[key] += dropped
    result: list[R] = []
    for row in rows:
        key = (row.source_id, day_of(row.received_at))
        if used[key] + row.payload_bytes > budget:
            result.append(replace(row, payload=None, payload_dropped=PayloadDropped.BUDGET))
        else:
            used[key] += row.payload_bytes
            result.append(row)
    first = {(r.source_id, day_of(r.received_at)) for r in rows}
    return result, {k for k in first if not dropped_before[k]}


def budget_exceeded(
    session: AsyncSession,
    inserted: Sequence[StoredRow],
    first_drops: set[tuple[str, date]],
    budget: int,
) -> list[str]:
    """One ``bronze.budget_exceeded`` event per source and day whose first drop is in
    ``inserted``; the sources, in order."""
    exceeded: list[str] = []
    dropped_now = Counter(
        (r.source_id, day_of(r.received_at)) for r in inserted if r.payload_dropped
    )
    for source_id, day in sorted(first_drops):
        dropped = dropped_now[(source_id, day)]
        if not dropped:
            continue
        exceeded.append(source_id)
        session.add(
            OutboxEvent(
                event_type=AUDIT_BRONZE_BUDGET_EXCEEDED,
                aggregate_type=AGGREGATE,
                aggregate_id=f"{source_id}:{day.isoformat()}",
                actor_id=None,
                payload={
                    "sourceId": source_id,
                    "day": day.isoformat(),
                    "budgetBytes": budget,
                    "dropped": dropped,
                },
            )
        )
        log.info("bronze budget exceeded", source=source_id, day=day.isoformat())
    return exceeded


NOT_STORED_SQL: Final = text(
    "SELECT f.id, f.received_at FROM unnest(CAST(:ids AS uuid[])) AS i(id) "
    "CROSS JOIN LATERAL (SELECT e.id, e.received_at FROM bronze_events e "
    "WHERE e.id = i.id AND e.received_at >= :start AND e.received_at < :end) AS f"
)
"""Driven by the ids, through the ``id`` index of each partition: the statement is
prepared after a few executions, and a generic plan of ``id = ANY(...)`` filters every
row of the day against every id, which grows with the day."""


async def _not_stored(session: AsyncSession, rows: list[BronzeRow]) -> list[BronzeRow]:
    """The rows whose id is not stored yet on the same UTC day."""
    days = {day_of(r.received_at) for r in rows}
    found = await session.execute(
        NOT_STORED_SQL,
        {
            "ids": array_literal(str(r.id) for r in rows),
            "start": day_start(min(days)),
            "end": day_start(max(days)) + DAY,
        },
    )
    stored = {(item_id, day_of(received)) for item_id, received in found}
    return [r for r in rows if (r.id, day_of(r.received_at)) not in stored]


async def unsealed[R: (BronzeRow, SealRow)](session: AsyncSession, rows: list[R]) -> list[R]:
    """The rows whose hour is not sealed yet."""
    if not rows:
        return rows
    sealed = {
        (source_id, hour.astimezone(UTC))
        for source_id, hour in await session.execute(
            select(BronzeSeal.source_id, BronzeSeal.hour).where(
                BronzeSeal.source_id.in_({r.source_id for r in rows}),
                BronzeSeal.hour.in_({hour_of(r.received_at) for r in rows}),
            )
        )
    }
    if not sealed:
        return rows
    return [r for r in rows if (r.source_id, hour_of(r.received_at)) not in sealed]


INSERT_SQL: Final = text(
    "INSERT INTO bronze_events (received_at, id, source_id, connector_version, request_name, "
    "transport_id, event_kind, occurred_at, entity_ids, payload, payload_bytes, payload_sha256, "
    "payload_dropped, classification, testing, outcome, reason, step, flow_id, flow_version) "
    "SELECT r.received_at, r.id, r.source_id, r.connector_version, r.request_name, "
    "r.transport_id, r.event_kind, r.occurred_at, r.entity_ids::jsonb, r.payload, "
    "r.payload_bytes, r.payload_sha256, r.payload_dropped, r.classification, r.testing, "
    "r.outcome, r.reason, r.step, r.flow_id, r.flow_version "
    "FROM unnest(CAST(:received_at AS timestamptz[]), CAST(:id AS uuid[]), "
    "CAST(:source_id AS text[]), CAST(:connector_version AS integer[]), "
    "CAST(:request_name AS text[]), CAST(:transport_id AS text[]), CAST(:event_kind AS text[]), "
    "CAST(:occurred_at AS timestamptz[]), CAST(:entity_ids AS text[]), "
    "string_to_array(CAST(:payload AS text), chr(30), chr(31)), "
    "CAST(:payload_bytes AS integer[]), CAST(:payload_sha256 AS text[]), "
    "CAST(:payload_dropped AS text[]), CAST(:classification AS text[]), "
    "CAST(:testing AS boolean[]), CAST(:outcome AS text[]), CAST(:reason AS text[]), "
    "CAST(:step AS text[]), CAST(:flow_id AS text[]), CAST(:flow_version AS integer[])) "
    "AS r(received_at, id, source_id, connector_version, request_name, transport_id, "
    "event_kind, occurred_at, entity_ids, payload, payload_bytes, payload_sha256, "
    "payload_dropped, classification, testing, outcome, reason, step, flow_id, flow_version) "
    "ON CONFLICT DO NOTHING RETURNING id, received_at"
)
"""One statement per chunk, one array per column: the multi-row ``VALUES`` form costs
the intake more to compile than the database needs to store the rows (the latency budget
of LY-011). The payloads travel as one text, separated by ``RS`` (a dropped one is
``US``): canonical JSON escapes every control character, so neither ever occurs in a
payload, and the text needs none of the escaping of an array literal."""
RS: Final = "\x1e"
US: Final = "\x1f"


def array_literal(values: Iterable[str | None], *, quote: bool = False) -> str:
    """An array literal of values that never need escaping (uuids, times, numbers, hashes,
    codes): built in one join instead of element by element by the driver."""
    if quote:
        return "{" + ",".join("NULL" if v is None else f'"{v}"' for v in values) + "}"
    return "{" + ",".join("NULL" if v is None else v for v in values) + "}"


def _number(value: int | None) -> str | None:
    return None if value is None else str(value)


def _columns(rows: Sequence[StoredRow]) -> dict[str, list[str | None] | str]:
    """The chunk as one value per column. Free text (the transport id, the event kind, the
    entity ids as JSON, the request name, the flow id, the reason) goes as a list the
    driver escapes; everything else as a ready literal of values that need no escaping
    (``SOURCE_PATTERN`` and ``_REASON`` and the enums allow no quote, comma, brace or space)."""
    return {
        "received_at": array_literal(r.received_at.isoformat() for r in rows),
        "id": array_literal(str(r.id) for r in rows),
        "source_id": array_literal((r.source_id for r in rows), quote=True),
        "connector_version": array_literal(_number(r.connector_version) for r in rows),
        "request_name": [r.request_name for r in rows],
        "transport_id": [r.transport_id for r in rows],
        "event_kind": [r.event_kind for r in rows],
        "occurred_at": array_literal(r.occurred_at.isoformat() for r in rows),
        "entity_ids": [json.dumps(list(r.entity_ids)) for r in rows],
        "payload": RS.join(r.payload if r.payload is not None else US for r in rows),
        "payload_bytes": array_literal(str(r.payload_bytes) for r in rows),
        "payload_sha256": array_literal(r.payload_sha256 for r in rows),
        "payload_dropped": array_literal(
            (r.payload_dropped.value if r.payload_dropped is not None else None for r in rows),
            quote=True,
        ),
        "classification": array_literal((r.classification.value for r in rows), quote=True),
        "testing": array_literal("t" if r.testing else "f" for r in rows),
        "outcome": array_literal(
            (None if r.outcome is None else r.outcome.value for r in rows), quote=True
        ),
        "reason": [r.reason for r in rows],
        "step": array_literal((r.step.value for r in rows), quote=True),
        "flow_id": [r.flow_id for r in rows],
        "flow_version": array_literal(_number(r.flow_version) for r in rows),
    }


async def insert_rows[R: (BronzeRow, SealRow)](session: AsyncSession, rows: list[R]) -> list[R]:
    """Insert ``rows``; the rows actually inserted (a concurrent writer may have won)."""
    by_key = {(r.id, r.received_at): r for r in rows}
    inserted: list[R] = []
    for start in range(0, len(rows), INSERT_CHUNK):
        chunk = rows[start : start + INSERT_CHUNK]
        result = await session.execute(INSERT_SQL, _columns(chunk))
        inserted.extend(by_key[(i, at.astimezone(UTC))] for i, at in result)
    return inserted


async def add_counters(session: AsyncSession, rows: Sequence[StoredRow]) -> None:
    """Add the stored rows to ``bronze_counters`` per source and hour (one upsert)."""
    if not rows:
        return
    stored: Counter[tuple[str, datetime]] = Counter()
    stored_bytes: Counter[tuple[str, datetime]] = Counter()
    dropped: Counter[tuple[str, datetime]] = Counter()
    for row in rows:
        key = (row.source_id, hour_of(row.received_at))
        stored[key] += 1
        if row.payload is not None:
            stored_bytes[key] += row.payload_bytes
        if row.payload_dropped is not None:
            dropped[key] += 1
    statement = pg_insert(BronzeCounter).values(
        [
            {
                "source_id": source_id,
                "hour": hour,
                "stored": stored[(source_id, hour)],
                "bytes": stored_bytes[(source_id, hour)],
                "dropped_budget": dropped[(source_id, hour)],
            }
            for source_id, hour in sorted(stored)
        ]
    )
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=[BronzeCounter.source_id, BronzeCounter.hour],
            set_={
                "stored": BronzeCounter.stored + statement.excluded.stored,
                "bytes": BronzeCounter.bytes + statement.excluded.bytes,
                "dropped_budget": BronzeCounter.dropped_budget + statement.excluded.dropped_budget,
            },
        )
    )


class IntegrityCheck(StrEnum):
    PAYLOAD_HASH = "payload_hash"
    """A payload no longer has the hash stored with it."""
    PAYLOAD_BYTES = "payload_bytes"
    SEAL_COUNT = "seal_count"
    """The hour holds more or fewer rows than its seal."""
    SEAL_ROOT = "seal_root"
    """The hour's ``(id, payload_sha256)`` pairs differ from its seal."""
    PARTITION_MISSING = "partition_missing"
    """A sealed day within retention has no partition any more."""
    UNSEALED_HOUR = "unsealed_hour"
    """An hour with rows that the seal task should have sealed by now has no seal."""


class BronzeIntegrityError(Exception):
    """``bronze_integrity``: a read found a row or an hour that differs from what was
    written or sealed (LG5). Names the source, the hour and the check, never a value.

    The read that raises writes nothing; the caller records the failure in its own
    transaction with :func:`record_integrity_failure` (``bronze.integrity_failed``).
    """

    code: Final = "bronze_integrity"

    def __init__(self, source_id: str, hour: datetime, check: IntegrityCheck) -> None:
        self.source_id = source_id
        self.hour = hour
        self.check = check
        super().__init__(
            f"{self.code}: {check.value} (source {source_id}, hour {hour.isoformat()})"
        )


def record_integrity_failure(
    session: AsyncSession, source_id: str, hour: datetime, check: IntegrityCheck
) -> None:
    """One ``bronze.integrity_failed`` audit event: source, hour and check only."""
    session.add(
        OutboxEvent(
            event_type=AUDIT_BRONZE_INTEGRITY_FAILED,
            aggregate_type=AGGREGATE,
            aggregate_id=f"{source_id}:{hour.isoformat()}",
            actor_id=None,
            payload={"sourceId": source_id, "hour": hour.isoformat(), "check": check.value},
        )
    )
    log.warning("bronze integrity failed", source=source_id, hour=hour.isoformat(), check=check)


def row_check(payload: str | None, payload_bytes: int, sha: str) -> IntegrityCheck | None:
    """Re-hash one stored payload; ``None`` when it is intact (or dropped)."""
    if payload is None:
        return None
    data = payload.encode("utf-8")
    if len(data) != payload_bytes:
        return IntegrityCheck.PAYLOAD_BYTES
    if sha256_hex(data) != sha:
        return IntegrityCheck.PAYLOAD_HASH
    return None


@dataclass(frozen=True, slots=True)
class HourDigest:
    row_count: int
    root_sha256: str


async def hour_digest(session: AsyncSession, source_id: str, hour: datetime) -> HourDigest:
    """The count and root hash of one source and hour as stored now. Canary (``testing``)
    rows are not sealed: they are purged after 2 days, inside sealed days."""
    pairs = (
        await session.execute(
            select(BronzeEvent.id, BronzeEvent.payload_sha256).where(
                BronzeEvent.source_id == source_id,
                BronzeEvent.received_at >= hour,
                BronzeEvent.received_at < hour + HOUR,
                BronzeEvent.testing.is_(False),
            )
        )
    ).all()
    return HourDigest(row_count=len(pairs), root_sha256=root_hash((i, s) for i, s in pairs))


def seal_check(digest: HourDigest, row_count: int, root: str) -> IntegrityCheck | None:
    if digest.row_count != row_count:
        return IntegrityCheck.SEAL_COUNT
    if digest.root_sha256 != root:
        return IntegrityCheck.SEAL_ROOT
    return None


NEVER_EXPORTED_STEPS: Final = frozenset({BronzeStep.REQUEST, BronzeStep.SHADOW})
"""Broker steps whose rows never leave: query answers (ND8) and shadow reads (K7). The
broker's seals in the Bronze copy (ADR 0021 ND3, NB-026): what is read back and what
leaves for an external backend (``vibesoar_layers.export``) are the same rows."""

OUTCOME_GRACE: Final = timedelta(hours=1)
"""How long after the end of its UTC day an ``intake`` seal may still be decided: a tick
sealed just before midnight whose batch commits just after it."""


@dataclass(frozen=True, slots=True)
class DecidedOutcome:
    """The outcome the intake recorded for an ``intake`` seal (a ``bronze_outcomes`` row)."""

    outcome: BronzeOutcome
    step: BronzeStep
    decided_at: datetime
    reason: str | None = None
    flow_id: str | None = None
    flow_version: int | None = None


def outcome_deadline(received_at: datetime) -> datetime:
    """The last moment an outcome of a seal received at ``received_at`` counts: the end of
    its UTC day plus :data:`OUTCOME_GRACE`."""
    return day_start(day_of(received_at)) + DAY + OUTCOME_GRACE


def with_outcome(row: BronzeRow, decided: DecidedOutcome) -> BronzeRow:
    """An ``intake`` seal with the outcome the intake recorded for it: what is exported."""
    if row.step is not BronzeStep.INTAKE or row.outcome is not None:
        msg = "only an intake seal takes its outcome from bronze_outcomes"
        raise ValueError(msg)
    return replace(
        row,
        outcome=decided.outcome,
        step=decided.step,
        reason=decided.reason,
        flow_id=decided.flow_id,
        flow_version=decided.flow_version,
    )


def outcome_of(
    event: type[BronzeEvent] = BronzeEvent, outcome: type[BronzeItemOutcome] = BronzeItemOutcome
) -> ColumnElement[bool]:
    """The join of a ``bronze_events`` row to its ``bronze_outcomes`` row (an outer join)."""
    return and_(outcome.received_at == event.received_at, outcome.item_id == event.id)


OUTCOME_OF_ITEM: Final = outcome_of()


def leaves(
    at: datetime,
    event: type[BronzeEvent] = BronzeEvent,
    outcome: type[BronzeItemOutcome] = BronzeItemOutcome,
) -> ColumnElement[bool]:
    """SQL for "not ``never`` at ``at``" of ``vibesoar_layers.export.export_state``, over
    ``bronze_events`` outer-joined with its outcome (:func:`outcome_of`; ``event`` and
    ``outcome`` may be aliases): the rows of ADR 0019 section 3.1's Bronze, which ship now
    or once their outcome is recorded. A row that never leaves never holds a place in a
    source's batch, never counts as missing from the copy and is never read back as a
    batch (no request or shadow seal, no transport reject, no seal never decided)."""
    deadline = (
        func.date_trunc("day", event.received_at, "UTC", type_=DateTime(timezone=True))
        + DAY
        + OUTCOME_GRACE
    )
    return and_(
        event.step.not_in(sorted(NEVER_EXPORTED_STEPS)),
        or_(
            event.outcome.is_not(None),
            and_(
                event.step == BronzeStep.INTAKE,
                event.reason.is_(None),
                or_(
                    and_(outcome.item_id.is_(None), deadline >= at),
                    outcome.decided_at <= deadline,
                ),
            ),
        ),
    )


def _from_db(event: BronzeEvent) -> BronzeRow:
    return BronzeRow(
        id=event.id,
        received_at=event.received_at.astimezone(UTC),
        source_id=event.source_id,
        event_kind=event.event_kind,
        occurred_at=event.occurred_at.astimezone(UTC),
        payload_bytes=event.payload_bytes,
        payload_sha256=event.payload_sha256,
        classification=event.classification,
        outcome=event.outcome,
        step=event.step,
        transport_id=event.transport_id,
        entity_ids=tuple(event.entity_ids),
        payload=event.payload,
        payload_dropped=event.payload_dropped,
        testing=event.testing,
        reason=event.reason,
        flow_id=event.flow_id,
        flow_version=event.flow_version,
        connector_version=event.connector_version,
        request_name=event.request_name,
    )


def recorded_outcome(outcome: BronzeItemOutcome | None) -> DecidedOutcome | None:
    """A ``bronze_outcomes`` row as the outcome of its seal (``None`` stays ``None``)."""
    if outcome is None:
        return None
    return DecidedOutcome(
        outcome=outcome.outcome,
        step=outcome.step,
        decided_at=outcome.decided_at.astimezone(UTC),
        reason=outcome.reason,
        flow_id=outcome.flow_id,
        flow_version=outcome.flow_version,
    )


def _with_recorded(row: BronzeRow, outcome: BronzeItemOutcome | None) -> BronzeRow:
    decided = recorded_outcome(outcome)
    return row if decided is None or row.outcome is not None else with_outcome(row, decided)


async def read_batches(
    session: AsyncSession,
    source: str,
    window: Window,
    limit: int,
    *,
    include_testing: bool = False,
) -> AsyncIterator[BronzeBatch]:
    """The first ``limit`` batches of ``source`` received in ``window``, oldest first.

    A batch is the items of one commit (same source and ``received_at``). An id stored
    twice (a re-read on a later day) is returned once, with its first row. Every row is
    re-hashed and every sealed hour it falls in is checked against its seal before the
    first batch is returned; a difference raises :class:`BronzeIntegrityError`. Canary
    rows are left out unless ``include_testing``. System scope, as ``app_rw``.

    Broker seals (ND3, NB-026): only the rows of the Bronze copy (:func:`leaves`) are
    read; an ``intake`` seal comes with the outcome the intake recorded for it
    (:func:`with_outcome`), so a reprocess finds what a flow rejected. Request and shadow
    seals, transport rejects and seals never decided are never a batch.
    """
    if not 1 <= limit <= MAX_READ_BATCHES:
        msg = f"limit must be between 1 and {MAX_READ_BATCHES}"
        raise ValueError(msg)
    at = utcnow()
    scope = [
        BronzeEvent.source_id == source,
        BronzeEvent.received_at >= window.start,
        BronzeEvent.received_at < window.end,
        leaves(at),
    ]
    if not include_testing:
        scope.append(BronzeEvent.testing.is_(False))
    keys = list(
        await session.scalars(
            select(BronzeEvent.received_at)
            .outerjoin(BronzeItemOutcome, OUTCOME_OF_ITEM)
            .where(*scope)
            .group_by(BronzeEvent.received_at)
            .order_by(BronzeEvent.received_at)
            .limit(limit)
        )
    )
    if not keys:
        return
    earlier = aliased(BronzeEvent)
    earlier_outcome = aliased(BronzeItemOutcome)
    found = await session.execute(
        select(BronzeEvent, BronzeItemOutcome)
        .outerjoin(BronzeItemOutcome, OUTCOME_OF_ITEM)
        .where(
            *scope,
            BronzeEvent.received_at <= keys[-1],
            BronzeEvent.received_at.in_(keys),
            ~exists(
                select(earlier.id)
                .outerjoin(earlier_outcome, outcome_of(earlier, earlier_outcome))
                .where(
                    earlier.id == BronzeEvent.id,
                    earlier.received_at < BronzeEvent.received_at,
                    leaves(at, earlier, earlier_outcome),
                )
            ),
        )
        .order_by(BronzeEvent.received_at, BronzeEvent.id)
    )
    rows = [_with_recorded(_from_db(event), outcome) for event, outcome in found.all()]

    for row in rows:
        check = row_check(row.payload, row.payload_bytes, row.payload_sha256)
        if check is not None:
            raise BronzeIntegrityError(source, hour_of(row.received_at), check)
    hours = sorted({hour_of(r.received_at) for r in rows})
    seals = await session.execute(
        select(BronzeSeal.hour, BronzeSeal.row_count, BronzeSeal.root_sha256).where(
            BronzeSeal.source_id == source, BronzeSeal.hour.in_(hours)
        )
    )
    for hour, row_count, root in seals:
        sealed_hour = hour.astimezone(UTC)
        check = seal_check(await hour_digest(session, source, sealed_hour), row_count, root)
        if check is not None:
            raise BronzeIntegrityError(source, sealed_hour, check)

    batch: list[BronzeRow] = []
    for row in rows:
        if batch and row.received_at != batch[0].received_at:
            yield BronzeBatch(source, batch[0].received_at, tuple(batch))
            batch = []
        batch.append(row)
    if batch:
        yield BronzeBatch(source, batch[0].received_at, tuple(batch))
