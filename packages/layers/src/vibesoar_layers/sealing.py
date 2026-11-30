"""The broker's seals in Bronze (ADR 0021 section 3, ND3 and ND4, NB-012).

:class:`BronzeSealWriter` is the SDK's ``SealSink``: the broker hands it every item a
call fetched (``vibesoar_connector_sdk.broker.seal``) and delivers nothing before
:meth:`BronzeSealWriter.seal` has **committed** one row per item and returned a receipt
for each. One call:

- stores the rows of ND3 in ``bronze_events``: step ``intake``, ``request`` or
  ``shadow``, no outcome, the declared request, the connector version, the source's
  ceiling as classification (never lowered), the payload as canonical JSON with its
  SHA-256;
- **seals every item, always.** A transport reject (``transport_schema``, ``too_deep``,
  ``oversize``) is a metadata-only seal with its hash, size and reason and never its
  payload. With ``VIBESOAR_BRONZE_ENABLED=false`` every item is a metadata-only seal (hash
  and size). An item with a value no row can hold (a transport id longer than 200
  characters, a kind longer than 64, more than 100 entities, a value JSON cannot carry) is
  a metadata-only seal under stand-in values (``sha256:<hash>``);
- de-duplicates by id, payload hash, step and ``testing`` per UTC day: an item sealed
  before on the same day with the same hash is not stored again, and its receipt names
  that row. The same id with another hash is stored again (one microsecond later within
  one call). A canary's ``testing`` copy and a real read never stand in for each other
  (NB-037b): a real read after a testing copy is a real row of its own, so it is sealed,
  decided and kept as Bronze when the copy goes after 2 days, and a testing tick after a
  real read writes its own ``testing`` row;
- applies the byte budget per source and UTC day and its ``bronze.budget_exceeded`` event
  unchanged (``payload_dropped: budget``), and adds the rows to ``bronze_counters``;
- **fails closed:** an excluded source (``portal``), a sealed hour, a day outside the
  partitions, a conflicting concurrent write or any database error raises, the
  transaction rolls back and the broker fails the call with ``seal_failed``. Nothing is
  retried here, so no second attempt ever gets a fresh budget.

``received_at`` is the database's ``now()`` of the seal's transaction, so an outcome
written later (``decided_at = now()`` of a later transaction) is never dated before it.

:func:`record_outcomes` writes the outcomes the intake decides later into
``bronze_outcomes`` (insert-only, in the intake's batch transaction, NB-021).

Logs and exceptions carry ids, counts, hashes, source ids and codes only (LG13).
"""

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Final
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk.broker.seal import (
    SealCandidate,
    SealContext,
    SealReceipt,
    SealState,
)
from vibesoar_contracts.layers import (
    BROKER_STEPS,
    MAX_ITEM_BYTES,
    TRANSPORT_REJECTS,
    BronzeOutcome,
    BronzeStep,
)
from vibesoar_layers.bronze import (
    DAY,
    MAX_ENTITY_IDS,
    MAX_EVENT_KIND,
    MAX_REQUEST_NAME,
    MAX_TRANSPORT_ID,
    PARTITION_DAYS_AHEAD,
    PARTITION_DAYS_BACK,
    SOURCE_PATTERN,
    Partitions,
    SealRow,
    add_counters,
    apply_budget,
    array_literal,
    budget_exceeded,
    canonical,
    day_of,
    day_start,
    insert_rows,
    sha256_hex,
    unsealed,
    utcnow,
)
from vibesoar_layers.ceilings import ceiling, recorded
from vibesoar_layers.settings import BronzeSettings

ItemId = Callable[[str, str], UUID]
"""The Bronze id of an item from its source and transport id: the signal's id,
``vibesoar_worker.detection.store.signal_id`` (``UUIDv5(source, transport id)``)."""
Clock = Callable[[], datetime]

STAND_IN: Final = "sha256:"
"""The prefix of a stand-in key: an item without a transport id is keyed by its payload
hash, a transport id too long for its column by its own hash."""
_ONE_MICROSECOND: Final = timedelta(microseconds=1)
DECIDERS: Final = frozenset({BronzeStep.FLOW, BronzeStep.BUILTIN, BronzeStep.BUILTIN_DETECTION})
"""Who decides an outcome (never a broker step)."""


class SealWriteError(Exception):
    """A seal that cannot be written as asked. Names the code only; the broker turns it
    into ``seal_failed``."""

    def __init__(self, code: str) -> None:
        super().__init__(f"seal_write: {code}")
        self.code = code


@dataclass(frozen=True, slots=True)
class SealReport:
    """What one :meth:`BronzeSealWriter.write` stored: counts only."""

    sealed: int = 0
    """Items confirmed (every candidate)."""
    stored: int = 0
    """Rows inserted (the rest were duplicates of rows sealed before)."""
    bytes: int = 0
    """Payload bytes stored."""
    duplicates: int = 0
    metadata_only: int = 0
    rejected: int = 0
    dropped_budget: int = 0
    budget_exceeded: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _Encoded:
    sha256: str
    data: bytes | None
    """The canonical payload, ``None`` when JSON cannot carry a value of it."""


def _encode(payload: Mapping[str, JsonValue]) -> _Encoded:
    """A payload JSON cannot carry (``NaN``, a lone surrogate) is still sealed by hash, of
    its escaped form."""
    try:
        data = canonical(payload)
    except (ValueError, RecursionError):
        fallback = json.dumps(
            dict(payload), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
        return _Encoded(sha256_hex(fallback), None)
    return _Encoded(sha256_hex(data), data)


def _stand_in(value: str) -> str:
    return STAND_IN + hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def _check_context(context: SealContext) -> None:
    if not recorded(context.source_id):
        raise SealWriteError("excluded_source")
    if not SOURCE_PATTERN.match(context.source_id):
        raise SealWriteError("source_format")
    if context.step not in BROKER_STEPS:
        raise SealWriteError("step")
    if not 1 <= len(context.request_name) <= MAX_REQUEST_NAME:
        raise SealWriteError("request_name")


EXISTING_SQL: Final = text(
    "SELECT f.id, f.received_at, f.payload_sha256 FROM unnest(CAST(:ids AS uuid[])) AS i(id) "
    "CROSS JOIN LATERAL (SELECT e.id, e.received_at, e.payload_sha256 FROM bronze_events e "
    "WHERE e.id = i.id AND e.received_at >= :start AND e.received_at < :end "
    "AND e.step = :step AND e.testing = :testing) AS f"
)
"""The rows of the same step and ``testing`` flag sealed on the same UTC day for these
ids, driven by the ids through the ``id`` index of each partition (as
``bronze.NOT_STORED_SQL``)."""
NOW_SQL: Final = text("SELECT now()")


async def _existing(
    session: AsyncSession, ids: set[UUID], day: date, step: BronzeStep, testing: bool
) -> dict[tuple[UUID, str], datetime]:
    """``(id, hash)`` of the rows sealed on ``day`` with ``step`` and ``testing``: the
    earliest row."""
    found = await session.execute(
        EXISTING_SQL,
        {
            "ids": array_literal(str(i) for i in sorted(ids)),
            "start": day_start(day),
            "end": day_start(day) + DAY,
            "step": step.value,
            "testing": testing,
        },
    )
    earliest: dict[tuple[UUID, str], datetime] = {}
    for item_id, received, sha in found:
        key = (item_id, sha)
        at = received.astimezone(UTC)
        if key not in earliest or at < earliest[key]:
            earliest[key] = at
    return earliest


@dataclass(frozen=True, slots=True)
class _Planned:
    """One candidate: its row to insert, or the row that already holds its seal."""

    item_id: UUID
    sha256: str
    size: int
    state: SealState
    received_at: datetime
    row: SealRow | None = field(default=None, repr=False)


class BronzeSealWriter:
    """The broker's ``SealSink`` over the built-in Bronze store (see the module docstring).

    One per process: it remembers which daily partitions exist. ``sessions`` must give
    transactions in system scope as ``app_rw`` (``vibesoar_db.rls.system_sessions``);
    ``item_id`` is the signal id function (:data:`ItemId`). ``settings`` gives
    ``enabled`` and the byte budget. ``clock`` replaces the database's ``now()`` (tests)."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        *,
        item_id: ItemId,
        settings: BronzeSettings | None = None,
        clock: Clock | None = None,
    ) -> None:
        resolved = settings if settings is not None else BronzeSettings()
        self._sessions = sessions
        self._item_id = item_id
        self._enabled = resolved.enabled
        self._budget = resolved.max_bytes_per_source_day
        self._clock = clock
        self._partitions = Partitions()

    def __repr__(self) -> str:
        return f"BronzeSealWriter(enabled={self._enabled})"

    @property
    def enabled(self) -> bool:
        """Whether payloads are stored; ``False``: every seal is metadata only."""
        return self._enabled

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> list[SealReceipt]:
        """Seal ``candidates`` in a transaction of its own and commit it: the receipts are
        returned only for rows that are durable."""
        if not candidates:
            return []
        async with self._sessions() as session, session.begin():
            receipts, _report = await self.write(session, context, candidates)
        return receipts

    async def write(
        self, session: AsyncSession, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> tuple[list[SealReceipt], SealReport]:
        """Seal ``candidates`` in the caller's transaction (system scope, ``app_rw``)."""
        if not candidates:
            return [], SealReport()
        _check_context(context)
        received = await self._now(session)
        today = day_of(utcnow())
        day = day_of(received)
        if day < today - timedelta(days=PARTITION_DAYS_BACK) or day > today + timedelta(
            days=PARTITION_DAYS_AHEAD
        ):
            raise SealWriteError("outside_partitions")
        encoded = [_encode(c.payload) for c in candidates]
        keys = [
            c.transport_id if c.transport_id is not None else STAND_IN + e.sha256
            for c, e in zip(candidates, encoded, strict=True)
        ]
        ids = [self._item_id(context.source_id, key) for key in keys]
        existing = await _existing(session, set(ids), day, context.step, context.testing)

        planned: list[_Planned] = []
        in_call: dict[tuple[UUID, str], datetime] = {}
        per_id: dict[UUID, int] = {}
        for candidate, enc, key, item_id in zip(candidates, encoded, keys, ids, strict=True):
            pair = (item_id, enc.sha256)
            holder = existing.get(pair) or in_call.get(pair)
            if holder is not None:
                planned.append(
                    _Planned(item_id, enc.sha256, candidate.size, SealState.DUPLICATE, holder)
                )
                continue
            at = received + per_id.get(item_id, 0) * _ONE_MICROSECOND
            per_id[item_id] = per_id.get(item_id, 0) + 1
            in_call[pair] = at
            planned.append(self._plan(context, candidate, enc, key, item_id, at))

        exceeded, inserted = await self._store(session, [p.row for p in planned if p.row])
        stored = {(r.id, r.received_at): r for r in inserted}
        receipts = [
            SealReceipt(
                item_id=p.item_id,
                received_at=p.received_at,
                sha256=p.sha256,
                size=p.size,
                state=self._state(p, stored),
            )
            for p in planned
        ]
        return receipts, SealReport(
            sealed=len(receipts),
            stored=len(inserted),
            bytes=sum(r.payload_bytes for r in inserted if r.payload is not None),
            duplicates=sum(1 for p in planned if p.state is SealState.DUPLICATE),
            metadata_only=sum(1 for r in receipts if r.state is SealState.METADATA_ONLY),
            rejected=sum(1 for r in receipts if r.state is SealState.REJECTED),
            dropped_budget=sum(1 for r in inserted if r.payload_dropped is not None),
            budget_exceeded=exceeded,
        )

    async def _now(self, session: AsyncSession) -> datetime:
        if self._clock is not None:
            moment = self._clock()
        else:
            found = await session.scalar(NOW_SQL)
            if not isinstance(found, datetime):
                raise SealWriteError("clock")
            moment = found
        if moment.tzinfo is None or moment.utcoffset() is None:
            raise SealWriteError("clock")
        return moment.astimezone(UTC)

    def _plan(
        self,
        context: SealContext,
        candidate: SealCandidate,
        enc: _Encoded,
        key: str,
        item_id: UUID,
        at: datetime,
    ) -> _Planned:
        transport_id = key if len(key) <= MAX_TRANSPORT_ID else _stand_in(key)
        kind = candidate.event_kind
        event_kind = kind if 1 <= len(kind) <= MAX_EVENT_KIND else _stand_in(kind)[:MAX_EVENT_KIND]
        entities = candidate.entity_ids
        fits = (
            transport_id == key
            and event_kind == kind
            and len(entities) <= MAX_ENTITY_IDS
            and enc.data is not None
            and len(enc.data) <= MAX_ITEM_BYTES
        )
        size = len(enc.data) if enc.data is not None else candidate.size
        if candidate.reject is not None:
            state, payload, reason = SealState.REJECTED, None, candidate.reject.value
        elif not self._enabled or not fits or enc.data is None:
            state, payload, reason = SealState.METADATA_ONLY, None, None
        else:
            state, payload, reason = SealState.STORED, enc.data.decode("utf-8"), None
        row = SealRow(
            id=item_id,
            received_at=at,
            source_id=context.source_id,
            event_kind=event_kind,
            occurred_at=(candidate.occurred_at or at).astimezone(UTC),
            payload_bytes=min(size, MAX_ITEM_BYTES),
            payload_sha256=enc.sha256,
            classification=ceiling(context.source_id),
            step=context.step,
            request_name=context.request_name,
            transport_id=transport_id,
            entity_ids=tuple(entities) if len(entities) <= MAX_ENTITY_IDS else (),
            payload=payload,
            testing=context.testing,
            reason=reason,
            connector_version=context.connector_version,
        )
        return _Planned(item_id, enc.sha256, candidate.size, state, at, row)

    @staticmethod
    def _state(planned: _Planned, stored: Mapping[tuple[UUID, datetime], SealRow]) -> SealState:
        if planned.row is None:
            return planned.state
        row = stored[(planned.item_id, planned.received_at)]
        return SealState.BUDGET if row.payload_dropped is not None else planned.state

    async def _store(
        self, session: AsyncSession, rows: list[SealRow]
    ) -> tuple[tuple[str, ...], list[SealRow]]:
        """Partitions, the sealed-hour check, the budget, the insert, the counters and
        the budget event; the sources first over budget and the rows stored. On the
        database's clock the hour has not ended, and the database refuses a seal of an hour
        that has not ended (0024): only an injected clock can name a sealed one. Fewer rows
        inserted than planned means a concurrent seal of the same instant."""
        if not rows:
            return (), []
        await self._partitions.ensure(session, {day_of(r.received_at) for r in rows})
        if self._clock is not None and len(await unsealed(session, rows)) != len(rows):
            raise SealWriteError("hour_sealed")
        with_payload = [r for r in rows if r.payload is not None]
        without = [r for r in rows if r.payload is None]
        budgeted, first_drops = await apply_budget(session, with_payload, self._budget)
        final = budgeted + without
        inserted = await insert_rows(session, final)
        if len(inserted) != len(final):
            raise SealWriteError("conflict")
        await add_counters(session, inserted)
        exceeded = budget_exceeded(session, inserted, first_drops, self._budget)
        return tuple(exceeded), inserted


@dataclass(frozen=True, slots=True)
class ItemOutcome:
    """The outcome of one sealed ``intake`` item (``bronze_outcomes``), named by the row
    that holds its seal (``SealedEntry.received_at`` and ``.item_id``)."""

    received_at: datetime
    item_id: UUID
    outcome: BronzeOutcome
    step: BronzeStep
    reason: str | None = None
    flow_id: str | None = None
    flow_version: int | None = None

    def __post_init__(self) -> None:
        if self.received_at.tzinfo is None or self.received_at.utcoffset() is None:
            msg = "received_at must be timezone aware"
            raise ValueError(msg)
        if self.step not in DECIDERS:
            msg = "an outcome is decided by a flow, the built-in step or detection's tap"
            raise ValueError(msg)
        if (self.outcome is BronzeOutcome.REJECTED) != (self.reason is not None):
            msg = "a rejected item, and only a rejected item, names its reason"
            raise ValueError(msg)
        if self.reason is not None and self.reason in TRANSPORT_REJECTS:
            msg = "a transport reject is sealed with its reason and has no outcome"
            raise ValueError(msg)
        if (self.step is BronzeStep.FLOW) != (self.flow_id is not None) or (
            self.flow_id is None
        ) != (self.flow_version is None):
            msg = "a flow step, and only a flow step, names the flow and its version"
            raise ValueError(msg)


OUTCOMES_SQL: Final = text(
    "INSERT INTO bronze_outcomes (received_at, item_id, outcome, reason, step, flow_id, "
    "flow_version) SELECT * FROM unnest(CAST(:received_at AS timestamptz[]), "
    "CAST(:item_id AS uuid[]), CAST(:outcome AS text[]), CAST(:reason AS text[]), "
    "CAST(:step AS text[]), CAST(:flow_id AS text[]), CAST(:flow_version AS integer[]))"
)
"""One statement for all outcomes, one array per column (as the Bronze insert)."""


async def record_outcomes(session: AsyncSession, outcomes: Sequence[ItemOutcome]) -> int:
    """Insert ``outcomes`` in the caller's transaction (system scope, ``app_rw``); the
    number written. Insert-only and once per item: a second outcome for an item, or one
    for a row that is not a sealed ``intake`` item, raises (the database's check)."""
    if not outcomes:
        return 0
    await session.execute(
        OUTCOMES_SQL,
        {
            "received_at": array_literal(
                o.received_at.astimezone(UTC).isoformat() for o in outcomes
            ),
            "item_id": array_literal(str(o.item_id) for o in outcomes),
            "outcome": array_literal((o.outcome.value for o in outcomes), quote=True),
            "reason": [o.reason for o in outcomes],
            "step": array_literal((o.step.value for o in outcomes), quote=True),
            "flow_id": [o.flow_id for o in outcomes],
            "flow_version": array_literal(
                None if o.flow_version is None else str(o.flow_version) for o in outcomes
            ),
        },
    )
    return len(outcomes)


__all__ = [
    "DECIDERS",
    "STAND_IN",
    "BronzeSealWriter",
    "ItemId",
    "ItemOutcome",
    "SealReport",
    "SealWriteError",
    "record_outcomes",
]
