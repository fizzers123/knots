"""The Bronze side of a lineage: metadata only, never a payload (ADR 0019 sections 3 and 4).

``bronze_lineage(ids)`` (migration 0021, ``SECURITY DEFINER``) answers for the items of
linked signals and of the detection tap only, with their hour's seal and whether they are
kept as evidence. The caller passes only ids it already read under its own row level
security (the signals of a work item it reads), so the function never widens what a
person sees: it adds the metadata of items whose signal the person sees anyway.

An item the function does not return is either ``not_recorded`` (history from before
Bronze, a source Bronze skips, an item the writer skipped) or ``expired_before_link``:
Bronze was recording the source in that hour (``bronze_counters``, counts only, never
purged) and the item is older than the retention, so the purge dropped it before the
signal was linked (a linked signal's item would be in ``bronze_evidence``).

**Bronze on notebooks** (ADR 0021 section 3, ND3, NB-024). The broker seals every item
before a notebook sees it, and the intake (or detection's tap) writes its outcome later
into ``bronze_outcomes``. An item the broker sealed that has no outcome yet is
``awaiting_outcome`` (the "sealed" state of the backlog; ``sealed`` already means "its
hour is sealed"); once the outcome is written it is ``recorded``, ``sealed`` or
``retained`` with that outcome, as on the legacy path. A VS-020 alert read through an
intake notebook has no Bronze row of the tap's own: its item is the broker's seal, id
:func:`seal_id` of its source and transport id.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Final
from uuid import UUID, uuid5

import structlog
from pydantic import ValidationError
from sqlalchemy import Uuid, bindparam, select, text, tuple_
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.context import MAX_BRONZE_REFS
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import (
    MAX_LINEAGE_ITEMS,
    TESTING_RETENTION_DAYS,
    BronzeItemMeta,
    BronzeLineage,
    BronzeState,
)
from vibesoar_db.models import BronzeCounter
from vibesoar_layers.settings import load_settings

log = structlog.get_logger("vibesoar.lineage")

ITEM_NAMESPACE: Final = UUID("6f1d3c52-8a47-4e0b-9c2d-1b5e7a9f3d64")
"""The namespace of every Bronze item id (``vibesoar_worker.detection.store
.SIGNAL_NAMESPACE``; the API does not import the worker, a test pins the two together)."""


def seal_id(source_id: str, transport_id: str) -> UUID:
    """The id the broker seals an item under: ``UUIDv5(source, transport id)``, the id of
    the signal the intake makes of it (``signal_id``)."""
    return uuid5(ITEM_NAMESPACE, f"{source_id}\n{transport_id}")


_LINEAGE = text(
    "SELECT id, source_id, connector_version, request_name, event_kind, received_at, "
    "occurred_at, outcome, reason, step, flow_id, flow_version, payload_sha256, "
    "payload_bytes, payload_dropped, classification, testing, sealed, held_at "
    "FROM bronze_lineage(:ids)"
).bindparams(bindparam("ids", type_=ARRAY(Uuid())))


@lru_cache(maxsize=1)
def retention_days() -> int:
    """The configured retention of unlinked items (``VIBESOAR_BRONZE_RETENTION_DAYS``)."""
    return load_settings().retention_days


@dataclass(frozen=True)
class Found:
    """One item as ``bronze_lineage`` returns it, with its classification for the policy
    and when Bronze received it (the retention counts from it)."""

    meta: BronzeItemMeta
    classification: Classification
    received_at: datetime


def _hour(moment: datetime) -> datetime:
    return moment.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


def _state(sealed: bool, held_at: datetime | None, decided: bool) -> BronzeState:
    """An item without an outcome is sealed by the broker and awaits its outcome (ND3)."""
    if not decided:
        return BronzeState.AWAITING_OUTCOME
    if held_at is not None:
        return BronzeState.RETAINED
    return BronzeState.SEALED if sealed else BronzeState.RECORDED


async def items(session: AsyncSession, ids: Iterable[UUID]) -> dict[UUID, Found]:
    """The metadata of the recorded items among ``ids`` (at most 500), by id. An item
    outside the contract is logged by its id only (LG13): which item, never which value
    failed."""
    wanted = sorted(set(ids), key=str)[:MAX_LINEAGE_ITEMS]
    if not wanted:
        return {}
    found: dict[UUID, Found] = {}
    for row in (await session.execute(_LINEAGE, {"ids": wanted})).mappings():
        decided = row["outcome"] is not None
        state = _state(bool(row["sealed"]), row["held_at"], decided)
        try:
            meta = BronzeItemMeta(
                id=str(row["id"]),
                source_id=row["source_id"],
                connector_version=row["connector_version"],
                request_name=row["request_name"],
                event_kind=row["event_kind"],
                received_at=row["received_at"],
                occurred_at=row["occurred_at"],
                outcome=row["outcome"],
                reason=row["reason"],
                step=row["step"],
                flow_id=row["flow_id"],
                flow_version=row["flow_version"],
                payload_sha256=row["payload_sha256"],
                payload_bytes=row["payload_bytes"],
                payload_dropped=row["payload_dropped"],
                classification=row["classification"],
                testing=row["testing"],
                state=state,
                held_at=row["held_at"] if state is BronzeState.RETAINED else None,
            )
        except ValidationError:
            log.warning("bronze item metadata outside the contract", item_id=str(row["id"]))
            continue
        found[row["id"]] = Found(
            meta=meta,
            classification=Classification(row["classification"]),
            received_at=row["received_at"],
        )
    return found


_REF_STATES = text("SELECT id, state FROM bronze_ref_states(:ids)").bindparams(
    bindparam("ids", type_=ARRAY(Uuid()))
)
REF_BATCH: Final = MAX_BRONZE_REFS
"""``bronze_ref_states`` answers at most 64 ids per call (migration 0028)."""


async def ref_states(session: AsyncSession, ids: Iterable[UUID]) -> dict[UUID, BronzeState]:
    """The state of each stored item among ``ids`` that a context section cites
    (``retained``, ``sealed`` or ``recorded``); ids only, never metadata (ND8)."""
    wanted = sorted(set(ids), key=str)
    found: dict[UUID, BronzeState] = {}
    for start in range(0, len(wanted), REF_BATCH):
        batch = wanted[start : start + REF_BATCH]
        for item_id, state in await session.execute(_REF_STATES, {"ids": batch}):
            try:
                found[item_id] = BronzeState(state)
            except ValueError:
                log.warning("bronze ref state outside the contract", item_id=str(item_id))
    return found


def ref_of(
    item_id: UUID,
    source_id: str | None,
    fetched_at: datetime | None,
    found: dict[UUID, BronzeState],
    recording: set[tuple[str, datetime]],
    now: datetime,
) -> BronzeState:
    """A cited item's state; one the database no longer has is ``expired_before_link``
    when Bronze recorded its source in the hour of the answer and the answer is older than
    the retention (request items are never kept as evidence), else ``not_recorded``."""
    state = found.get(item_id)
    if state is not None:
        return state
    if (
        source_id is not None
        and fetched_at is not None
        and (source_id, _hour(fetched_at)) in recording
        and fetched_at < now - timedelta(days=retention_days())
    ):
        return BronzeState.EXPIRED_BEFORE_LINK
    return BronzeState.NOT_RECORDED


async def recording_hours(
    session: AsyncSession, keys: Sequence[tuple[str, datetime]]
) -> set[tuple[str, datetime]]:
    """The ``(source, hour)`` pairs of ``keys`` in which Bronze stored items of the source."""
    pairs = sorted({(source, _hour(at)) for source, at in keys})
    if not pairs:
        return set()
    rows = await session.execute(
        select(BronzeCounter.source_id, BronzeCounter.hour).where(
            tuple_(BronzeCounter.source_id, BronzeCounter.hour).in_(pairs),
            BronzeCounter.stored > 0,
        )
    )
    return {(source, hour.astimezone(UTC)) for source, hour in rows}


def lineage_of(
    item_id: UUID,
    source_id: str,
    received_at: datetime,
    found: dict[UUID, Found],
    recording: set[tuple[str, datetime]],
    now: datetime,
) -> BronzeLineage:
    """The Bronze state of one signal (or alert) and, when recorded, its metadata."""
    hit = found.get(item_id)
    if hit is not None:
        meta = hit.meta
        until = None
        if meta.state in (BronzeState.RECORDED, BronzeState.SEALED, BronzeState.AWAITING_OUTCOME):
            days = TESTING_RETENTION_DAYS if meta.testing else retention_days()
            until = hit.received_at + timedelta(days=days)
        return BronzeLineage(state=meta.state, item=meta, retained_until=until)
    expired = (source_id, _hour(received_at)) in recording and received_at < now - timedelta(
        days=retention_days()
    )
    return BronzeLineage(
        state=BronzeState.EXPIRED_BEFORE_LINK if expired else BronzeState.NOT_RECORDED
    )
