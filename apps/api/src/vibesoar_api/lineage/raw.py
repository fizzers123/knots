"""``getSignalRaw``: the raw Bronze item of a linked signal (LAYERS L7, ADR 0019 section 3.3).

Order (deny by default, no oracle):

1. **The role**, before anything is read: ``platform_admin`` and ``auditor`` (even next to
   another role) and every role without ``bronze.raw_read`` (``analyst_l1``,
   ``soc_lead``, ``approver``, ...) get 403, the same for every signal id.
2. **The signal**, under the caller's row level security, linked signals only (the flag
   ``vibesoar.unlinked_signals`` is set empty, whatever the connection carried), and its
   work item, readable in the full view. Unknown, unlinked or hidden: 404. A work item
   whose ``updatedAt`` or ``closedAt`` is masked for the caller answers 404 too, before
   any row is read: the item's times would give the masked date away (AN-107,
   :mod:`.times`).
3. **The row**, through the raw-view policy of migration 0021: ``vibesoar.bronze_raw``
   names this one id for the transaction (cleared again at once), and the database
   returns the row only within the caller's clearance and only while its signal is
   linked to a work item the caller sees. ``bronze_evidence`` first (kept with the work
   item), else the first ``bronze_events`` row of the id; a canary (``testing``) row is
   never the raw item. None: 404.
4. **The policy**, ``vibesoar_policy.layers.raw_read_allowed`` with the row's
   classification and the work item: ``not_linked`` and ``classification`` answer 404.
5. **The hash and the seal** (LG5, ADR 0019 section 3.5): the stored payload is re-hashed
   (``vibesoar_layers.bronze.row_check``) and, when the row's hour is sealed, the hour's
   count and root are recomputed (``hour_digest``, ids and hashes only, system scope in a
   savepoint rolled back at once) and compared with the seal (``seal_check``). A mismatch
   writes one ``bronze.integrity_failed`` audit record (signal, source, hour and check,
   never a value) and answers 409 ``bronze_integrity``. An evidence copy has no seal left
   to compare with: only its own hash is checked.
6. **Masking** by need-to-know (:mod:`vibesoar_api.lineage.masking`).
7. **One audit record per view**, ``bronze.raw_viewed`` (the sensitive read of NFR-06):
   signal, work item, source, classification, hash, the masked count and the unmasked
   need-to-know paths. Committed before the answer leaves; the answer is
   ``Cache-Control: no-store``.

No payload value is ever logged or put into an error or an audit record.
"""

import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from uuid import UUID

import structlog
from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit.reads import client_ip
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.lineage.masking import mask_payload
from vibesoar_api.lineage.times import times_withheld
from vibesoar_api.tickets import service as tickets
from vibesoar_audit.reads import SensitiveResource, read_event
from vibesoar_contracts.enums import Classification, ErrorCode
from vibesoar_contracts.layers import (
    AUDIT_BRONZE_INTEGRITY_FAILED,
    AUDIT_BRONZE_RAW_VIEWED,
    BronzeItemMeta,
    BronzeRawItem,
    BronzeState,
    LayersRefusal,
)
from vibesoar_db import models as db
from vibesoar_db.rls import UNLINKED_SIGNALS, apply_system_scope
from vibesoar_layers.bronze import IntegrityCheck, hour_digest, hour_of, row_check, seal_check
from vibesoar_policy import Action, can
from vibesoar_policy.classification import rank
from vibesoar_policy.layers import BronzeItemFacts, raw_read_allowed

log = structlog.get_logger("vibesoar.lineage")

RAW_SETTING = "vibesoar.bronze_raw"
INTEGRITY_CODE = "bronze_integrity"
HIDDEN = frozenset({LayersRefusal.NOT_LINKED, LayersRefusal.CLASSIFICATION})
"""Refusals that answer 404, never 403 (no oracle)."""

_SET = text("SELECT set_config(:setting, :value, true)")


def not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Not found")


def forbidden(refusal: LayersRefusal) -> ApiError:
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": refusal.value})


@dataclass(frozen=True)
class _Row:
    item: db.BronzeEvent | db.BronzeEvidence
    held_at: datetime | None
    decided: db.BronzeItemOutcome | None = None
    """The outcome of a row the broker sealed (``bronze_outcomes``, ND3): the intake (or
    detection's tap) writes it after the seal; ``None`` while the item awaits it."""


async def _outcome(
    session: AsyncSession, item: db.BronzeEvent | db.BronzeEvidence
) -> db.BronzeItemOutcome | None:
    """A broker row's outcome, read under the raw-view policy of its item (migration
    0027: the outcome of exactly the item this transaction may open)."""
    if item.outcome is not None:
        return None
    found: db.BronzeItemOutcome | None = await session.scalar(
        select(db.BronzeItemOutcome)
        .where(
            db.BronzeItemOutcome.received_at == item.received_at,
            db.BronzeItemOutcome.item_id == item.id,
        )
        .execution_options(populate_existing=True)
    )
    return found


async def _bronze_row(session: AsyncSession, item_id: UUID, ticket_id: str) -> _Row | None:
    """The one row the raw-view policy lets this transaction read, or ``None``. A canary
    (``testing``) row is outside every seal and never a raw item."""
    await session.execute(_SET, {"setting": RAW_SETTING, "value": str(item_id)})
    try:
        kept = await session.scalar(
            select(db.BronzeEvidence)
            .where(
                db.BronzeEvidence.id == item_id,
                db.BronzeEvidence.ticket_id == ticket_id,
                db.BronzeEvidence.testing.is_(False),
            )
            .execution_options(populate_existing=True)
        )
        if kept is not None:
            return _Row(kept, kept.held_at, await _outcome(session, kept))
        recorded = await session.scalar(
            select(db.BronzeEvent)
            .where(db.BronzeEvent.id == item_id, db.BronzeEvent.testing.is_(False))
            .order_by(db.BronzeEvent.received_at)
            .limit(1)
            .execution_options(populate_existing=True)
        )
        if recorded is None:
            return None
        return _Row(recorded, None, await _outcome(session, recorded))
    finally:
        await session.execute(_SET, {"setting": RAW_SETTING, "value": ""})


async def _seal_check(session: AsyncSession, row: _Row) -> tuple[bool, IntegrityCheck | None]:
    """Whether the row's hour is sealed and, if so, how the hour compares with its seal.

    ``bronze_evidence`` rows have no seal to compare with (their hour was purged); only
    their own hash is checkable. For a ``bronze_events`` row the hour's count and root are
    recomputed over the hour's non-canary rows (ids and hashes only), in system scope in
    a savepoint rolled back right after, like ``flows.reprocess``: the caller's row level
    security shows this one row only, and the scope never outlives the savepoint.
    """
    if row.held_at is not None:
        return False, None
    item = row.item
    hour = hour_of(item.received_at)
    seal = (
        await session.execute(
            select(db.BronzeSeal.row_count, db.BronzeSeal.root_sha256).where(
                db.BronzeSeal.source_id == item.source_id, db.BronzeSeal.hour == hour
            )
        )
    ).first()
    if seal is None:
        return False, None
    row_count, root = seal
    savepoint = await session.begin_nested()
    try:
        await apply_system_scope(session)
        digest = await hour_digest(session, item.source_id, hour)
    finally:
        await savepoint.rollback()
    return True, seal_check(digest, row_count, root)


def _higher(a: Classification, b: Classification) -> Classification:
    return a if rank(a) >= rank(b) else b


async def _role_check(principal: Principal) -> None:
    """Step 1: the same answer for every signal id."""
    decision = raw_read_allowed(principal, BronzeItemFacts(classification=Classification.INTERNAL))
    if decision.refusal in (LayersRefusal.ROLE_EXCLUDED, LayersRefusal.NO_RULE):
        raise forbidden(decision.refusal)


async def _integrity_failed(
    session: AsyncSession,
    principal: Principal,
    request: Request,
    signal_id: str,
    row: _Row,
    check: str,
) -> ApiError:
    hour = row.item.received_at.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
    event = read_event(
        resource_type=SensitiveResource.SIGNAL,
        resource_id=signal_id,
        actor_id=principal.user_id,
        source_ip=client_ip(request),
        details={"sourceId": row.item.source_id, "hour": hour.isoformat(), "check": check},
    )
    event.event_type = AUDIT_BRONZE_INTEGRITY_FAILED
    session.add(event)
    await session.commit()
    log.warning(
        "bronze integrity failed",
        signal_id=signal_id,
        source=row.item.source_id,
        hour=hour.isoformat(),
        check=check,
    )
    return ApiError(
        409,
        ErrorCode.CONFLICT,
        "The raw item failed its integrity check",
        {"reason": INTEGRITY_CODE},
    )


async def raw_item(
    session: AsyncSession,
    principal: Principal,
    signal_id: str,
    now: datetime,
    request: Request,
) -> BronzeRawItem:
    """The raw item of a linked signal, masked for the caller. A row the broker sealed
    (ND3) takes its outcome from ``bronze_outcomes``; without one it awaits it (the
    backlog's "sealed" state, NB-024)."""
    await _role_check(principal)
    item_id = UUID(signal_id)
    await session.execute(_SET, {"setting": UNLINKED_SIGNALS, "value": ""})
    linked = await session.scalar(select(db.Signal.ticket_id).where(db.Signal.id == item_id))
    if linked is None:
        raise not_found()
    ticket = await tickets.load(session, linked, now)
    if ticket is None or not tickets.readable(principal, ticket):
        raise not_found()
    if times_withheld(principal, ticket):
        raise not_found()
    row = await _bronze_row(session, item_id, ticket.model.id)
    if row is None:
        raise not_found()
    item = row.item
    classification = Classification(item.classification)
    decision = raw_read_allowed(
        principal, BronzeItemFacts(classification=classification, ticket=ticket.resource)
    )
    if decision.refusal is not None:
        if decision.refusal in HIDDEN:
            raise not_found()
        raise forbidden(decision.refusal)

    check = row_check(item.payload, item.payload_bytes, item.payload_sha256)
    if check is not None:
        raise await _integrity_failed(session, principal, request, signal_id, row, check.value)
    sealed, check = await _seal_check(session, row)
    if check is not None:
        raise await _integrity_failed(session, principal, request, signal_id, row, check.value)
    payload: dict[str, JsonValue] | None = None
    masked_fields: list[str] = []
    revealed: list[str] = []
    if item.payload is not None:
        parsed = json.loads(item.payload)
        if not isinstance(parsed, dict):
            raise await _integrity_failed(
                session, principal, request, signal_id, row, "payload_shape"
            )
        higher = _higher(classification, ticket.model.classification)
        reveal_cid = higher is not Classification.CID or bool(
            can(
                principal,
                Action.CID_REVEAL,
                replace(ticket.resource, classification=Classification.CID),
            )
        )
        shown = mask_payload(parsed, principal, reveal_cid=reveal_cid)
        payload, masked_fields, revealed = (
            shown.payload,
            shown.masked_fields,
            shown.revealed_fields,
        )

    decided = row.decided
    awaiting = item.outcome is None and decided is None
    state = (
        BronzeState.AWAITING_OUTCOME
        if awaiting
        else BronzeState.RETAINED
        if row.held_at is not None
        else BronzeState.SEALED
        if sealed
        else BronzeState.RECORDED
    )
    meta = BronzeItemMeta(
        id=signal_id,
        source_id=item.source_id,
        connector_version=item.connector_version,
        request_name=item.request_name,
        event_kind=item.event_kind,
        received_at=item.received_at,
        occurred_at=item.occurred_at,
        outcome=item.outcome if decided is None else decided.outcome,
        reason=item.reason if decided is None else decided.reason,
        step=item.step if decided is None else decided.step,
        flow_id=item.flow_id if decided is None else decided.flow_id,
        flow_version=item.flow_version if decided is None else decided.flow_version,
        payload_sha256=item.payload_sha256,
        payload_bytes=item.payload_bytes,
        payload_dropped=item.payload_dropped,
        classification=classification,
        testing=item.testing,
        state=state,
        held_at=row.held_at if state is BronzeState.RETAINED else None,
    )
    result = BronzeRawItem(
        meta=meta,
        transport_id=item.transport_id,
        entity_ids=list(item.entity_ids),
        payload=payload,
        masked_fields=masked_fields,
        hash_verified=True,
        viewed_at=now,
    )

    details: dict[str, JsonValue] = {
        "ticketId": ticket.model.id,
        "sourceId": item.source_id,
        "classification": classification.value,
        "payloadSha256": item.payload_sha256,
        "state": state.value,
        "maskedFields": len(masked_fields),
        "revealedFields": list(revealed),
    }
    event = read_event(
        resource_type=SensitiveResource.SIGNAL,
        resource_id=signal_id,
        actor_id=principal.user_id,
        source_ip=client_ip(request),
        details=details,
    )
    event.event_type = AUDIT_BRONZE_RAW_VIEWED
    session.add(event)
    await session.commit()
    return result
