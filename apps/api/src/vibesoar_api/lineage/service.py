"""``getTicketLineage``: a work item down to its Bronze items (ADR 0019 section 4).

Who: the work item's readers in the full view (``ticket.read``; a requester-view caller,
a caller who cannot read it and an unknown id all get 404). Everything runs under the
caller's row level security, one query per kind:

- **signals** of the work item (``signals.ticket_id``; RLS hides those above the caller's
  clearance), with their source, times and the flow version and run that produced them
  (``signal_flow_origins``, ``reprocessed``);
- their **Bronze** state and metadata (:mod:`vibesoar_api.lineage.bronze`);
- the **VS-020 alerts** by their key, from the ``ticket.created`` and
  ``detection.alert_attached`` outbox events of the work item; an alert's Bronze item is
  the one of its alert signal (same source and external id), once LY-023's tap records it;
- **decisions** about the work item or one of its signals, with their flow version or
  fallback and their input refs;
- **context sections** with their source, connector version and fetch time, and the
  sealed Bronze items a requests notebook answered them from (``bronzeRefs``, ND8): ids
  and states only (``bronze_ref_states``, migration 0028).

On notebooks (ADR 0021, NB-024) an item the broker sealed that has no outcome yet is
``awaiting_outcome``, and a VS-020 alert read through an intake notebook is found by the
seal of its item (:func:`vibesoar_api.lineage.bronze.seal_id`).

The answer holds ids, versions, hashes, times and states, never a payload, a title or a
message. On a ``cid`` work item read without ``cid.reveal`` (a masked reader such as an
auditor) the decisions' input refs are withheld: they may name a client, as the entity
refs of the activity would (``masking.ACTIVITY_REF_FIELDS``). A ``cid`` work item's
lineage is a sensitive read, audited like ``getTicketContext``.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final
from uuid import UUID

from fastapi import Request
from pydantic import TypeAdapter, ValidationError
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.lineage import bronze
from vibesoar_api.lineage.times import times_withheld, withhold_times
from vibesoar_api.tickets import service as tickets
from vibesoar_contracts.context import MAX_BRONZE_REFS
from vibesoar_contracts.decisions import InputRef
from vibesoar_contracts.enums import ContextSectionKind
from vibesoar_contracts.layers import (
    MAX_INPUT_REFS,
    MAX_LINEAGE_ITEMS,
    Lineage,
    LineageAlert,
    LineageBronzeRef,
    LineageContext,
    LineageDecision,
    LineageSignal,
)
from vibesoar_db import models as db
from vibesoar_db.rls import UNLINKED_SIGNALS
from vibesoar_policy.layers import BronzeItemFacts, raw_read_allowed

ALERT_EVENTS: Final = ("ticket.created", "detection.alert_attached")
"""The outbox events that carry a VS-020 alert key (``vibesoar_worker.detection.store``)."""
BUILTIN_PROVIDER: Final = "builtin"
"""The built-in rule runner: its alert signals carry ``builtin:<id>`` as external id."""
BUILTIN_PREFIX: Final = f"{BUILTIN_PROVIDER}:"
"""A built-in rule's alert is no fetched item: it has no seal."""

_SET = text("SELECT set_config(:setting, :value, true)")
_INPUT_REF: Final = TypeAdapter(InputRef)
_SECTION_ORDER = {kind: index for index, kind in enumerate(ContextSectionKind)}


@dataclass(frozen=True)
class _Signal:
    id: UUID
    source_id: str
    external_id: str
    received_at: datetime
    observed_at: datetime


async def _signals(session: AsyncSession, ticket_id: str) -> list[_Signal]:
    """The work item's linked signals only: the flag is set empty explicitly, whatever the
    connection carried."""
    await session.execute(_SET, {"setting": UNLINKED_SIGNALS, "value": ""})
    rows = await session.execute(
        select(
            db.Signal.id,
            db.Signal.source_id,
            db.Signal.external_id,
            db.Signal.received_at,
            db.Signal.observed_at,
        )
        .where(db.Signal.ticket_id == ticket_id)
        .order_by(db.Signal.received_at, db.Signal.id)
        .limit(MAX_LINEAGE_ITEMS)
    )
    return [_Signal(*row) for row in rows]


async def _origins(session: AsyncSession, ids: Sequence[UUID]) -> dict[UUID, db.SignalFlowOrigin]:
    if not ids:
        return {}
    rows = await session.scalars(
        select(db.SignalFlowOrigin).where(db.SignalFlowOrigin.signal_id.in_(list(ids)))
    )
    return {row.signal_id: row for row in rows}


@dataclass(frozen=True)
class _Alert:
    key: str
    event_id: UUID
    attached_at: datetime
    source_id: str | None
    external_id: str | None


async def _alerts(session: AsyncSession, ticket_id: str) -> list[_Alert]:
    rows = await session.execute(
        select(
            db.OutboxEvent.payload["alertKey"].astext,
            db.OutboxEvent.event_id,
            db.OutboxEvent.occurred_at,
            db.OutboxEvent.payload["connectorId"].astext,
            db.OutboxEvent.payload["alertId"].astext,
            db.OutboxEvent.payload["alertProvider"].astext,
        )
        .where(
            db.OutboxEvent.aggregate_type == "ticket",
            db.OutboxEvent.aggregate_id == ticket_id,
            db.OutboxEvent.event_type.in_(ALERT_EVENTS),
            db.OutboxEvent.payload.has_key("alertKey"),
        )
        .order_by(db.OutboxEvent.id)
        .limit(MAX_LINEAGE_ITEMS)
    )
    found: list[_Alert] = []
    seen: set[str] = set()
    for key, event_id, occurred_at, connector, alert_id, provider in rows:
        if key is None or key in seen:
            continue
        seen.add(key)
        external = alert_id
        if alert_id is not None and provider == BUILTIN_PROVIDER:
            external = f"{BUILTIN_PROVIDER}:{alert_id}"
        found.append(_Alert(key, event_id, occurred_at, connector, external))
    return found


def _refs(values: object) -> list[str]:
    """The stored input refs that are refs (defensive: ids only, unique, at most 64)."""
    refs: list[str] = []
    if not isinstance(values, list):
        return refs
    for value in values:
        try:
            ref = _INPUT_REF.validate_python(value)
        except ValidationError:
            continue
        if ref not in refs:
            refs.append(ref)
    return refs[:MAX_INPUT_REFS]


async def _decisions(
    session: AsyncSession, ticket_id: str, signal_ids: Sequence[UUID], *, refs: bool
) -> list[LineageDecision]:
    subjects = [f"ticket:{ticket_id}", *(f"signal:{sid}" for sid in signal_ids)]
    rows = await session.scalars(
        select(db.Decision)
        .where(db.Decision.subject.in_(subjects))
        .order_by(db.Decision.requested_at, db.Decision.id)
        .limit(MAX_LINEAGE_ITEMS)
    )
    return [
        LineageDecision(
            decision_id=str(row.id),
            point=row.point,
            status=row.status,
            flow_id=row.flow_id if row.flow_version is not None else None,
            flow_version=row.flow_version if row.flow_id is not None else None,
            fallback_reason=row.fallback_reason,
            decided_at=row.decided_at,
            input_refs=_refs(row.input_refs) if refs else [],
        )
        for row in rows
    ]


async def _context(session: AsyncSession, ticket_id: str, now: datetime) -> list[LineageContext]:
    """The sections with the sealed items their answers cited (ND8): ids and states only,
    in the order cited, at most 64 per section."""
    rows = list(
        await session.execute(
            select(
                db.ContextSection.kind,
                db.ContextSection.status,
                db.ContextSection.source,
                db.ContextSection.connector_version,
                db.ContextSection.fetched_at,
                db.ContextSection.bronze_refs,
            ).where(db.ContextSection.ticket_id == ticket_id)
        )
    )
    cited = {
        kind: list(dict.fromkeys(refs or []))[:MAX_BRONZE_REFS]
        for kind, _status, _source, _version, _at, refs in rows
    }
    states = await bronze.ref_states(session, [r for refs in cited.values() for r in refs])
    recording = await bronze.recording_hours(
        session,
        [
            (source, at)
            for _kind, _status, source, _version, at, refs in rows
            if refs and source is not None and at is not None
        ],
    )
    sections = [
        LineageContext(
            kind=kind,
            status=status,
            source=source,
            connector_version=version,
            fetched_at=fetched_at,
            bronze_refs=[
                LineageBronzeRef(
                    id=str(ref),
                    state=bronze.ref_of(ref, source, fetched_at, states, recording, now),
                )
                for ref in cited[kind]
            ],
        )
        for kind, status, source, version, fetched_at, _refs in rows
    ]
    return sorted(sections, key=lambda s: _SECTION_ORDER[s.kind])


def _alert_seals(alerts: list[_Alert]) -> dict[str, UUID]:
    """Bronze on notebooks: an alert read through an intake notebook is the broker's seal
    of its item, with the outcome detection's tap wrote; there is no row of the tap's own."""
    return {
        a.key: bronze.seal_id(a.source_id, a.external_id)
        for a in alerts
        if a.source_id and a.external_id and not a.external_id.startswith(BUILTIN_PREFIX)
    }


def _alert_signal_seals(signals: list[_Signal]) -> dict[UUID, UUID]:
    """The same for an alert's signal (``record_alert_signal``: ``alert:<id>``): the seal
    under the item's own id, by signal id."""
    return {
        s.id: own
        for s in signals
        if not s.external_id.startswith(BUILTIN_PREFIX)
        and bronze.seal_id(s.source_id, f"alert:{s.external_id}") == s.id
        and (own := bronze.seal_id(s.source_id, s.external_id)) != s.id
    }


async def lineage(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    request: Request,
) -> Lineage:
    """The lineage of a readable work item: its signals and alerts down to Bronze.

    An alert's signal sealed by the broker under the item's own id shows that seal's
    state. The raw view opens the item of the signal's own id only, so such an item is not
    viewable from here. An alert key outside the contract is left out, never echoed."""
    ticket = await tickets.require_readable(session, principal, ticket_id, now)
    reveal = tickets.readable_unmasked(principal, ticket)
    signals = await _signals(session, ticket_id)
    ids = [s.id for s in signals]
    origins = await _origins(session, ids)
    alerts = await _alerts(session, ticket_id)
    by_external = {(s.source_id, s.external_id): s for s in signals}
    alert_signals = {
        a.key: by_external.get((a.source_id or "", a.external_id or "")) for a in alerts
    }
    alert_seals = _alert_seals(alerts)
    signal_seals = _alert_signal_seals(signals)
    found = await bronze.items(session, ids)
    sealed_alerts = await bronze.items(
        session, [*alert_seals.values(), *(i for i in signal_seals.values() if i not in found)]
    )
    recording = await bronze.recording_hours(
        session, [(s.source_id, s.received_at) for s in signals]
    )

    lineage_signals: list[LineageSignal] = []
    for signal in signals:
        own_seal = signal_seals.get(signal.id)
        if signal.id not in found and own_seal is not None and own_seal in sealed_alerts:
            sealed = sealed_alerts[own_seal]
            state = bronze.lineage_of(
                own_seal, sealed.meta.source_id, sealed.received_at, sealed_alerts, set(), now
            )
        else:
            state = bronze.lineage_of(
                signal.id, signal.source_id, signal.received_at, found, recording, now
            )
        hit = found.get(signal.id)
        viewable = hit is not None and bool(
            raw_read_allowed(
                principal,
                BronzeItemFacts(classification=hit.classification, ticket=ticket.resource),
            )
        )
        origin = origins.get(signal.id)
        lineage_signals.append(
            LineageSignal(
                signal_id=str(signal.id),
                source_id=signal.source_id,
                received_at=signal.received_at,
                observed_at=signal.observed_at,
                flow_id=origin.flow_id if origin is not None else None,
                flow_version=origin.version if origin is not None else None,
                flow_run_id=str(origin.run_id) if origin is not None else None,
                reprocessed=origin.reprocessed if origin is not None else False,
                bronze=state,
                raw_viewable=viewable,
            )
        )

    lineage_alerts: list[LineageAlert] = []
    for alert in alerts:
        matched = alert_signals.get(alert.key)
        seal = alert_seals.get(alert.key)
        hit = sealed_alerts.get(seal) if seal is not None else None
        if (matched is None or matched.id not in found) and seal is not None and hit is not None:
            state = bronze.lineage_of(
                seal, hit.meta.source_id, hit.received_at, sealed_alerts, set(), now
            )
        elif matched is not None:
            state = bronze.lineage_of(
                matched.id, matched.source_id, matched.received_at, found, recording, now
            )
        else:
            state = bronze.lineage_of(alert.event_id, "", alert.attached_at, {}, set(), now)
        try:
            lineage_alerts.append(
                LineageAlert(
                    alert_key=alert.key,
                    event_id=str(alert.event_id),
                    attached_at=alert.attached_at,
                    bronze=state,
                )
            )
        except ValidationError:
            continue

    result = Lineage(
        ticket_id=ticket_id,
        signals=lineage_signals,
        alerts=lineage_alerts,
        decisions=await _decisions(session, ticket_id, ids, refs=reveal),
        context=await _context(session, ticket_id, now),
        generated_at=now,
    )
    await tickets.audit_reads(session, principal, request, [ticket])
    if times_withheld(principal, ticket):
        return withhold_times(result)
    return result
