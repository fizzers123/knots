"""Database access for enrichment: the ticket and its subjects, sections, events, the sweep.

Enrichment is a system writer: every transaction is scoped with
``SET LOCAL vibesoar.max_classification = 'cid'`` (``set_config(..., true)``), so it sees
and fills every ticket under row level security (migration 0004) without the setting
leaking to the next user of the pooled connection.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.context import ContextSection
from vibesoar_contracts.enums import ActivityKind, ContextSectionKind, ContextStatus, TicketType
from vibesoar_db.models import ActivityEntry, EntityAlias, OutboxEvent, Ticket
from vibesoar_db.models import ContextSection as ContextRow
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.enrichment.rules import RuleFinding
from vibesoar_worker.enrichment.subjects import TRACKED, looked_up, normalise

LOCK_PREFIX = "enrichment:"
"""Procrastinate lock per ticket: one enrichment of a ticket runs at a time."""

EVENT_TYPE = "ticket.enriched"
RULE_EVENT_TYPE = "ticket.rule_found"
"""One per ticket and effective rule with provenance (GP-001): one note, one audit record."""
RULE_NOTE_LOCK = "vibesoar.enrichment.rule-notes:"
TERMINAL_STATES = ("resolved", "closed")
MAX_ACTIVITY_REFS = 200

_KINDS = "|".join(kind.value for kind in TRACKED)
_EXPLICIT = re.compile(rf"\b(?:{_KINDS}):[^\s/,;()\[\]<>\"'`]{{1,250}}")
_HOST = re.compile(r"\b[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+\b")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")


def lock_for(ticket_id: str) -> str:
    return f"{LOCK_PREFIX}{ticket_id}"


async def scope_to_system(session: AsyncSession) -> None:
    """Transaction-local system scope (every classification, ticket-less outbox events)."""
    await apply_system_scope(session)


@dataclass(frozen=True)
class TicketFacts:
    id: str
    type: TicketType
    state: str
    title: str
    description_md: str


async def load_ticket(session: AsyncSession, ticket_id: str) -> TicketFacts | None:
    row = (
        await session.execute(
            select(Ticket.id, Ticket.type, Ticket.state, Ticket.title, Ticket.description_md).where(
                Ticket.id == ticket_id
            )
        )
    ).one_or_none()
    if row is None:
        return None
    return TicketFacts(
        id=row.id,
        type=TicketType(row.type),
        state=row.state,
        title=row.title,
        description_md=row.description_md,
    )


def text_candidates(*texts: str) -> tuple[list[str], list[str]]:
    """Identifiers written in a ticket's title or description.

    Returns explicit entity ids (``device:laptop-zh-0412``) and alias candidates
    (``LAPTOP-ZH-0412`` as ``device:laptop-zh-0412``, mail addresses as users). Alias
    candidates only count if the entity graph knows them, so a ticket id such as
    ``FW-REQ-31402`` never becomes a device.
    """
    explicit: dict[str, None] = {}
    aliases: dict[str, None] = {}
    for value in texts:
        for match in _EXPLICIT.finditer(value):
            explicit[match.group(0).rstrip(".:")] = None
        stripped = _EXPLICIT.sub(" ", value)
        for match in _EMAIL.finditer(stripped):
            aliases[f"user:{match.group(0).lower()}"] = None
        for match in _HOST.finditer(_EMAIL.sub(" ", stripped)):
            aliases[f"device:{match.group(0).lower()}"] = None
    return list(explicit), list(aliases)


async def resolve_aliases(session: AsyncSession, candidates: Sequence[str]) -> dict[str, str]:
    """Alias (lower case ``<kind>:<value>``) to canonical entity id, for the known ones."""
    if not candidates:
        return {}
    lowered = sorted({candidate.lower() for candidate in candidates})
    rows = await session.execute(
        select(EntityAlias.alias, EntityAlias.entity_id).where(EntityAlias.alias.in_(lowered))
    )
    return {alias: entity_id for alias, entity_id in rows}


async def ticket_subject_ids(
    session: AsyncSession, ticket: TicketFacts, given: Iterable[str]
) -> list[str]:
    """The entities a ticket is about, canonical where the entity graph knows them.

    Sources, in order: ids passed with the job (detection, VS-020), entity references of
    the ticket's activity entries, identifiers in the title and description, and the
    subjects the ticket's saved sections were built for (BD-013). The last keeps a refresh
    of some sections without entity ids (the sweep's retry) on the subjects of the first
    enrichment, whose job ids and routed title are not stored anywhere else.
    """
    refs = await session.scalars(
        select(ActivityEntry.entity_ref)
        .where(ActivityEntry.ticket_id == ticket.id, ActivityEntry.entity_ref.is_not(None))
        .order_by(ActivityEntry.created_at)
        .limit(MAX_ACTIVITY_REFS)
    )
    explicit, alias_only = text_candidates(ticket.title, ticket.description_md)
    direct = [*given, *(ref for ref in refs if ref is not None), *explicit]
    known = await resolve_aliases(session, [*direct, *alias_only])
    result: dict[str, None] = {}
    for entity_id in direct:
        canonical = known.get(entity_id.lower(), entity_id)
        if normalise(canonical) is not None:
            result[canonical] = None
    for alias in alias_only:
        resolved = known.get(alias)
        if resolved is not None and normalise(resolved) is not None:
            result[resolved] = None
    for entity_id in await saved_subject_ids(session, ticket.id):
        result[entity_id] = None
    return list(result)


async def saved_subject_ids(session: AsyncSession, ticket_id: str) -> list[str]:
    """The subjects the ticket's saved sections were built for, in display order."""
    rows = await session.execute(
        select(ContextRow.kind, ContextRow.data).where(ContextRow.ticket_id == ticket_id)
    )
    order = {kind: index for index, kind in enumerate(ContextSectionKind)}
    saved = sorted(
        ((ContextSectionKind(kind), data) for kind, data in rows), key=lambda r: order[r[0]]
    )
    return list(
        dict.fromkeys(entity_id for kind, data in saved for entity_id in looked_up(kind, data))
    )


async def section_statuses(
    session: AsyncSession, ticket_id: str
) -> dict[ContextSectionKind, ContextStatus]:
    rows = await session.execute(
        select(ContextRow.kind, ContextRow.status).where(ContextRow.ticket_id == ticket_id)
    )
    return {ContextSectionKind(kind): ContextStatus(status) for kind, status in rows}


async def mark_pending(
    session: AsyncSession, ticket_id: str, kinds: Iterable[ContextSectionKind]
) -> None:
    """New sections show as ``pending`` at once; existing ones keep their last result."""
    values = [
        {"ticket_id": ticket_id, "kind": kind, "status": ContextStatus.PENDING} for kind in kinds
    ]
    if values:
        await session.execute(insert(ContextRow).values(values).on_conflict_do_nothing())


async def save_section(session: AsyncSession, ticket_id: str, section: ContextSection) -> None:
    """Insert or replace one section. ``connector_version`` is the connector definition
    version that answered (ADR 0018; the lineage of ADR 0019 section 4): ``NULL`` for a
    code connector, which every enrichment provider is today, and replaced on every save
    so a refresh by a code connector never keeps an older definition's version.
    ``bronze_refs`` (ND8, NB-024) are the sealed items a requests notebook cited, replaced
    the same way, so a refresh never keeps the refs of an earlier answer."""
    dumped = section.model_dump(mode="json")
    values = {
        "ticket_id": ticket_id,
        "kind": section.kind,
        "status": section.status,
        "source": section.source,
        "fetched_at": section.fetched_at,
        "connector_version": section.connector_version,
        "bronze_refs": [UUID(ref) for ref in section.bronze_refs],
        "message": section.message,
        "data": dumped["data"],
    }
    statement = insert(ContextRow).values(values)
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=[ContextRow.ticket_id, ContextRow.kind],
            set_={
                key: statement.excluded[key] for key in values if key not in ("ticket_id", "kind")
            },
        )
    )


def summary(sections: Sequence[ContextSection]) -> str:
    ok = sum(1 for section in sections if section.status is ContextStatus.OK)
    text_ = f"{ok} of {len(sections)} context sections"
    degraded = [s.kind.value for s in sections if s.status is ContextStatus.DEGRADED]
    if degraded:
        text_ += ", degraded: " + ", ".join(degraded)
    return text_


def add_enriched_event(
    session: AsyncSession, ticket_id: str, sections: Sequence[ContextSection]
) -> None:
    """One outbox event per changed enrichment: one activity note and one audit record.

    The payload holds section kinds, statuses and connector ids only, never section data,
    so no CID reaches the activity feed, the audit log or a SIEM (NFR-07).
    """
    statuses: dict[str, JsonValue] = {s.kind.value: s.status.value for s in sections}
    sources: dict[str, JsonValue] = {s.kind.value: s.source for s in sections}
    session.add(
        OutboxEvent(
            event_type=EVENT_TYPE,
            aggregate_type="ticket",
            aggregate_id=ticket_id,
            actor_id=None,
            payload={
                "verb": "enriched this ticket with",
                "object": summary(sections),
                "via": "enrichment",
                "sections": statuses,
                "sources": sources,
            },
        )
    )


async def noted_rules(session: AsyncSession, ticket_id: str, rule_ids: Sequence[str]) -> set[str]:
    """The rules of ``rule_ids`` that already have a rule note on the ticket.

    An event is either still waiting for the activity writer (``activity_processed_at``
    is null: the partial index ``ix_outbox_pending_activity``) or has become a system note
    whose ``event_ref`` is the event's id (the activity writer does both in one
    transaction), so the two lookups together see every earlier note without scanning the
    whole outbox. Comments and other notes about the rule do not count.
    """
    if not rule_ids:
        return set()
    wanted = list(rule_ids)
    found: set[str] = set()
    pending = await session.scalars(
        select(OutboxEvent.payload["entityRef"].astext).where(
            OutboxEvent.activity_processed_at.is_(None),
            OutboxEvent.event_type == RULE_EVENT_TYPE,
            OutboxEvent.aggregate_type == "ticket",
            OutboxEvent.aggregate_id == ticket_id,
        )
    )
    found.update(ref for ref in pending if ref in wanted)
    notes = await session.execute(
        select(ActivityEntry.entity_ref, ActivityEntry.event_ref).where(
            ActivityEntry.ticket_id == ticket_id,
            ActivityEntry.kind == ActivityKind.SYSTEM,
            ActivityEntry.entity_ref.in_(wanted),
            ActivityEntry.event_ref.is_not(None),
        )
    )
    by_event: dict[UUID, str] = {}
    for entity_ref, event_ref in notes:
        try:
            by_event[UUID(str(event_ref))] = str(entity_ref)
        except ValueError:
            continue
    if by_event:
        ours = await session.scalars(
            select(OutboxEvent.event_id).where(
                OutboxEvent.event_id.in_(list(by_event)),
                OutboxEvent.event_type == RULE_EVENT_TYPE,
            )
        )
        found.update(by_event[event_id] for event_id in ours)
    return found


async def add_rule_notes(
    session: AsyncSession, ticket_id: str, findings: Sequence[RuleFinding]
) -> list[str]:
    """One ``ticket.rule_found`` outbox event per rule not noted on the ticket before.

    Idempotent per ticket and rule: a refresh, the sweep or a second worker never writes a
    second note (a transaction-scoped advisory lock per ticket serialises the check and
    the insert). The payload names the rule, the request ticket and the services and
    destinations of the rule, never section data of the device (no users, no CID).
    Returns the rule ids that got a note.
    """
    if not findings:
        return []
    await session.execute(
        select(func.pg_advisory_xact_lock(func.hashtextextended(RULE_NOTE_LOCK + ticket_id, 0)))
    )
    done = await noted_rules(session, ticket_id, [f.rule_id for f in findings])
    added: list[str] = []
    for finding in findings:
        if finding.rule_id in done or finding.rule_id in added:
            continue
        session.add(
            OutboxEvent(
                event_type=RULE_EVENT_TYPE,
                aggregate_type="ticket",
                aggregate_id=ticket_id,
                actor_id=None,
                payload={
                    "verb": "found",
                    "object": finding.text()[:500],
                    "via": "fortigate",
                    "viaLabel": "FortiGate",
                    "entityRef": finding.rule_id,
                    "requestTicketId": finding.request_ticket_id,
                },
            )
        )
        added.append(finding.rule_id)
    return added


@dataclass(frozen=True)
class SweepItem:
    ticket_id: str
    kinds: tuple[ContextSectionKind, ...] | None
    """``None``: a full enrichment. Otherwise only these sections are refreshed."""


async def in_flight(session: AsyncSession, task_name: str) -> set[str]:
    """Tickets with an enrichment job waiting or running (procrastinate's job table)."""
    rows = await session.execute(
        text(
            "SELECT lock FROM procrastinate_jobs WHERE task_name = :task"
            " AND status IN ('todo', 'doing') AND lock LIKE :prefix"
        ),
        {"task": task_name, "prefix": f"{LOCK_PREFIX}%"},
    )
    return {str(lock).removeprefix(LOCK_PREFIX) for (lock,) in rows}


def _needs_refresh(state: tuple[ContextStatus, datetime | None] | None, cutoff: datetime) -> bool:
    """Missing, stuck in ``pending`` (no job in flight), or ``degraded`` for a while."""
    if state is None:
        return True
    status, fetched_at = state
    if status is ContextStatus.PENDING:
        return True
    return status is ContextStatus.DEGRADED and (fetched_at is None or fetched_at < cutoff)


async def sweep_candidates(
    session: AsyncSession,
    *,
    now: datetime,
    task_name: str,
    types: Sequence[TicketType],
    max_age: timedelta,
    retry_degraded_after: timedelta,
    limit: int,
) -> list[SweepItem]:
    """Active security tickets missing sections, stuck in ``pending`` or long ``degraded``."""
    busy = await in_flight(session, task_name)
    rows = await session.execute(
        select(Ticket.id, ContextRow.kind, ContextRow.status, ContextRow.fetched_at)
        .outerjoin(ContextRow, ContextRow.ticket_id == Ticket.id)
        .where(
            Ticket.type.in_(list(types)),
            Ticket.state.not_in(TERMINAL_STATES),
            Ticket.created_at >= now - max_age,
        )
        .order_by(Ticket.created_at.desc(), Ticket.id)
    )
    sections: dict[str, dict[ContextSectionKind, tuple[ContextStatus, datetime | None]]] = {}
    for ticket_id, kind, status, fetched_at in rows:
        known = sections.setdefault(ticket_id, {})
        if kind is not None:
            known[ContextSectionKind(kind)] = (ContextStatus(status), fetched_at)
    items: list[SweepItem] = []
    cutoff = now - retry_degraded_after
    for ticket_id, known in sections.items():
        if ticket_id in busy:
            continue
        if not known:
            items.append(SweepItem(ticket_id, None))
        else:
            needed = [
                kind for kind in ContextSectionKind if _needs_refresh(known.get(kind), cutoff)
            ]
            if needed:
                items.append(SweepItem(ticket_id, tuple(needed)))
        if len(items) >= limit:
            break
    return items
