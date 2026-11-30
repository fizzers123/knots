"""What the seed keeps and what the live demo creates (LV-020, ADR 0014, L4 and L5).

The catalogue (``tickets.TICKETS``) still defines every work item of the demo bank. The
seed writes only the **history**: every work item numbered below ``LIVE_START``
(SEC-INC-48213), among them FW-REQ-31402 from 2022, the closed cases of the last 90
days and the three stories below the live start (SEC-VUL-45518, SEC-INC-48180,
SEC-INC-48198), whose context the reset plants into the mock world. Every seeded work
item carries the system tag ``migrated-history`` (system scope, ``added_by`` empty), as
an import from the previous ticket system would.

From ``LIVE_START`` on, numbers belong to the live world: the reset (``scripts/
demo_reset.sh``) plants the stories into the mock world, the worker ingests and
correlates them, and the Playwright operators (LV-022) create the rest through the UI.
``live_items()`` describes the work items the seed no longer writes, so the reset's plan
(``var/live-plan.json``) can hand the non-story ones to the operators.

Data that belongs to a live work item (its signals, reporting obligations, details,
watchers, tags, shift handovers that name it) is left out of the seed with it.
"""

from collections.abc import Iterable
from datetime import datetime

from vibesoar_contracts.base import JsonValue
from vibesoar_db.seed.demo import intel, operations, org, remediation, tickets
from vibesoar_db.seed.demo.model import (
    Assign,
    Comment,
    Created,
    Decision,
    Event,
    Note,
    SeedTicket,
    Transition,
    replay,
)

LIVE_START = 48213
"""The first live number (``ticket_numbers_start_at``, LV-001): SEC-INC-48213."""
MIGRATED_HISTORY = "migrated-history"
"""System tag of migration 0014 for imported work items (LIVE L12)."""


def number_of(ticket_id: str) -> int:
    return int(ticket_id.rsplit("-", 1)[1])


def is_history(ticket_id: str) -> bool:
    """Whether the seed writes this work item (its number lies below the live start)."""
    return number_of(ticket_id) < LIVE_START


HISTORY: tuple[SeedTicket, ...] = tuple(t for t in tickets.TICKETS if is_history(t.id))
"""The work items the seed writes."""
LIVE: tuple[SeedTicket, ...] = tuple(
    sorted((t for t in tickets.TICKETS if not is_history(t.id)), key=lambda t: t.number)
)
"""The work items of the catalogue that the live demo creates, in number order."""


def history_handovers() -> tuple[operations.SeedHandover, ...]:
    """Shift handovers that name history only; later ones are written live."""
    return tuple(h for h in operations.HANDOVERS if all(is_history(i.ticket_id) for i in h.items))


def live_handovers() -> tuple[operations.SeedHandover, ...]:
    kept = set(history_handovers())
    return tuple(h for h in operations.HANDOVERS if h not in kept)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _event(event: Event, created: datetime) -> dict[str, JsonValue]:
    """One history event as the operators need it: who did what, and how long after the
    work item's creation (``afterSeconds``, for pacing only)."""
    after = int((event.at - created).total_seconds())
    match event:
        case Created():
            return {"action": "create", "actor": event.actor, "afterSeconds": after}
        case Transition():
            return {
                "action": "transition",
                "actor": event.actor,
                "state": event.to_state,
                "afterSeconds": after,
            }
        case Assign():
            return {
                "action": "assign",
                "actor": event.actor,
                "assignee": event.assignee,
                "team": event.group,
                "afterSeconds": after,
            }
        case Comment():
            return {
                "action": "comment",
                "actor": event.actor,
                "textMd": event.text_md,
                "entityRef": event.entity_ref,
                "toRequester": event.to_requester,
                "afterSeconds": after,
            }
        case Decision():
            return {
                "action": "approve" if event.decision.value == "approve" else "reject",
                "actor": event.approver,
                "step": event.step,
                "steps": event.steps,
                "note": event.note,
                "afterSeconds": after,
            }
        case Note():
            return {
                "action": "note",
                "actor": event.actor,
                "verb": event.verb,
                "object": event.object,
                "afterSeconds": after,
            }


def _actor(event: Event) -> str:
    return event.approver if isinstance(event, Decision) else event.actor


def _people(ticket: SeedTicket) -> list[str]:
    """Who acts on the work item (creator, requester, assignees, approvers, commenters),
    in order of their first appearance; never the system actor."""
    actors = [_actor(event) for event in ticket.events]
    if ticket.requester is not None:
        actors.append(ticket.requester)
    return [a for a in dict.fromkeys(actors) if a != "vibesoar"]


def _details(ticket_id: str) -> dict[str, JsonValue]:
    details: dict[str, JsonValue] = {}
    for exception in remediation.EXCEPTION_DETAILS:
        if exception.ticket_id == ticket_id:
            details["exception"] = exception.model_dump(mode="json", by_alias=True)
    for finding in remediation.FINDING_DETAILS:
        if finding.ticket_id == ticket_id:
            details["finding"] = finding.model_dump(mode="json", by_alias=True)
    for applicability in intel.APPLICABILITY:
        if applicability.ticket_id == ticket_id:
            details["advisory"] = applicability.model_dump(mode="json", by_alias=True)
    return details


def definition(ticket: SeedTicket) -> dict[str, JsonValue]:
    """The seed's definition of a work item (camelCase JSON): type, title, people, the
    stage it ends in and its history, so an operator can create it through the UI."""
    users = {u.id: u.display_name for u in org.USERS}
    groups = {g.id: g.name for g in org.GROUPS}
    result = replay(ticket, users, groups)
    created = ticket.events[0].at
    return {
        "ticketId": ticket.id,
        "seedNumber": ticket.number,
        "type": ticket.type.value,
        "title": ticket.title,
        "priority": ticket.priority.value,
        "classification": ticket.classification.value,
        "team": result.group,
        "assignee": result.assignee,
        "requester": ticket.requester,
        "requestedFor": ticket.requested_for,
        "parentId": ticket.parent,
        "createdBy": ticket.created_by or _actor(ticket.events[0]),
        "source": ticket.source,
        "stage": result.state,
        "descriptionMd": ticket.description_md,
        "dueAt": _iso(ticket.due_at),
        "services": list(ticket.service_ids),
        "watchers": list(ticket.watchers),
        "people": list(_people(ticket)),
        "seedCreatedAt": created.isoformat(),
        "history": [_event(e, created) for e in ticket.events],
        "details": _details(ticket.id),
    }


def live_items(exclude: Iterable[str] = ()) -> list[dict[str, JsonValue]]:
    """Definitions of the live work items, in number order, without ``exclude`` (the
    stories, which the story catalog describes)."""
    skipped = set(exclude)
    return [definition(t) for t in LIVE if t.id not in skipped]


def handover_definitions() -> list[dict[str, JsonValue]]:
    """The shift handovers the seed leaves out because they name live work items."""
    return [
        {
            "team": h.team,
            "author": h.author,
            "shiftStart": h.shift_start.isoformat(),
            "shiftEnd": h.shift_end.isoformat(),
            "notesMd": h.notes_md,
            "items": [i.model_dump(mode="json", by_alias=True) for i in h.items],
            "acknowledgedBy": h.acknowledged_by,
        }
        for h in live_handovers()
    ]
