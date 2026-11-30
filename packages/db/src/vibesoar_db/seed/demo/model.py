"""Typed building blocks of the demo scenario and the rules that turn them into rows.

Ticket histories are lists of events. Replaying them gives the ticket's final state,
assignee and group, its SLA clock results, its approval rows and its activity entries, so
the feed, the approvals and the ticket can never disagree.
"""

import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, time, timedelta
from enum import StrEnum
from typing import assert_never
from zoneinfo import ZoneInfo

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import (
    ActivityKind,
    ActivityVisibility,
    ApprovalDecision,
    Capability,
    Classification,
    EdgeKind,
    EntityKind,
    Priority,
    Role,
    Step,
    TicketType,
    Topic,
)
from vibesoar_contracts.portal import SecurityReportOutcome
from vibesoar_contracts.workflows import workflow_for

NAMESPACE = uuid.UUID("5d0c8f4e-3b1a-4c6d-9e2f-7a8b9c0d1e2f")
"""Namespace of the demo's deterministic UUIDs (uuid5), so a re-run hits the same rows."""

SYSTEM_ACTOR = "vibesoar"
SEEDED_AT = datetime(2026, 10, 27, 7, 0, tzinfo=UTC)
"""``created_at``/``updated_at`` of reference rows, fixed so every run writes the same."""
DEMO_DAY = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)
""""Now" of the scenario (KN-030): the latest seeded event lies just before it. Every time
is fixed, so two runs write the same rows; deadlines and SLA clocks count from these
times, so a demo a few days later shows more of them overdue."""

ZURICH = ZoneInfo("Europe/Zurich")


def at(
    year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0
) -> datetime:
    return datetime(year, month, day, hour, minute, second, tzinfo=UTC)


def demo_uuid(*parts: str) -> uuid.UUID:
    return uuid.uuid5(NAMESPACE, "/".join(parts))


@dataclass(frozen=True)
class SeedUser:
    id: str
    display_name: str
    roles: tuple[Role, ...] = ()
    active: bool = True
    manager: str | None = None
    """Line manager (``users.manager_id``): approves portal access requests (ADR 0012)."""


@dataclass(frozen=True)
class SeedGroup:
    id: str
    name: str
    capability: Capability
    topic: Topic
    """What the team works on (ADR 0020 U4), set per team, never derived."""
    members: tuple[str, ...] = ()


@dataclass(frozen=True)
class SlaTargetSpec:
    name: str
    minutes: int
    business_hours: bool = False

    def as_json(self) -> dict[str, JsonValue]:
        return {"name": self.name, "minutes": self.minutes, "businessHours": self.business_hours}


@dataclass(frozen=True)
class SeedSlaPolicy:
    id: str
    name: str
    priority: Priority
    targets: tuple[SlaTargetSpec, ...]


@dataclass(frozen=True)
class SeedStepProvider:
    capability: Capability
    step: Step
    provider: str


@dataclass(frozen=True)
class SeedEntity:
    id: str
    kind: EntityKind
    display_name: str
    attributes: dict[str, JsonValue] = field(default_factory=dict)
    sources: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    """Other names of the node, without the ``<kind>:`` prefix (host names, UPNs)."""


@dataclass(frozen=True)
class SeedEdge:
    from_id: str
    to_id: str
    kind: EdgeKind
    sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class SeedProvenance:
    object_id: str
    request_ticket_id: str | None
    business_owner_id: str | None
    technical_owner_group_id: str | None
    reason: str
    next_review_at: datetime | None = None


def alias_key(kind: EntityKind, value: str) -> str:
    """``<kind>:<value>`` in lower case, as ``vibesoar_api.entities`` resolves aliases."""
    lowered = value.lower()
    prefix = f"{kind.value}:"
    return lowered if lowered.startswith(prefix) else prefix + lowered


class SeedWrite(StrEnum):
    """The product write a ``Created`` or ``Note`` event stands for (AN-111).

    Whether it moves the ticket's ``updatedAt`` is :data:`MOVING_WRITES`, never a guess:
    ``tests/seed_demo/test_updated_at.py`` runs the product's own writer of every member
    the history uses and compares. The writers, in ``vibesoar_api`` unless named:

    - ``TICKET_CREATED``: ``tickets.mutations.create`` (also the seed's advisories "from
      advisory": no other writer words it so); ``ALERT_INCIDENT``:
      ``vibesoar_worker.detection.store.create_incident``; ``PORTAL_ITEM_CREATED``:
      ``portal.service`` (a report, an access or a firewall request, one insert);
      ``BREACH_OPENED``: ``breaches.service.create_breach``. Each inserts the row without
      ``updated_at``: the trigger ``tickets_track_changes`` (0011) leaves it ``null``.
    - ``INSIDER_CASE_OPENED`` and ``INSIDER_CASE_OPENED_WITH_DESCRIPTION``:
      ``insider_cases.service.open_case`` writes the pseudonymised description after the
      insert, so the trigger moves the case only when there is a description.
    - ``REGIME_ASSESSED``, ``SUBMISSION_RECORDED``: ``compliance.service``;
      ``ADVISORY_CHECKED``: ``advisories.service.check``; the breach's steps:
      ``breaches.service`` (only the assessment and the approved sign-off move it).
    """

    TICKET_CREATED = "ticket_created"
    ALERT_INCIDENT = "alert_incident"
    PORTAL_ITEM_CREATED = "portal_item_created"
    BREACH_OPENED = "breach_opened"
    INSIDER_CASE_OPENED = "insider_case_opened"
    INSIDER_CASE_OPENED_WITH_DESCRIPTION = "insider_case_opened_with_description"
    REGIME_ASSESSED = "regime_assessed"
    SUBMISSION_RECORDED = "submission_recorded"
    ADVISORY_CHECKED = "advisory_checked"
    BREACH_ASSESSED = "breach_assessed"
    SIGN_OFF_ASKED = "sign_off_asked"
    SIGNED_OFF = "signed_off"
    DRAFT_CREATED = "draft_created"
    DRAFT_APPROVED = "draft_approved"
    NOTICE_CREATED = "notice_created"
    NOTICE_APPROVED = "notice_approved"


MOVING_WRITES: frozenset[SeedWrite] = frozenset(
    {
        SeedWrite.INSIDER_CASE_OPENED_WITH_DESCRIPTION,
        SeedWrite.ADVISORY_CHECKED,
        SeedWrite.BREACH_ASSESSED,
        SeedWrite.SIGNED_OFF,
    }
)
"""The writes of :class:`SeedWrite` that move the ticket's ``updatedAt`` in the product."""


@dataclass(frozen=True)
class Created:
    at: datetime
    actor: str
    verb: str = "created this ticket"
    object: str | None = None
    via: str | None = None
    via_label: str | None = None
    entity_ref: str | None = None
    write: SeedWrite = SeedWrite.TICKET_CREATED
    """The product's writer of the creation; ``createTicket`` unless a module creates it."""


@dataclass(frozen=True)
class Transition:
    at: datetime
    actor: str
    to_state: str


@dataclass(frozen=True)
class Assign:
    at: datetime
    actor: str
    assignee: str | None
    group: str | None = None
    """A new assignment group; the note then reads "moved this ticket to <group>"."""


@dataclass(frozen=True)
class Comment:
    at: datetime
    actor: str
    text_md: str
    entity_ref: str | None = None
    to_requester: bool = False
    """A reply the requester reads (``visibility = requester``) on a portal item."""


@dataclass(frozen=True)
class Note:
    """A system note for an action recorded by another module (reporting, enrichment)."""

    at: datetime
    actor: str
    write: SeedWrite
    """The product write the note records: it decides whether the ticket moves."""
    verb: str
    object: str | None = None
    via: str | None = None
    via_label: str | None = None
    entity_ref: str | None = None


@dataclass(frozen=True)
class Decision:
    """One four-eyes step. The last approving step moves the ticket to ``approved``,
    any rejection to ``rejected``, exactly like ``decideTicket``. A request decides in
    ``waiting_for_approval``, a security exception in ``assessing``."""

    at: datetime
    approver: str
    step: int
    steps: int
    decision: ApprovalDecision
    note: str = ""
    approver_group: str | None = None


type Event = Created | Transition | Assign | Comment | Note | Decision


def moves_ticket(event: Event) -> bool:
    """Whether the product's write behind ``event`` moves the ticket's ``updatedAt``
    (AN-111): a state change, an assignment and every decision step set it
    (``tickets.mutations``), a comment never does (``activity.service``), a creation or
    another module's note as its :class:`SeedWrite` does."""
    match event:
        case Transition() | Assign() | Decision():
            return True
        case Comment():
            return False
        case Created() | Note():
            return event.write in MOVING_WRITES
    assert_never(event)


PORTAL_SOURCE = "portal"
APPROVAL_STATES = frozenset({"waiting_for_approval", "assessing"})
"""States in which a ticket waits for its approval steps."""


@dataclass(frozen=True)
class SeedTicket:
    id: str
    type: TicketType
    title: str
    priority: Priority
    classification: Classification
    group: str
    """The assignment group the ticket was created in (``Assign`` events may move it)."""
    sla_policy_id: str | None
    """``None`` only for a personal-data breach (``data_breach``): ``createBreach`` sets no
    SLA policy, its clocks are the reporting regimes' (ADR 0028 PD5, AN-015); and for an
    insider case (``insider_case``): ``openInsiderCase`` sets none, its clock is the review
    date (ADR 0029 IR1, AN-026)."""
    events: tuple[Event, ...]
    description_md: str = ""
    requester: str | None = None
    created_by: str | None = None
    parent: str | None = None
    discovered_at: datetime | None = None
    cid_fields: tuple[str, ...] = ()
    due_at: datetime | None = None
    source: str | None = None
    """Connector id of the source, or ``portal`` for staff portal items."""
    requested_for: str | None = None
    outcome_text: str | None = None
    report_outcome: SecurityReportOutcome | None = None
    watchers: tuple[str, ...] = ()
    service_ids: tuple[str, ...] = ()
    step_assignees: tuple[str, ...] = ()
    """Routed approvals (portal access requests): the person assigned to each step, in
    order. Undecided steps of a waiting request become pending ``approvals`` rows."""

    @property
    def portal(self) -> bool:
        return self.source == PORTAL_SOURCE

    @property
    def number(self) -> int:
        return int(self.id.rsplit("-", 1)[1])

    @property
    def created_at(self) -> datetime:
        first = self.events[0]
        if not isinstance(first, Created):
            msg = f"{self.id}: the first event must be Created"
            raise ValueError(msg)
        return first.at


@dataclass(frozen=True)
class ReplayedApproval:
    step: int
    approver: str
    decision: ApprovalDecision
    note: str
    approver_group: str | None
    requested_at: datetime
    decided_at: datetime


@dataclass(frozen=True)
class ReplayedEntry:
    at: datetime
    kind: ActivityKind
    actor: str | None
    text_md: str
    via: str | None = None
    entity_ref: str | None = None
    visibility: ActivityVisibility = ActivityVisibility.INTERNAL


@dataclass(frozen=True)
class Replay:
    state: str
    assignee: str | None
    group: str
    updated_at: datetime | None
    """The latest event that moves the ticket in the product (:func:`moves_ticket`);
    ``None`` when nothing did after its creation, as the product leaves it."""
    states: tuple[tuple[datetime, str], ...]
    """Every state the ticket entered after its initial one, in order."""
    approvals: tuple[ReplayedApproval, ...]
    entries: tuple[ReplayedEntry, ...]
    waiting_since: datetime
    """When the ticket last started waiting for approval (its creation if never)."""

    @property
    def state_since(self) -> datetime | None:
        """When the ticket entered its final state (``None``: still the initial one)."""
        return self.states[-1][0] if self.states else None


_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|~!])")


def escape(text: str) -> str:
    """Interpolated values are plain text, as in ``vibesoar_api.activity.notes``."""
    return _MD_SPECIAL.sub(r"\\\1", " ".join(text.split()))


def short_name(display_name: str) -> str:
    parts = display_name.split()
    if len(parts) < 2:
        return display_name
    return f"{parts[0][0]}. {parts[-1]}"


def _sentence(
    actor: str, verb: str, obj: str | None, via: str | None, via_label: str | None
) -> str:
    text = f"{escape(actor)} {verb}"
    if obj is not None:
        text += " " + escape(obj)
    if via is not None:
        text += " via " + escape(via_label or via.replace("-", " ").title())
    return text


def replay(ticket: SeedTicket, users: Mapping[str, str], groups: Mapping[str, str]) -> Replay:
    """Apply the ticket's events in order. ``users`` and ``groups`` map ids to names.

    On a portal item the requester reads its creation, state changes and decisions."""

    def name(user_id: str) -> str:
        return short_name(users[user_id])

    shown = ActivityVisibility.REQUESTER if ticket.portal else ActivityVisibility.INTERNAL

    workflow = workflow_for(ticket.type)
    state = workflow.initial_state
    assignee: str | None = None
    group = ticket.group
    waiting_since = ticket.created_at
    states: list[tuple[datetime, str]] = []
    approvals: list[ReplayedApproval] = []
    entries: list[ReplayedEntry] = []
    last = ticket.created_at
    updated: datetime | None = None
    for event in ticket.events:
        if event.at < last:
            msg = f"{ticket.id}: events are not in time order at {event.at.isoformat()}"
            raise ValueError(msg)
        last = event.at
        if moves_ticket(event):
            updated = event.at
        match event:
            case Created():
                text = _sentence(
                    name(event.actor), event.verb, event.object, event.via, event.via_label
                )
                entries.append(
                    ReplayedEntry(
                        event.at,
                        ActivityKind.SYSTEM,
                        event.actor,
                        text,
                        event.via,
                        event.entity_ref,
                        shown,
                    )
                )
            case Transition():
                text = (
                    f"{escape(name(event.actor))} changed the state from "
                    f"{escape(state.replace('_', ' '))} to "
                    f"{escape(event.to_state.replace('_', ' '))}"
                )
                state = event.to_state
                states.append((event.at, state))
                if state in APPROVAL_STATES:
                    waiting_since = event.at
                entries.append(
                    ReplayedEntry(
                        event.at, ActivityKind.SYSTEM, event.actor, text, visibility=shown
                    )
                )
            case Assign():
                if event.group is not None and event.group != group:
                    group = event.group
                    phrase = f"moved this ticket to {escape(groups[group])}"
                elif event.assignee is None:
                    phrase = "removed the assignee"
                else:
                    phrase = f"assigned this ticket to {escape(name(event.assignee))}"
                assignee = event.assignee
                entries.append(
                    ReplayedEntry(
                        event.at,
                        ActivityKind.SYSTEM,
                        event.actor,
                        f"{escape(name(event.actor))} {phrase}",
                    )
                )
            case Comment():
                entries.append(
                    ReplayedEntry(
                        event.at,
                        ActivityKind.COMMENT,
                        event.actor,
                        event.text_md,
                        entity_ref=event.entity_ref,
                        visibility=(
                            ActivityVisibility.REQUESTER
                            if event.to_requester and ticket.portal
                            else ActivityVisibility.INTERNAL
                        ),
                    )
                )
            case Note():
                text = _sentence(
                    name(event.actor), event.verb, event.object, event.via, event.via_label
                )
                entries.append(
                    ReplayedEntry(
                        event.at,
                        ActivityKind.SYSTEM,
                        event.actor,
                        text,
                        event.via,
                        event.entity_ref,
                    )
                )
            case Decision():
                approve = event.decision is ApprovalDecision.APPROVE
                approvals.append(
                    ReplayedApproval(
                        step=event.step,
                        approver=event.approver,
                        decision=event.decision,
                        note=event.note,
                        approver_group=event.approver_group,
                        requested_at=waiting_since,
                        decided_at=event.at,
                    )
                )
                verb = "approved" if approve else "rejected"
                entries.append(
                    ReplayedEntry(
                        event.at,
                        ActivityKind.SYSTEM,
                        event.approver,
                        f"{escape(name(event.approver))} {verb} approval step "
                        f"{event.step} of {event.steps}",
                        visibility=shown,
                    )
                )
                if not approve or event.step == event.steps:
                    state = "approved" if approve else "rejected"
                    states.append((event.at, state))
    return Replay(
        state=state,
        assignee=assignee,
        group=group,
        updated_at=updated,
        states=tuple(states),
        approvals=tuple(approvals),
        entries=tuple(entries),
        waiting_since=waiting_since,
    )


CLOCK_MET_STATES: dict[str, frozenset[str]] = {
    "containment": frozenset({"contained", "eradication", "recovery", "resolved"}),
    "resolution": frozenset({"resolved", "implemented", "closed", "rejected"}),
}
"""Same rules as ``vibesoar_api.tickets.sla``: other clocks stop when the ticket leaves
its initial state."""


@dataclass(frozen=True)
class ClockResult:
    name: str
    due_at: datetime
    met_at: datetime | None
    breached: bool


def _add_working_minutes(start: datetime, minutes: int) -> datetime:
    """``start`` plus ``minutes`` counted on Monday to Friday in Europe/Zurich."""
    current = start.astimezone(UTC)
    remaining = timedelta(minutes=minutes)
    while True:
        local = current.astimezone(ZURICH)
        next_midnight = datetime.combine(
            local.date() + timedelta(days=1), time(0), tzinfo=ZURICH
        ).astimezone(UTC)
        if local.weekday() >= 5:
            current = next_midnight
            continue
        available = next_midnight - current
        if remaining <= available:
            return current + remaining
        remaining -= available
        current = next_midnight


def due_at(start: datetime, target: SlaTargetSpec) -> datetime:
    if target.business_hours:
        return _add_working_minutes(start, target.minutes)
    return start.astimezone(UTC) + timedelta(minutes=target.minutes)


def clocks(
    start: datetime,
    targets: Iterable[SlaTargetSpec],
    states: Iterable[tuple[datetime, str]],
    initial_state: str,
) -> list[ClockResult]:
    entered = list(states)
    results: list[ClockResult] = []
    for target in targets:
        stopping = CLOCK_MET_STATES.get(target.name)
        met = next(
            (
                when
                for when, state in entered
                if (state in stopping if stopping is not None else state != initial_state)
            ),
            None,
        )
        due = due_at(start, target)
        results.append(
            ClockResult(
                name=target.name,
                due_at=due,
                met_at=met,
                breached=met is not None and met > due,
            )
        )
    return sorted(results, key=lambda c: (c.due_at, c.name))
