"""Just-in-time privileged access policy.

The request must first pass ``can(subject, ACCESS_SESSION_REQUEST, resource)``; if not,
it is denied. It is auto-approved only when all of these hold:

- the ticket is an incident in an open state with priority high or critical,
- the requester is its assignee,
- the target entity is linked to that incident,
- the requester did not set any of these facts themselves: the priority, the assignment,
  a reopening and the entity link were done by someone else or by KNOTS (``None``),
- the PAM role is on the auto-approve allowlist.

Everything else needs an approver. Auto-approved sessions are flagged for review after
the fact. No session lasts longer than 4 hours. Step-up MFA is enforced by the API.

The allowlists live in ``baseline.BASELINE`` (CF-010). The module's allowlist names are
its aliases, for the tests that iterate them; decision code reads ``active_policy()``
instead (``make lint-bans``).
"""

from collections.abc import Set
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from vibesoar_contracts.access import MAX_SESSION_MINUTES
from vibesoar_contracts.enums import Priority, TicketType
from vibesoar_policy.active import active_policy
from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.engine import can
from vibesoar_policy.model import Action, Resource, Subject

MAX_SESSION = timedelta(minutes=MAX_SESSION_MINUTES)
OPEN_INCIDENT_STATES = BASELINE.open_incident_states
"""Alias of ``BASELINE.open_incident_states``: an allowlist, any other or unknown state
counts as closed."""
AUTO_APPROVE_PRIORITIES = BASELINE.auto_approve_priorities
"""Alias of ``BASELINE.auto_approve_priorities``."""
DEFAULT_AUTO_APPROVE_ROLES = BASELINE.auto_approve_roles
"""Alias of ``BASELINE.auto_approve_roles``: PAM roles that may be auto-approved.
Server, domain and tier-0 roles never are."""


@dataclass(frozen=True)
class EntityLink:
    entity_id: str
    created_by: str | None
    """``None`` when KNOTS linked it (for example from a detection)."""


@dataclass(frozen=True)
class JitTicket:
    """The ticket as JIT sees it, with who set each fact. ``None`` means KNOTS."""

    id: str
    type: TicketType
    state: str
    priority: Priority
    assignee_id: str | None
    links: tuple[EntityLink, ...]
    priority_set_by: str | None
    assigned_by: str | None
    reopened_by: str | None = None
    """Who last moved the incident back from ``resolved``; ``None`` if never reopened."""


@dataclass(frozen=True)
class JitRequest:
    ticket: JitTicket
    target_entity_id: str
    role: str
    """The PAM role to activate."""
    minutes: int


class JitOutcome(StrEnum):
    AUTO_APPROVE = "auto_approve"
    NEEDS_APPROVAL = "needs_approval"
    DENY = "deny"


class JitReason(StrEnum):
    AUTO_APPROVED = "auto_approved"
    NOT_PERMITTED = "not_permitted"
    INVALID_DURATION = "invalid_duration"
    NOT_AN_INCIDENT = "not_an_incident"
    INCIDENT_CLOSED = "incident_closed"
    PRIORITY_TOO_LOW = "priority_too_low"
    NOT_ASSIGNEE = "not_assignee"
    TARGET_NOT_LINKED = "target_not_linked"
    SELF_RAISED_PRIORITY = "self_raised_priority"
    SELF_ASSIGNED = "self_assigned"
    SELF_REOPENED = "self_reopened"
    SELF_LINKED_TARGET = "self_linked_target"
    ROLE_NOT_ALLOWLISTED = "role_not_allowlisted"


@dataclass(frozen=True)
class JitDecision:
    outcome: JitOutcome
    reason: JitReason
    minutes: int
    review_required: bool = False
    """True for auto-approved sessions: an approver reviews them after the fact."""


def _blocker(requester: str, request: JitRequest, auto_approve_roles: Set[str]) -> JitReason | None:
    ticket = request.ticket
    policy = active_policy()
    if ticket.type is not TicketType.INCIDENT:
        return JitReason.NOT_AN_INCIDENT
    if ticket.state not in policy.open_incident_states:
        return JitReason.INCIDENT_CLOSED
    if ticket.priority not in policy.auto_approve_priorities:
        return JitReason.PRIORITY_TOO_LOW
    if ticket.assignee_id is None or ticket.assignee_id != requester:
        return JitReason.NOT_ASSIGNEE
    link = next((x for x in ticket.links if x.entity_id == request.target_entity_id), None)
    if link is None:
        return JitReason.TARGET_NOT_LINKED
    if ticket.priority_set_by == requester:
        return JitReason.SELF_RAISED_PRIORITY
    if ticket.assigned_by == requester:
        return JitReason.SELF_ASSIGNED
    if ticket.reopened_by == requester:
        return JitReason.SELF_REOPENED
    if link.created_by == requester:
        return JitReason.SELF_LINKED_TARGET
    if request.role not in auto_approve_roles:
        return JitReason.ROLE_NOT_ALLOWLISTED
    return None


def evaluate(
    subject: Subject,
    resource: Resource,
    request: JitRequest,
    auto_approve_roles: Set[str] | None = None,
) -> JitDecision:
    """``resource`` is the access session resource (see ``vibesoar_api.authz``).
    ``auto_approve_roles`` defaults to the active policy's ``auto_approve_roles``."""
    if not can(subject, Action.ACCESS_SESSION_REQUEST, resource):
        return JitDecision(JitOutcome.DENY, JitReason.NOT_PERMITTED, 0)
    minutes = request.minutes
    if minutes <= 0 or minutes > MAX_SESSION_MINUTES:
        return JitDecision(JitOutcome.DENY, JitReason.INVALID_DURATION, 0)
    allowlist = auto_approve_roles
    if allowlist is None:
        allowlist = active_policy().auto_approve_roles
    reason = _blocker(subject.user_id, request, allowlist)
    if reason is not None:
        return JitDecision(JitOutcome.NEEDS_APPROVAL, reason, minutes)
    return JitDecision(JitOutcome.AUTO_APPROVE, JitReason.AUTO_APPROVED, minutes, True)


def expires_at(started_at: datetime, minutes: int) -> datetime:
    """End of a session, never more than 4 hours after its start."""
    return started_at + min(timedelta(minutes=max(minutes, 0)), MAX_SESSION)


def may_extend(
    started_at: datetime,
    current_expiry: datetime,
    extra_minutes: int,
    *,
    ticket: JitTicket,
    requester_id: str,
) -> bool:
    """An extension needs the incident still open, the requester still its assignee, and
    may not push the session past 4 hours from its start."""
    if extra_minutes <= 0:
        return False
    open_states = active_policy().open_incident_states
    if ticket.type is not TicketType.INCIDENT or ticket.state not in open_states:
        return False
    if ticket.assignee_id is None or ticket.assignee_id != requester_id:
        return False
    return current_expiry + timedelta(minutes=extra_minutes) <= started_at + MAX_SESSION
