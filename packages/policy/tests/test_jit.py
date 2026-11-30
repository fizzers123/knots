"""JIT access policy (HIGH 2, LOW 10): auto-approval only when nobody gamed the inputs."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_contracts.enums import Classification, Priority, Role, TicketType
from vibesoar_policy import Actor, Resource
from vibesoar_policy.jit import (
    MAX_SESSION,
    EntityLink,
    JitOutcome,
    JitReason,
    JitRequest,
    JitTicket,
    evaluate,
    expires_at,
    may_extend,
)
from vibesoar_policy.model import ResourceKind

DEVICE = "device:laptop-zh-0412"
GROUP = "soc-l2"
RKELLER = Actor(
    user_id="rkeller",
    roles=frozenset({Role.ANALYST_L2}),
    group_ids=frozenset({GROUP}),
    max_classification=Classification.CONFIDENTIAL,
)
SESSION = Resource(
    kind=ResourceKind.ACCESS_SESSION,
    ticket_id="SEC-INC-48213",
    assignment_group_id=GROUP,
    assignee_id="rkeller",
    requester_id="rkeller",
)
TICKET = JitTicket(
    id="SEC-INC-48213",
    type=TicketType.INCIDENT,
    state="contained",
    priority=Priority.HIGH,
    assignee_id="rkeller",
    links=(EntityLink(DEVICE, None), EntityLink("ip:203.0.113.47", "msteiner")),
    priority_set_by=None,
    assigned_by="lead1",
)


def request(
    ticket: JitTicket = TICKET,
    *,
    target: str = DEVICE,
    role: str = "workstation_admin",
    minutes: int = 60,
) -> JitRequest:
    return JitRequest(ticket=ticket, target_entity_id=target, role=role, minutes=minutes)


@pytest.mark.parametrize("priority", [Priority.HIGH, Priority.CRITICAL])
@pytest.mark.parametrize("minutes", [15, 60, 240])
def test_assignee_of_hot_open_incident_is_auto_approved_and_flagged(
    priority: Priority, minutes: int
) -> None:
    decision = evaluate(
        RKELLER, SESSION, request(replace(TICKET, priority=priority), minutes=minutes)
    )
    assert decision.outcome is JitOutcome.AUTO_APPROVE
    assert decision.minutes == minutes
    assert decision.review_required


def test_link_created_by_a_colleague_counts() -> None:
    decision = evaluate(RKELLER, SESSION, request(target="ip:203.0.113.47"))
    assert decision.outcome is JitOutcome.AUTO_APPROVE


BYPASSES = [
    (replace(TICKET, priority=Priority.MEDIUM), DEVICE, JitReason.PRIORITY_TOO_LOW),
    (replace(TICKET, priority=Priority.LOW), DEVICE, JitReason.PRIORITY_TOO_LOW),
    (replace(TICKET, state="resolved"), DEVICE, JitReason.INCIDENT_CLOSED),
    (replace(TICKET, state="made_up_state"), DEVICE, JitReason.INCIDENT_CLOSED),
    (replace(TICKET, assignee_id="avogel"), DEVICE, JitReason.NOT_ASSIGNEE),
    (replace(TICKET, assignee_id=None), DEVICE, JitReason.NOT_ASSIGNEE),
    (TICKET, "device:srv-finance-01", JitReason.TARGET_NOT_LINKED),
    (replace(TICKET, priority_set_by="rkeller"), DEVICE, JitReason.SELF_RAISED_PRIORITY),
    (replace(TICKET, assigned_by="rkeller"), DEVICE, JitReason.SELF_ASSIGNED),
    (replace(TICKET, reopened_by="rkeller"), DEVICE, JitReason.SELF_REOPENED),
    (
        replace(TICKET, links=(EntityLink(DEVICE, "rkeller"),)),
        DEVICE,
        JitReason.SELF_LINKED_TARGET,
    ),
]
"""Each case is refused auto-approval. The ``SELF_*`` reasons are what the requester did
themselves: raised the priority, assigned the incident, reopened a resolved incident or
linked the target entity."""


@pytest.mark.parametrize(("ticket", "target", "reason"), BYPASSES)
def test_everything_else_needs_an_approver(
    ticket: JitTicket, target: str, reason: JitReason
) -> None:
    decision = evaluate(RKELLER, SESSION, request(ticket, target=target))
    assert decision.outcome is JitOutcome.NEEDS_APPROVAL
    assert decision.reason is reason
    assert not decision.review_required


@pytest.mark.parametrize("role", ["domain_admin", "server_admin", "tier0", ""])
def test_role_outside_the_allowlist_needs_an_approver(role: str) -> None:
    decision = evaluate(RKELLER, SESSION, request(role=role))
    assert decision.outcome is JitOutcome.NEEDS_APPROVAL
    assert decision.reason is JitReason.ROLE_NOT_ALLOWLISTED


def test_custom_allowlist() -> None:
    decision = evaluate(
        RKELLER,
        SESSION,
        request(role="server_admin"),
        auto_approve_roles=frozenset({"server_admin"}),
    )
    assert decision.outcome is JitOutcome.AUTO_APPROVE


@pytest.mark.parametrize("type_", [t for t in TicketType if t is not TicketType.INCIDENT])
def test_non_incident_tickets_need_an_approver(type_: TicketType) -> None:
    decision = evaluate(RKELLER, SESSION, request(replace(TICKET, type=type_, state="open")))
    assert decision.outcome is JitOutcome.NEEDS_APPROVAL
    assert decision.reason is JitReason.NOT_AN_INCIDENT


@pytest.mark.parametrize(
    "who",
    [
        Actor(user_id="rkeller", roles=frozenset({Role.ANALYST_L1}), group_ids=frozenset({GROUP})),
        Actor(user_id="rkeller", roles=frozenset({Role.APPROVER}), group_ids=frozenset({GROUP})),
        Actor(user_id="rkeller", roles=frozenset({Role.PLATFORM_ADMIN})),
        Actor(user_id="rkeller", roles=frozenset({Role.ANALYST_L2}), group_ids=frozenset({"x"})),
    ],
)
def test_request_not_allowed_by_can_is_denied(who: Actor) -> None:
    session = replace(SESSION, assignee_id=None)
    decision = evaluate(who, session, request())
    assert decision.outcome is JitOutcome.DENY
    assert decision.reason is JitReason.NOT_PERMITTED


def test_session_of_classified_ticket_needs_clearance() -> None:
    session = replace(SESSION, classification=Classification.CID)
    assert evaluate(RKELLER, session, request()).outcome is JitOutcome.DENY


@pytest.mark.parametrize("minutes", [0, -5, 241, 480])
def test_more_than_four_hours_or_no_duration_is_denied(minutes: int) -> None:
    decision = evaluate(RKELLER, SESSION, request(minutes=minutes))
    assert decision.outcome is JitOutcome.DENY
    assert decision.reason is JitReason.INVALID_DURATION


START = datetime(2026, 10, 29, 8, 0, tzinfo=UTC)


def test_expiry_is_capped_at_four_hours() -> None:
    assert timedelta(hours=4) == MAX_SESSION
    assert expires_at(START, 60) == START + timedelta(hours=1)
    assert expires_at(START, 600) == START + timedelta(hours=4)


def test_extension_cannot_pass_four_hours() -> None:
    expiry = START + timedelta(hours=3)
    assert may_extend(START, expiry, 60, ticket=TICKET, requester_id="rkeller")
    assert not may_extend(START, expiry, 61, ticket=TICKET, requester_id="rkeller")
    assert not may_extend(START, expiry, 0, ticket=TICKET, requester_id="rkeller")


@pytest.mark.parametrize(
    ("ticket", "requester"),
    [
        (replace(TICKET, state="resolved"), "rkeller"),
        (replace(TICKET, state="unknown"), "rkeller"),
        (replace(TICKET, assignee_id="avogel"), "rkeller"),
        (replace(TICKET, assignee_id=None), "rkeller"),
        (replace(TICKET, type=TicketType.PROBLEM, state="open"), "rkeller"),
    ],
)
def test_extension_rechecks_incident_and_assignee(ticket: JitTicket, requester: str) -> None:
    expiry = START + timedelta(hours=1)
    assert not may_extend(START, expiry, 30, ticket=ticket, requester_id=requester)
