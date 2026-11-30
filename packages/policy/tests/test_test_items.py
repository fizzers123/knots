"""Canary test items (decision G3, GP-006): read only, by the people who watch canaries.

A *canary item* (``testing``, ``knots-canary``, every linked signal registered by a
canary run) is read by ``soc_lead`` and ``auditor`` while the person works in that role,
by nobody else (``platform_admin`` included, NFR-04), and nobody does anything else with
it. A look-alike alert (LR-1) is a real alert: it never becomes a canary item, so it stays
readable exactly by those who read real alerts.
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_contracts.content_tests import CANARY_TEAM_ID
from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_policy import (
    TEST_ITEM_READERS,
    Action,
    Actor,
    Reason,
    Resource,
    ResourceKind,
    TicketView,
    can,
    in_analyst_queue,
    is_canary_item,
    reads_test_items,
    reveal_grant,
    signal_is_testing,
    signal_resource,
    ticket_grant,
    ticket_view,
)
from vibesoar_policy.engine import ACTION_KINDS, RULES, TEST_ITEM_ACTIONS
from vibesoar_policy.model import TICKET_BOUND_KINDS
from vibesoar_policy.roles import Activation, effective_roles, reachable_role_sets
from vibesoar_policy.testing import CanaryRegistration, SignalTrust, classify_signal

CANARY_ITEM_ID = "SEC-INC-90001"
LOOKALIKE_ID = "SEC-INC-90002"
NOW = datetime(2026, 11, 1, 9, 0, tzinfo=UTC)

CANARY = Resource(
    kind=ResourceKind.TICKET,
    id=CANARY_ITEM_ID,
    ticket_id=CANARY_ITEM_ID,
    ticket_type=TicketType.INCIDENT,
    state="resolved",
    classification=Classification.CONFIDENTIAL,
    assignment_group_id=CANARY_TEAM_ID,
    canary_item=True,
)
"""A canary item as the canary router leaves it: ``confidential`` (the routing default),
in ``knots-canary``, no assignee, no requester."""

READERS = {Role.SOC_LEAD, Role.AUDITOR}
NOT_READERS = set(Role) - READERS


def person(*roles: Role, groups: tuple[str, ...] = ("soc-l2",), uid: str = "pfrei") -> Actor:
    return Actor(
        user_id=uid,
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=Classification.CONFIDENTIAL,
    )


def test_the_readers_are_soc_lead_and_auditor_and_not_platform_admin() -> None:
    assert frozenset({Role.SOC_LEAD, Role.AUDITOR}) == TEST_ITEM_READERS
    assert Role.PLATFORM_ADMIN not in TEST_ITEM_READERS
    assert reads_test_items({Role.ANALYST_L2, Role.SOC_LEAD})
    assert not reads_test_items({Role.ANALYST_L2, Role.PLATFORM_ADMIN, Role.EMPLOYEE})


@pytest.mark.parametrize(
    ("tags", "team", "signals", "expected"),
    [
        ((TESTING_TAG,), CANARY_TEAM_ID, (True,), True),
        ((TESTING_TAG, "third-party"), CANARY_TEAM_ID, (True, True), True),
        ((), CANARY_TEAM_ID, (True,), False),
        ((TESTING_TAG,), "soc-l2", (True,), False),
        ((TESTING_TAG,), CANARY_TEAM_ID, (), False),
        ((TESTING_TAG,), CANARY_TEAM_ID, (True, False), False),
        ((TESTING_TAG,), CANARY_TEAM_ID, (False,), False),
        ((TESTING_TAG,), None, (True,), False),
    ],
)
def test_a_canary_item_rests_on_what_knots_set(
    tags: tuple[str, ...], team: str | None, signals: tuple[bool, ...], expected: bool
) -> None:
    """No canary item: without the system tag (the database refuses that in knots-canary,
    but never trust it); an operator rehearsal, testing but in a real team; no signal at
    all, so nothing a canary run registered; one linked signal that no canary run
    registered (a real or forged one)."""
    assert is_canary_item(tags, team, signals) is expected


def test_a_canary_item_is_in_no_analyst_queue() -> None:
    assert not in_analyst_queue((TESTING_TAG,), CANARY_TEAM_ID)


@pytest.mark.parametrize("role", sorted(Role))
def test_ticket_read_for_every_role(role: Role) -> None:
    decision = can(person(role), Action.TICKET_READ, CANARY)
    if role in READERS:
        assert decision.allowed
        assert decision.reason is Reason.ALLOWED_TEST_ITEM
        assert ticket_view(person(role), CANARY) is TicketView.FULL
    else:
        assert not decision.allowed
        assert decision.reason is Reason.NO_RULE
        assert ticket_view(person(role), CANARY) is None


@pytest.mark.parametrize("role", sorted(Role))
def test_linked_signals_follow_the_item_for_every_role(role: Role) -> None:
    signal = signal_resource("sig-1", Classification.INTERNAL, CANARY)
    assert signal.canary_item
    assert bool(can(person(role), Action.SIGNAL_READ, signal)) is (role in READERS)


@pytest.mark.parametrize("roles", reachable_role_sets(frozenset(Role)))
def test_every_role_set_reads_exactly_when_it_holds_a_reader_role(
    roles: frozenset[Role],
) -> None:
    """Combined roles neither add nor take away: a reader role is what counts."""
    allowed = bool(can(person(*roles), Action.TICKET_READ, CANARY))
    assert allowed is bool(roles & READERS)


@pytest.mark.parametrize("role", sorted(NOT_READERS))
def test_no_team_involvement_or_grant_opens_a_canary_item(role: Role) -> None:
    """``knots-canary`` has no members, but even a member, an assignee, the requester or a
    holder of a read or reveal grant gets nothing without a reader role."""
    member = person(
        role,
        groups=(CANARY_TEAM_ID, "soc-l2"),
        uid="avogel",
    )
    member = replace(member, grants=frozenset({ticket_grant(CANARY_ITEM_ID)}))
    revealing = replace(member, grants=frozenset({reveal_grant(CANARY_ITEM_ID)}))
    named = replace(CANARY, assignee_id="avogel", requester_id="avogel", creator_id="avogel")
    for subject in (member, revealing):
        for resource in (CANARY, named):
            assert not can(subject, Action.TICKET_READ, resource)
            assert ticket_view(subject, resource) is None


def test_the_classification_cap_still_applies() -> None:
    internal_lead = replace(person(Role.SOC_LEAD), max_classification=Classification.INTERNAL)
    decision = can(internal_lead, Action.TICKET_READ, CANARY)
    assert not decision.allowed
    assert decision.reason is Reason.CLASSIFICATION
    assert can(
        internal_lead, Action.TICKET_READ, replace(CANARY, classification=Classification.INTERNAL)
    )


def test_an_auditor_reads_a_cid_canary_item_masked_only() -> None:
    cid = replace(CANARY, classification=Classification.CID)
    auditor = person(Role.AUDITOR, groups=())
    assert can(auditor, Action.TICKET_READ, cid).reason is Reason.ALLOWED_MASKED
    assert not can(auditor, Action.CID_REVEAL, cid)
    assert not can(person(Role.SOC_LEAD), Action.TICKET_READ, cid)


def test_soc_lead_reads_only_while_activated() -> None:
    """P. Frei is eligible for analyst_l2, incident_responder and soc_lead. As SOC L2 (her
    default) she reads no canary item; after activating SOC lead she does; when the time
    box ends she does not any more. Eligibility alone is nothing: the subject holds what it
    works in now."""
    eligible = frozenset({Role.EMPLOYEE, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD})
    as_l2 = effective_roles(
        eligible, [Activation(Role.ANALYST_L2, NOW, NOW + timedelta(hours=8))], NOW
    )
    lead = Activation(Role.SOC_LEAD, NOW, NOW + timedelta(hours=8))
    as_lead = effective_roles(eligible, [lead], NOW)
    expired = effective_roles(eligible, [lead], NOW + timedelta(hours=9))
    assert Role.SOC_LEAD not in as_l2
    assert not can(person(*as_l2), Action.TICKET_READ, CANARY)
    assert can(person(*as_lead), Action.TICKET_READ, CANARY)
    assert not can(person(*expired), Action.TICKET_READ, CANARY)
    assert not can(person(Role.EMPLOYEE), Action.TICKET_READ, CANARY)


def _all_ticket_bound_actions() -> list[tuple[Action, ResourceKind]]:
    return [
        (action, kind)
        for action, kinds in ACTION_KINDS.items()
        for kind in sorted(kinds & TICKET_BOUND_KINDS)
        if action not in TEST_ITEM_ACTIONS
    ]


@pytest.mark.parametrize("roles", reachable_role_sets(frozenset(Role)))
def test_nobody_changes_a_canary_item(roles: frozenset[Role]) -> None:
    """Every action on a ticket-bound resource other than reading is refused for every set
    of roles one person can hold, in the item's team or not, as assignee or not."""
    subject = person(*roles, groups=(CANARY_TEAM_ID, "soc-l2"))
    worked = replace(CANARY, assignee_id=subject.user_id, state="waiting_for_approval")
    for action, kind in _all_ticket_bound_actions():
        for resource in (CANARY, worked):
            derived = replace(resource, kind=kind)
            decision = can(subject, action, derived)
            assert not decision.allowed, (sorted(roles), action, kind)
            assert decision.reason is Reason.TEST_ITEM_READ_ONLY, (action, kind)


def test_the_ticket_bound_actions_cover_every_mutation() -> None:
    """The list above is not short by accident: every ticket action but reading is in it."""
    ticket_actions = {a for a, kinds in ACTION_KINDS.items() if ResourceKind.TICKET in kinds}
    covered = {a for a, _ in _all_ticket_bound_actions()}
    assert ticket_actions - covered == {Action.TICKET_READ}
    assert Action.TICKET_WATCH in covered
    assert Action.TICKET_COMMENT in covered
    assert Action.ACTION_RUN_REQUEST in covered


def test_the_readers_still_have_their_normal_rules_on_real_items() -> None:
    """The rule is about canary items only: on a real item of her team, the SOC lead works
    as before."""
    real = replace(CANARY, assignment_group_id="soc-l2", canary_item=False, state="in_progress")
    lead = person(Role.SOC_LEAD)
    assert can(lead, Action.TICKET_COMMENT, real)
    assert can(lead, Action.TICKET_UPDATE, real)
    assert Action.TICKET_READ in RULES[Role.SOC_LEAD]


def test_a_lookalike_alert_never_becomes_readable_through_this_rule() -> None:
    """An attacker names a laptop like a canary. The intake makes the alert real
    (``canary_impersonation``), it is routed to a real team, and its item is no canary
    item: the SOC lead outside that team, the platform admin and an analyst of another
    team do not read it; the team that reads real alerts still does, and works it: it is a
    real alert."""
    refs = ["device:canary-xdr-01", "ip:198.51.100.250", "user:canary-xdr"]
    assert classify_signal("canary-xdr-forged", refs, None) is SignalTrust.CANARY_IMPERSONATION
    registered = signal_is_testing("canary-xdr-forged", refs, None)
    assert not registered
    lookalike = Resource(
        kind=ResourceKind.TICKET,
        id=LOOKALIKE_ID,
        ticket_id=LOOKALIKE_ID,
        ticket_type=TicketType.INCIDENT,
        state="new",
        classification=Classification.CONFIDENTIAL,
        assignment_group_id="soc-l1",
        canary_item=is_canary_item((), "soc-l1", (registered,)),
    )
    assert not lookalike.canary_item
    lead_elsewhere = person(Role.SOC_LEAD, groups=("soc-leads",))
    admin = person(Role.PLATFORM_ADMIN, groups=())
    l2_elsewhere = person(Role.ANALYST_L2, groups=("soc-l2",))
    l1_of_the_team = person(Role.ANALYST_L1, groups=("soc-l1",), uid="avogel")
    assert not can(lead_elsewhere, Action.TICKET_READ, lookalike)
    assert not can(admin, Action.TICKET_READ, lookalike)
    assert not can(l2_elsewhere, Action.TICKET_READ, lookalike)
    assert can(l1_of_the_team, Action.TICKET_READ, lookalike)
    assert can(l1_of_the_team, Action.TICKET_COMMENT, lookalike)


def test_a_registered_signal_naming_a_real_entity_is_no_canary_item() -> None:
    """The run's own event with a real entity is real (``classify_signal``), so its item
    is no canary item even if it carried the tag and sat in the team."""
    registration = CanaryRegistration(
        run_id="r1",
        signal_ids=frozenset({"canary-r1-1"}),
        entity_ids=frozenset({"device:canary-xdr-01"}),
    )
    refs = ["device:canary-xdr-01", "device:laptop-zh-0412"]
    assert classify_signal("canary-r1-1", refs, registration) is SignalTrust.REAL
    flag = signal_is_testing("canary-r1-1", refs, registration)
    assert not is_canary_item((TESTING_TAG,), CANARY_TEAM_ID, (flag,))


def test_a_real_incident_cannot_be_hidden_by_this_rule() -> None:
    """The rule only adds readers to canary items and freezes them. A real incident never
    becomes one by a name, an address or a forged ``testing`` tag outside the team, so it
    keeps every reader and worker it had: the analysts of its team read and work it, and
    the auditor reads it as before."""
    real = replace(CANARY, assignment_group_id="soc-l2", canary_item=False, state="in_progress")
    tagged_elsewhere = is_canary_item((TESTING_TAG,), "soc-l2", (False,))
    assert not tagged_elsewhere
    analyst = person(Role.ANALYST_L2, uid="rkeller")
    for action in (Action.TICKET_READ, Action.TICKET_COMMENT, Action.TICKET_TRANSITION):
        assert can(analyst, action, real), action
    assert ticket_view(analyst, real) is TicketView.FULL
    assert can(person(Role.AUDITOR, groups=()), Action.TICKET_READ, real)
