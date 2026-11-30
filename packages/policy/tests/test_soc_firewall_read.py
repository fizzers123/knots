"""The SOC reads every firewall ticket, read only (GAPS GP-009, decision of the user).

``analyst_l1``, ``analyst_l2``, ``incident_responder`` and ``soc_lead`` read (and so may
watch) every ``firewall_request``, ``firewall_change`` and ``rule_recertification`` ticket
with scope ``global`` (``engine.TYPE_READ_RULES``). Nothing else changes: they never write
one they do not work, the classification cap and CID masking apply, canary items stay
closed, ``platform_admin`` reads nothing, and every other ticket type (identity requests
above all) keeps its scope. Every role against every ticket type.
"""

from dataclasses import replace

import pytest

from vibesoar_contracts.enums import Classification, RiskClass, Role, TicketType
from vibesoar_policy import (
    Action,
    Actor,
    Reason,
    Resource,
    ResourceKind,
    TicketScope,
    TicketView,
    can,
    signal_resource,
    ticket_view,
)
from vibesoar_policy.config.vocabulary import PER_TYPE_ONLY_TYPES
from vibesoar_policy.engine import (
    FIREWALL_TICKET_TYPES,
    RULES,
    SOC_ROLES,
    TYPE_READ_RULES,
    Scope,
    globally_read_types,
)
from vibesoar_policy.roles import reachable_role_sets

A = Action
IDENTITY_TYPES = frozenset(
    {
        TicketType.ACCESS_REQUEST,
        TicketType.JOINER,
        TicketType.MOVER,
        TicketType.LEAVER,
        TicketType.ACCESS_REVIEW,
    }
)
WRITES = (
    A.TICKET_UPDATE,
    A.TICKET_TRANSITION,
    A.TICKET_ASSIGN,
    A.TICKET_COMMENT,
    A.TICKET_RECLASSIFY,
    A.TICKET_DECIDE,
    A.TICKET_RECLASSIFY_DECIDE,
    A.CID_REVEAL,
)
"""Every ticket action but reading and watching (``ticket.create`` has no subject)."""


def _ticket(
    ticket_type: TicketType,
    classification: Classification = Classification.INTERNAL,
    *,
    state: str = "open",
    links: tuple[TicketScope, ...] = (),
) -> Resource:
    """A ticket of Network Security (or Identity) that the reader has nothing to do with:
    another team, another requester, no data owner, no provenance trail."""
    return Resource(
        kind=ResourceKind.TICKET,
        id="T-1",
        ticket_type=ticket_type,
        state=state,
        classification=classification,
        assignment_group_id="network-security",
        requester_id="jmeier",
        creator_id="jmeier",
        data_owner_id="rhuber",
        provenance_links=links,
    )


def _person(*roles: Role, clearance: Classification = Classification.CID) -> Actor:
    return Actor(
        user_id="someone",
        roles=frozenset(roles),
        group_ids=frozenset({"soc-l2"}),
        max_classification=clearance,
    )


def _expected_read(role: Role, ticket_type: TicketType) -> bool:
    """AN-010: no baseline rule names data_breach, so nobody reads one. The auditor is
    unchanged: it reads every queue."""
    if ticket_type in PER_TYPE_ONLY_TYPES:
        return False
    if role is Role.AUDITOR:
        return True
    return role in SOC_ROLES and ticket_type in FIREWALL_TICKET_TYPES


def test_the_rule_is_global_read_on_the_three_firewall_types_for_the_soc_only() -> None:
    assert frozenset({TicketType.FIREWALL_REQUEST, TicketType.FIREWALL_CHANGE}) < (
        FIREWALL_TICKET_TYPES
    )
    assert TicketType.RULE_RECERTIFICATION in FIREWALL_TICKET_TYPES
    assert len(FIREWALL_TICKET_TYPES) == 3
    assert not FIREWALL_TICKET_TYPES & IDENTITY_TYPES
    assert set(TYPE_READ_RULES) == set(SOC_ROLES)
    assert {
        Role.ANALYST_L1,
        Role.ANALYST_L2,
        Role.INCIDENT_RESPONDER,
        Role.SOC_LEAD,
    } == SOC_ROLES
    for scopes in TYPE_READ_RULES.values():
        assert scopes == dict.fromkeys(FIREWALL_TICKET_TYPES, Scope.GLOBAL)


def test_the_roles_own_rules_are_unchanged() -> None:
    """The type rule widens ``ticket.read`` only; every other scope stays in ``RULES``."""
    for role in SOC_ROLES:
        assert RULES[role][A.TICKET_READ] is Scope.PROVENANCE
        assert RULES[role][A.TICKET_COMMENT] is Scope.INVOLVED
        for action in (A.TICKET_UPDATE, A.TICKET_TRANSITION, A.TICKET_ASSIGN, A.CID_REVEAL):
            assert RULES[role][action] is Scope.WORK
        assert A.TICKET_DECIDE not in RULES[role]


@pytest.mark.parametrize("role", list(Role))
def test_globally_read_types_per_role(role: Role) -> None:
    expected = FIREWALL_TICKET_TYPES if role in SOC_ROLES else frozenset()
    assert globally_read_types({role}) == expected


def test_globally_read_types_of_role_sets() -> None:
    assert globally_read_types(set()) == frozenset()
    assert globally_read_types({Role.APPROVER, Role.EMPLOYEE}) == frozenset()
    assert globally_read_types({Role.PLATFORM_ADMIN, Role.EMPLOYEE}) == frozenset()
    assert globally_read_types({Role.EMPLOYEE, Role.ANALYST_L1}) == FIREWALL_TICKET_TYPES


@pytest.mark.parametrize("ticket_type", list(TicketType))
@pytest.mark.parametrize("role", list(Role))
def test_read_of_an_unrelated_ticket(role: Role, ticket_type: TicketType) -> None:
    decision = can(_person(role), A.TICKET_READ, _ticket(ticket_type))
    assert bool(decision) is _expected_read(role, ticket_type), decision.reason


@pytest.mark.parametrize("ticket_type", list(TicketType))
@pytest.mark.parametrize("role", list(Role))
def test_watch_of_an_unrelated_ticket(role: Role, ticket_type: TicketType) -> None:
    """Watching needs current read access and a watch rule (the auditor has none)."""
    expected = role in SOC_ROLES and ticket_type in FIREWALL_TICKET_TYPES
    assert bool(can(_person(role), A.TICKET_WATCH, _ticket(ticket_type))) is expected


@pytest.mark.parametrize("ticket_type", list(TicketType))
@pytest.mark.parametrize("role", list(Role))
def test_no_role_writes_an_unrelated_ticket(role: Role, ticket_type: TicketType) -> None:
    for action in WRITES:
        decision = can(_person(role), action, _ticket(ticket_type))
        assert not decision, (action, decision.reason)


@pytest.mark.parametrize("ticket_type", sorted(FIREWALL_TICKET_TYPES))
@pytest.mark.parametrize("role", sorted(SOC_ROLES))
def test_soc_reads_a_firewall_ticket_in_every_state_but_never_writes_it(
    role: Role, ticket_type: TicketType
) -> None:
    reader = _person(role)
    for state in ("open", "waiting_for_approval", "approved", "implemented", "closed"):
        ticket = _ticket(ticket_type, state=state)
        assert can(reader, A.TICKET_READ, ticket).reason is Reason.ALLOWED
        assert can(reader, A.TICKET_WATCH, ticket)
        assert ticket_view(reader, ticket) is TicketView.FULL
        for action in WRITES:
            assert not can(reader, action, ticket), (state, action)


@pytest.mark.parametrize("ticket_type", sorted(FIREWALL_TICKET_TYPES))
@pytest.mark.parametrize("role", sorted(SOC_ROLES))
def test_soc_requests_no_action_and_no_access_on_a_firewall_ticket(
    role: Role, ticket_type: TicketType
) -> None:
    base = _ticket(ticket_type)
    run = replace(base, kind=ResourceKind.ACTION_RUN, ticket_id="T-1", risk_class=RiskClass.LOW)
    session = replace(base, kind=ResourceKind.ACCESS_SESSION, ticket_id="T-1")
    assert not can(_person(role), A.ACTION_RUN_REQUEST, run)
    assert not can(_person(role), A.ACTION_RUN_DECIDE, run)
    assert not can(_person(role), A.ACCESS_SESSION_REQUEST, session)


@pytest.mark.parametrize("ticket_type", sorted(FIREWALL_TICKET_TYPES))
def test_every_role_set_of_one_person_reads_but_never_writes(ticket_type: TicketType) -> None:
    """Switching or combining roles never turns the read into a write."""
    for roles in reachable_role_sets(frozenset(Role)):
        person = _person(*roles)
        ticket = _ticket(ticket_type)
        reads = bool(roles & (SOC_ROLES | {Role.AUDITOR}))
        assert bool(can(person, A.TICKET_READ, ticket)) is reads, roles
        for action in WRITES:
            assert not can(person, action, ticket), (roles, action)


def test_the_people_of_the_request_still_work_it() -> None:
    """Network Security and the data owner keep what they had."""
    worker = Actor(
        user_id="lmeier",
        roles=frozenset({Role.ANALYST_L1}),
        group_ids=frozenset({"network-security"}),
    )
    ticket = _ticket(TicketType.FIREWALL_REQUEST)
    for action in (A.TICKET_UPDATE, A.TICKET_TRANSITION, A.TICKET_COMMENT):
        assert can(worker, action, ticket)
    owner = Actor(user_id="rhuber", roles=frozenset({Role.APPROVER}))
    waiting = _ticket(TicketType.FIREWALL_REQUEST, state="waiting_for_approval")
    assert can(owner, A.TICKET_READ, waiting)
    assert can(owner, A.TICKET_COMMENT, waiting)


@pytest.mark.parametrize("ticket_type", sorted(FIREWALL_TICKET_TYPES))
@pytest.mark.parametrize("role", sorted(SOC_ROLES))
def test_the_classification_cap_still_applies(role: Role, ticket_type: TicketType) -> None:
    confidential = _ticket(ticket_type, Classification.CONFIDENTIAL)
    internal_only = _person(role, clearance=Classification.INTERNAL)
    cleared = _person(role, clearance=Classification.CONFIDENTIAL)
    assert can(internal_only, A.TICKET_READ, confidential).reason is Reason.CLASSIFICATION
    assert not can(internal_only, A.TICKET_WATCH, confidential)
    assert can(cleared, A.TICKET_READ, confidential)


@pytest.mark.parametrize("ticket_type", sorted(FIREWALL_TICKET_TYPES))
@pytest.mark.parametrize("role", sorted(SOC_ROLES))
def test_cid_stays_masked_and_hidden_without_clearance(role: Role, ticket_type: TicketType) -> None:
    """Cleared for cid, the role reads it, but revealing the client data still needs work on
    it. Not cleared, the masked read is for the people of the case and auditors only."""
    cid = _ticket(ticket_type, Classification.CID)
    assert can(_person(role), A.TICKET_READ, cid)
    assert can(_person(role), A.CID_REVEAL, cid).reason is Reason.OUT_OF_SCOPE
    uncleared = _person(role, clearance=Classification.CONFIDENTIAL)
    assert can(uncleared, A.TICKET_READ, cid).reason is Reason.CLASSIFICATION


@pytest.mark.parametrize("ticket_type", sorted(FIREWALL_TICKET_TYPES))
@pytest.mark.parametrize("role", [Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER])
def test_canary_items_stay_closed(role: Role, ticket_type: TicketType) -> None:
    """The type rule never reopens a canary item (GP-006): analysts read none."""
    canary = replace(_ticket(ticket_type), canary_item=True)
    assert can(_person(role), A.TICKET_READ, canary).reason is Reason.NO_RULE
    lead = _person(Role.SOC_LEAD)
    assert can(lead, A.TICKET_READ, canary).reason is Reason.ALLOWED_TEST_ITEM
    assert can(lead, A.TICKET_WATCH, canary).reason is Reason.TEST_ITEM_READ_ONLY


@pytest.mark.parametrize("ticket_type", sorted(FIREWALL_TICKET_TYPES))
def test_platform_admin_still_reads_nothing(ticket_type: TicketType) -> None:
    """With the portal role, only what they raised or are named on (``employee``)."""
    admin = _person(Role.PLATFORM_ADMIN)
    assert can(admin, A.TICKET_READ, _ticket(ticket_type)).reason is Reason.NO_RULE
    assert not can(admin, A.TICKET_WATCH, _ticket(ticket_type))
    portal_admin = _person(Role.PLATFORM_ADMIN, Role.EMPLOYEE)
    assert can(portal_admin, A.TICKET_READ, _ticket(ticket_type)).reason is Reason.OUT_OF_SCOPE
    assert ticket_view(portal_admin, _ticket(ticket_type)) is None


def test_employee_gets_nothing_from_the_rule() -> None:
    employee = _person(Role.EMPLOYEE)
    for ticket_type in FIREWALL_TICKET_TYPES:
        assert ticket_view(employee, _ticket(ticket_type)) is None


def test_auditor_is_unchanged() -> None:
    """AN-010: a type read only by the rules that name it, none in the baseline, is the
    exception."""
    auditor = _person(Role.AUDITOR)
    for ticket_type in TicketType:
        if ticket_type in PER_TYPE_ONLY_TYPES:
            assert can(auditor, A.TICKET_READ, _ticket(ticket_type)).reason is Reason.NO_RULE
            continue
        assert can(auditor, A.TICKET_READ, _ticket(ticket_type))
        assert not can(auditor, A.TICKET_WATCH, _ticket(ticket_type))


@pytest.mark.parametrize("ticket_type", sorted(IDENTITY_TYPES))
@pytest.mark.parametrize("role", sorted(SOC_ROLES))
def test_identity_requests_keep_the_provenance_trail(role: Role, ticket_type: TicketType) -> None:
    """Behind an entity a ticket of their team references, the request is readable,
    internal only."""
    reader = _person(role)
    unrelated = _ticket(ticket_type)
    assert can(reader, A.TICKET_READ, unrelated).reason is Reason.OUT_OF_SCOPE
    assert not can(reader, A.TICKET_WATCH, unrelated)
    trail = (TicketScope(assignment_group_id="soc-l2"),)
    assert can(reader, A.TICKET_READ, _ticket(ticket_type, links=trail))
    confidential = _ticket(ticket_type, Classification.CONFIDENTIAL, links=trail)
    assert not can(reader, A.TICKET_READ, confidential)


def test_a_signal_linked_to_a_firewall_ticket_follows_the_ticket() -> None:
    signal = signal_resource("sig-1", Classification.INTERNAL, _ticket(TicketType.FIREWALL_CHANGE))
    assert can(_person(Role.ANALYST_L1), A.SIGNAL_READ, signal)
    on_identity = signal_resource("sig-2", Classification.INTERNAL, _ticket(TicketType.JOINER))
    assert not can(_person(Role.ANALYST_L1), A.SIGNAL_READ, on_identity)
