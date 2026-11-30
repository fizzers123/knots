import pytest

from vibesoar_contracts.enums import TicketType
from vibesoar_contracts.workflows import (
    WORKFLOW_BY_TYPE,
    WORKFLOWS,
    WorkflowDefinition,
    allowed_next_states,
    can_transition,
    is_closed_state,
)


def test_every_ticket_type_has_exactly_one_workflow() -> None:
    assert set(WORKFLOW_BY_TYPE) == set(TicketType)
    listed = [t for w in WORKFLOWS for t in w.ticket_types]
    assert len(listed) == len(set(listed))


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda w: w.id)
def test_every_state_is_reachable_from_the_initial_state(workflow: WorkflowDefinition) -> None:
    reached = {workflow.initial_state}
    frontier = [workflow.initial_state]
    while frontier:
        state = frontier.pop()
        for t in workflow.transitions:
            if t.from_state == state and t.to_state not in reached:
                reached.add(t.to_state)
                frontier.append(t.to_state)
    assert reached == set(workflow.states)


@pytest.mark.parametrize(
    ("ticket_type", "from_state", "to_state", "allowed"),
    [
        (TicketType.INCIDENT, "new", "in_progress", True),
        (TicketType.INCIDENT, "contained", "eradication", True),
        (TicketType.INCIDENT, "resolved", "in_progress", True),
        (TicketType.INCIDENT, "contained", "new", False),
        (TicketType.INCIDENT, "new", "resolved", False),
        (TicketType.FIREWALL_CHANGE, "open", "waiting_for_approval", True),
        (TicketType.FIREWALL_CHANGE, "waiting_for_approval", "rejected", True),
        (TicketType.FIREWALL_CHANGE, "open", "approved", False),
        (TicketType.ACCESS_REQUEST, "approved", "implemented", True),
        (TicketType.LEAVER, "rejected", "approved", False),
        (TicketType.VULNERABILITY, "open", "in_progress", True),
        (TicketType.VULNERABILITY, "open", "contained", False),
        (TicketType.INCIDENT, "unknown", "new", False),
        (TicketType.SECURITY_REPORT, "new", "triage", True),
        (TicketType.SECURITY_REPORT, "triage", "converted", True),
        (TicketType.SECURITY_REPORT, "converted", "triage", False),
        (TicketType.THREAT_ADVISORY, "assessing", "not_applicable", True),
        (TicketType.THREAT_ADVISORY, "open", "applicable", False),
        (TicketType.FINDING, "remediation", "risk_accepted", True),
        (TicketType.FINDING, "open", "verified", False),
        (TicketType.SECURITY_EXCEPTION, "active", "expired", True),
        (TicketType.SECURITY_EXCEPTION, "requested", "active", False),
        (TicketType.SECURITY_EXCEPTION, "expired", "active", False),
    ],
)
def test_can_transition(
    ticket_type: TicketType, from_state: str, to_state: str, allowed: bool
) -> None:
    assert can_transition(ticket_type, from_state, to_state) is allowed


def test_allowed_next_states_keep_workflow_order() -> None:
    assert allowed_next_states(TicketType.INCIDENT, "in_progress") == ["contained", "resolved"]
    assert allowed_next_states(TicketType.SERVICE_REQUEST, "open") == [
        "waiting_for_approval",
        "closed",
    ]


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda w: w.id)
def test_every_terminal_state_is_closed(workflow: WorkflowDefinition) -> None:
    sources = {t.from_state for t in workflow.transitions}
    terminal = set(workflow.states) - sources
    assert terminal <= set(workflow.closed_states)
    assert workflow.initial_state not in workflow.closed_states


@pytest.mark.parametrize(
    ("ticket_type", "state", "closed"),
    [
        (TicketType.INCIDENT, "resolved", True),
        (TicketType.INCIDENT, "contained", False),
        (TicketType.ACCESS_REQUEST, "closed", True),
        (TicketType.VULNERABILITY, "in_progress", False),
        (TicketType.SECURITY_REPORT, "converted", True),
        (TicketType.FINDING, "risk_accepted", False),
        (TicketType.SECURITY_EXCEPTION, "active", False),
        (TicketType.SECURITY_EXCEPTION, "revoked", True),
    ],
)
def test_is_closed_state(ticket_type: TicketType, state: str, closed: bool) -> None:
    assert is_closed_state(ticket_type, state) is closed
