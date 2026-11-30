"""Ticket workflows as data. Change states and transitions here, not in code."""

from itertools import pairwise

from pydantic import Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import TicketType
from vibesoar_contracts.ids import Slug


class Transition(ContractModel):
    from_state: Slug
    to_state: Slug


class WorkflowDefinition(ContractModel):
    id: Slug
    ticket_types: list[TicketType] = Field(min_length=1)
    initial_state: Slug
    states: list[Slug] = Field(min_length=2)
    transitions: list[Transition] = Field(min_length=1)
    closed_states: list[Slug] = Field(
        default_factory=list,
        description="States in which the work is done. ``status=closed`` lists tickets in "
        "these states, and ``closedAt`` is set while a ticket is in one of them.",
    )

    @model_validator(mode="after")
    def _states_are_consistent(self) -> "WorkflowDefinition":
        known = set(self.states)
        if self.initial_state not in known:
            msg = f"initial state {self.initial_state!r} is not a state"
            raise ValueError(msg)
        if not set(self.closed_states) <= known:
            msg = "closed states must be states"
            raise ValueError(msg)
        if self.initial_state in self.closed_states:
            msg = "the initial state cannot be a closed state"
            raise ValueError(msg)
        for t in self.transitions:
            if t.from_state not in known or t.to_state not in known:
                msg = f"transition {t.from_state}->{t.to_state} uses an unknown state"
                raise ValueError(msg)
        return self


def _chain(*states: str) -> list[Transition]:
    return [Transition(from_state=a, to_state=b) for a, b in pairwise(states)]


INCIDENT = WorkflowDefinition(
    id="incident",
    ticket_types=[TicketType.INCIDENT],
    initial_state="new",
    states=["new", "in_progress", "contained", "eradication", "recovery", "resolved"],
    transitions=[
        *_chain("new", "in_progress", "contained", "eradication", "recovery", "resolved"),
        Transition(from_state="in_progress", to_state="resolved"),
        Transition(from_state="resolved", to_state="in_progress"),
    ],
    closed_states=["resolved"],
)

REQUEST = WorkflowDefinition(
    id="request",
    ticket_types=[
        TicketType.FIREWALL_CHANGE,
        TicketType.FIREWALL_REQUEST,
        TicketType.RULE_RECERTIFICATION,
        TicketType.ACCESS_REQUEST,
        TicketType.JOINER,
        TicketType.MOVER,
        TicketType.LEAVER,
        TicketType.ACCESS_REVIEW,
        TicketType.SERVICE_REQUEST,
    ],
    initial_state="open",
    states=["open", "waiting_for_approval", "approved", "rejected", "implemented", "closed"],
    transitions=[
        *_chain("open", "waiting_for_approval", "approved", "implemented", "closed"),
        Transition(from_state="waiting_for_approval", to_state="rejected"),
        Transition(from_state="rejected", to_state="closed"),
        Transition(from_state="open", to_state="closed"),
    ],
    closed_states=["rejected", "closed"],
)

TASK = WorkflowDefinition(
    id="task",
    ticket_types=[TicketType.THREAT_HUNT, TicketType.PROBLEM, TicketType.VULNERABILITY],
    initial_state="open",
    states=["open", "in_progress", "resolved", "closed"],
    transitions=[
        *_chain("open", "in_progress", "resolved", "closed"),
        Transition(from_state="resolved", to_state="in_progress"),
    ],
    closed_states=["resolved", "closed"],
)

SECURITY_REPORT = WorkflowDefinition(
    id="security_report",
    ticket_types=[TicketType.SECURITY_REPORT],
    initial_state="new",
    states=["new", "triage", "converted", "closed"],
    transitions=[
        *_chain("new", "triage", "converted"),
        Transition(from_state="triage", to_state="closed"),
        Transition(from_state="new", to_state="closed"),
    ],
    closed_states=["converted", "closed"],
)
"""A report by an employee. Triage converts it into a case or closes it with a reason."""

THREAT_ADVISORY = WorkflowDefinition(
    id="threat_advisory",
    ticket_types=[TicketType.THREAT_ADVISORY],
    initial_state="open",
    states=["open", "assessing", "applicable", "not_applicable", "closed"],
    transitions=[
        *_chain("open", "assessing", "applicable", "closed"),
        Transition(from_state="assessing", to_state="not_applicable"),
        Transition(from_state="not_applicable", to_state="assessing"),
        Transition(from_state="not_applicable", to_state="closed"),
    ],
    closed_states=["not_applicable", "closed"],
)
"""Threat intelligence from outside. ``applicable`` leads to hunts and vulnerabilities."""

FINDING = WorkflowDefinition(
    id="finding",
    ticket_types=[TicketType.FINDING],
    initial_state="open",
    states=["open", "remediation", "risk_accepted", "verified", "closed"],
    transitions=[
        *_chain("open", "remediation", "verified", "closed"),
        Transition(from_state="open", to_state="risk_accepted"),
        Transition(from_state="remediation", to_state="risk_accepted"),
        Transition(from_state="risk_accepted", to_state="remediation"),
        Transition(from_state="risk_accepted", to_state="closed"),
    ],
    closed_states=["verified", "closed"],
)
"""An audit, penetration test or regulator finding with a remediation due date."""

SECURITY_EXCEPTION = WorkflowDefinition(
    id="security_exception",
    ticket_types=[TicketType.SECURITY_EXCEPTION],
    initial_state="requested",
    states=["requested", "assessing", "approved", "rejected", "active", "expired", "revoked"],
    transitions=[
        *_chain("requested", "assessing", "approved", "active", "expired"),
        Transition(from_state="assessing", to_state="rejected"),
        Transition(from_state="approved", to_state="revoked"),
        Transition(from_state="active", to_state="revoked"),
        Transition(from_state="approved", to_state="expired"),
    ],
    closed_states=["rejected", "expired", "revoked"],
)
"""A time-limited risk acceptance. It is approved or rejected through a four-eyes
decision while ``assessing``. An approved or active exception expires on its due date,
also when it was never activated."""

BREACH = WorkflowDefinition(
    id="breach",
    ticket_types=[TicketType.DATA_BREACH],
    initial_state="new",
    states=["new", "assessing", "signed_off", "notifying", "closed"],
    transitions=[
        *_chain("new", "assessing", "signed_off", "notifying", "closed"),
        Transition(from_state="signed_off", to_state="assessing"),
        Transition(from_state="signed_off", to_state="closed"),
    ],
    closed_states=["closed"],
)
"""A personal-data breach (ADR 0028 PD1). The conditions are code (``vibesoar_api.breaches``):
``new`` to ``assessing`` needs an assignee; ``assessing`` to ``signed_off`` a complete
assessment with the DPO's sign-off; ``signed_off`` back to ``assessing`` when the facts
changed (the sign-off lapses and stays in history); ``signed_off`` to ``notifying`` when at
least one obligation applies, to ``closed`` when none does and the documentation is
complete; ``notifying`` to ``closed`` when every applicable deadline is met or has a
recorded reason for the delay, every notice is recorded as sent or dispensed, and the
documentation is complete. A closed breach is never reopened: it stays in the register."""

INSIDER_CASE = WorkflowDefinition(
    id="insider_case",
    ticket_types=[TicketType.INSIDER_CASE],
    initial_state="open",
    states=["open", "investigating", "referred", "closed"],
    transitions=[
        *_chain("open", "investigating", "referred", "closed"),
        Transition(from_state="investigating", to_state="closed"),
    ],
    closed_states=["closed"],
)
"""An insider risk case (ADR 0029 IR1). The conditions are code (``vibesoar_api.insider_cases``,
AN-022): ``open`` to ``investigating`` needs an assignee of the owning team (and Legal's
approval first for a whistleblowing trigger); ``investigating`` to ``referred`` an outcome
``referred_hr`` or ``referred_legal`` with its reference; ``investigating`` to ``closed``
the outcome ``no_finding`` with a rationale; ``referred`` to ``closed`` the receiving
function's outcome recorded (reference and date, never its content). A closed case is
never reopened: a new suspicion is a new case with its own trigger."""

WORKFLOWS: tuple[WorkflowDefinition, ...] = (
    INCIDENT,
    REQUEST,
    TASK,
    SECURITY_REPORT,
    THREAT_ADVISORY,
    FINDING,
    SECURITY_EXCEPTION,
    BREACH,
    INSIDER_CASE,
)
WORKFLOW_BY_TYPE: dict[TicketType, WorkflowDefinition] = {
    ticket_type: workflow for workflow in WORKFLOWS for ticket_type in workflow.ticket_types
}


def workflow_for(ticket_type: TicketType) -> WorkflowDefinition:
    return WORKFLOW_BY_TYPE[ticket_type]


def allowed_next_states(ticket_type: TicketType, from_state: str) -> list[str]:
    """States reachable in one step, in workflow order. Empty for unknown states."""
    workflow = workflow_for(ticket_type)
    targets = {t.to_state for t in workflow.transitions if t.from_state == from_state}
    return [s for s in workflow.states if s in targets]


def can_transition(ticket_type: TicketType, from_state: str, to_state: str) -> bool:
    return to_state in allowed_next_states(ticket_type, from_state)


def is_closed_state(ticket_type: TicketType, state: str) -> bool:
    """True if the work is done in ``state`` (``status=closed``, ``closedAt`` set)."""
    return state in workflow_for(ticket_type).closed_states
