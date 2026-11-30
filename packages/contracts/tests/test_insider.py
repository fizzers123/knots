"""AN-020: the ``insider_case`` ticket type, its workflow (ADR 0029 IR1), the stub (IR3), the
trigger (IR2), the reveal (IR5) and legal holds (IR7)."""

import json
from itertools import product

import pytest
from pydantic import ValidationError

from vibesoar_contracts.enums import ApprovalSubjectType, Role, TicketType
from vibesoar_contracts.fixtures_insider import (
    CASE,
    REVEAL,
    START_APPROVED,
    START_PENDING,
    STUB,
    TRIGGER,
)
from vibesoar_contracts.ids import TICKET_PREFIX, ticket_type_for_id
from vibesoar_contracts.insider import (
    InsiderCase,
    InsiderTrigger,
    InsiderTriggerKind,
    RevealRequest,
    StartApproval,
    StartApprovalDecision,
    TicketStub,
)
from vibesoar_contracts.roles import RoleConflictRule
from vibesoar_contracts.routes import ROUTES
from vibesoar_contracts.tickets import INSIDER_CASE_TITLE, Ticket
from vibesoar_contracts.workflows import INSIDER_CASE, can_transition, workflow_for

IR1_TRANSITIONS = {
    ("open", "investigating"),
    ("investigating", "referred"),
    ("investigating", "closed"),
    ("referred", "closed"),
}
CASE_CONTENT_ROUTES = (
    "startInsiderCaseInvestigation",
    "listInsiderCaseActivity",
    "addInsiderCaseComment",
    "getInsiderCaseEvidence",
)
"""AN-022, stop point 3 option B: the case's own workflow, activity and evidence."""
LEGAL_START_APPROVAL_ROUTES = ("requestInsiderStartApproval", "decideInsiderStartApproval")
"""AN-044: Legal's approval before a whistleblowing case leaves open."""
RAISE_CLASSIFICATION_ROUTE = "raiseInsiderCaseClassification"
"""AN-054: a person who works the case raises its classification (never lowers it)."""
CASE_FILE_DOWNLOAD_ROUTE = "downloadInsiderCaseFile"
"""AN-061: a holder of a running reveal downloads a case file (a sensitive read)."""
TICKET = {
    "id": "SEC-ITP-48401",
    "type": "insider_case",
    "title": INSIDER_CASE_TITLE,
    "state": "open",
    "priority": "high",
    "classification": "confidential",
    "assignmentGroupId": "insider-risk",
    "createdAt": "2026-10-28T09:00:00Z",
}


def test_sec_itp_is_the_prefix_of_insider_case_only() -> None:
    assert TICKET_PREFIX[TicketType.INSIDER_CASE] == "SEC-ITP"
    assert [t for t, p in TICKET_PREFIX.items() if p == "SEC-ITP"] == [TicketType.INSIDER_CASE]
    assert ticket_type_for_id("SEC-ITP-48401") is TicketType.INSIDER_CASE


@pytest.mark.parametrize("ticket_type", [t for t in TicketType if t is not TicketType.INSIDER_CASE])
def test_no_other_type_takes_a_sec_itp_id(ticket_type: TicketType) -> None:
    with pytest.raises(ValidationError):
        Ticket.model_validate({**TICKET, "type": ticket_type.value})
    with pytest.raises(ValidationError):
        Ticket.model_validate({**TICKET, "id": f"{TICKET_PREFIX[ticket_type]}-48401"})


def test_the_workflow_has_the_states_of_ir1() -> None:
    assert workflow_for(TicketType.INSIDER_CASE) is INSIDER_CASE
    assert INSIDER_CASE.states == ["open", "investigating", "referred", "closed"]
    assert INSIDER_CASE.closed_states == ["closed"]


@pytest.mark.parametrize(("a", "b"), list(product(INSIDER_CASE.states, INSIDER_CASE.states)))
def test_exactly_the_transitions_of_ir1(a: str, b: str) -> None:
    assert can_transition(TicketType.INSIDER_CASE, a, b) is ((a, b) in IR1_TRANSITIONS)


def test_a_case_is_never_a_child_always_confidential_and_has_the_fixed_title() -> None:
    assert Ticket.model_validate(TICKET).title == "Insider risk case"
    for change in (
        {"parentId": "SEC-INC-48198"},
        {"classification": "internal"},
        {"title": "Client list copied by Demo Employee C"},
    ):
        with pytest.raises(ValidationError):
            Ticket.model_validate({**TICKET, **change})


def test_the_stub_carries_nothing_about_the_case() -> None:
    stub = TicketStub.model_validate(STUB)
    assert set(stub.model_dump(mode="json")) == {
        "id",
        "type",
        "state",
        "assignmentGroupId",
        "createdAt",
        "reviewAt",
        "title",
    }
    assert stub.title == INSIDER_CASE_TITLE
    for extra in ("priority", "trigger", "pseudonym", "descriptionMd", "subjectEntityId"):
        with pytest.raises(ValidationError):
            TicketStub.model_validate({**STUB, extra: "x"})


def test_a_case_answer_never_carries_the_subject() -> None:
    dumped = json.dumps(InsiderCase.model_validate(CASE).model_dump(mode="json"))
    assert "u10227" not in dumped
    assert "Subject A" in dumped


def test_there_is_no_ueba_trigger_and_a_ticket_trigger_is_an_incident() -> None:
    assert not any("ueba" in kind.value for kind in InsiderTriggerKind)
    for reference in ("SEC-PDB-48301", "SEC-ITP-48401", "FW-REQ-31402", "UEBA-u10227"):
        with pytest.raises(ValidationError):
            InsiderTrigger.model_validate({**TRIGGER, "reference": reference})


def test_a_reveal_never_has_the_requester_or_a_reader_among_its_approvers() -> None:
    assert RevealRequest.model_validate(REVEAL).approved_by == ["hbaer", "ylang"]
    for approvers in (["pfrei", "ylang"], ["hbaer", "hbaer"], ["irt2", "ylang"]):
        with pytest.raises(ValidationError):
            RevealRequest.model_validate({**REVEAL, "readers": ["irt2"], "approvedBy": approvers})


def test_the_new_values() -> None:
    assert {Role.HR_CASE_OFFICER, Role.LEGAL_COUNSEL} <= set(Role)
    assert RoleConflictRule.CASE_ROLE_ALONE.value == "case_role_alone"
    assert {
        ApprovalSubjectType.INSIDER_REVEAL,
        ApprovalSubjectType.INSIDER_COLLECTION,
        ApprovalSubjectType.INSIDER_EXTENSION,
        ApprovalSubjectType.LEGAL_HOLD_RELEASE,
        ApprovalSubjectType.INSIDER_START,
    } <= set(ApprovalSubjectType)


def test_a_start_approval_is_never_decided_by_its_requester_and_carries_a_note() -> None:
    approved = StartApproval.model_validate(START_APPROVED)
    assert (approved.decided_by, approved.note is not None) == ("ylang", True)
    for broken in (
        {**START_APPROVED, "decidedBy": "pfrei"},
        {**START_APPROVED, "note": None},
        {**START_PENDING, "note": "An open request carries no note."},
    ):
        with pytest.raises(ValidationError):
            StartApproval.model_validate(broken)
    with pytest.raises(ValidationError):
        StartApprovalDecision.model_validate({"decision": "approve", "note": ""})


def test_the_routes_of_an022_and_an024() -> None:
    by_tag: dict[str, set[str]] = {}
    for route in ROUTES:
        by_tag.setdefault(route.tag, set()).add(route.operation_id)
    assert by_tag["insider_cases"] == {
        "openInsiderCase",
        "getInsiderCase",
        "getInsiderCaseStub",
        "referInsiderCase",
        "closeInsiderCase",
        "requestInsiderExtension",
        "extendInsiderCase",
        "requestSubjectReveal",
        "decideSubjectReveal",
        "getCaseSubject",
        "requestCollection",
        "decideCollection",
        *CASE_CONTENT_ROUTES,
        *LEGAL_START_APPROVAL_ROUTES,
        RAISE_CLASSIFICATION_ROUTE,
        CASE_FILE_DOWNLOAD_ROUTE,
    }
    assert by_tag["legal_holds"] == {
        "orderLegalHold",
        "listLegalHolds",
        "addLegalHoldTask",
        "confirmLegalHoldTask",
        "requestLegalHoldRelease",
        "decideLegalHoldRelease",
    }
