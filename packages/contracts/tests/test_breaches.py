"""AN-010: the ``data_breach`` ticket type, its workflow (ADR 0028 PD1) and its models."""

from itertools import product

import pytest
from pydantic import ValidationError

from vibesoar_contracts.breaches import (
    EU_MEMBER_STATES,
    BreachAssessmentContent,
    BreachNoticeSent,
    Jurisdiction,
    breach_subject_id,
)
from vibesoar_contracts.compliance import DeadlineKind, DeadlineRule, Submission
from vibesoar_contracts.enums import TicketType
from vibesoar_contracts.ids import TICKET_PREFIX, ticket_type_for_id
from vibesoar_contracts.workflows import (
    BREACH,
    allowed_next_states,
    can_transition,
    is_closed_state,
    workflow_for,
)

PD1_TRANSITIONS = {
    ("new", "assessing"),
    ("assessing", "signed_off"),
    ("signed_off", "assessing"),
    ("signed_off", "notifying"),
    ("signed_off", "closed"),
    ("notifying", "closed"),
}


def test_sec_pdb_is_the_prefix_of_data_breach_only() -> None:
    assert TICKET_PREFIX[TicketType.DATA_BREACH] == "SEC-PDB"
    assert [t for t, prefix in TICKET_PREFIX.items() if prefix == "SEC-PDB"] == [
        TicketType.DATA_BREACH
    ]
    assert ticket_type_for_id("SEC-PDB-48301") is TicketType.DATA_BREACH


@pytest.mark.parametrize("ticket_type", [t for t in TicketType if t is not TicketType.DATA_BREACH])
def test_no_other_type_takes_a_sec_pdb_id(ticket_type: TicketType) -> None:
    assert ticket_type_for_id(f"{TICKET_PREFIX[ticket_type]}-48301") is ticket_type
    assert ticket_type_for_id("SEC-PDB-48301") is not ticket_type


def test_the_breach_workflow_has_the_states_of_pd1() -> None:
    assert workflow_for(TicketType.DATA_BREACH) is BREACH
    assert BREACH.states == ["new", "assessing", "signed_off", "notifying", "closed"]
    assert BREACH.initial_state == "new"
    assert BREACH.closed_states == ["closed"]
    assert is_closed_state(TicketType.DATA_BREACH, "closed")
    assert not is_closed_state(TicketType.DATA_BREACH, "notifying")


@pytest.mark.parametrize(("from_state", "to_state"), list(product(BREACH.states, BREACH.states)))
def test_exactly_the_transitions_of_pd1(from_state: str, to_state: str) -> None:
    expected = (from_state, to_state) in PD1_TRANSITIONS
    assert can_transition(TicketType.DATA_BREACH, from_state, to_state) is expected


def test_a_closed_breach_is_never_reopened() -> None:
    assert allowed_next_states(TicketType.DATA_BREACH, "closed") == []


def test_deadline_rules_are_statutory_by_default_and_say_so_only_when_not() -> None:
    offsets = [{"anchor": "discovered", "amount": 72, "unit": "hours"}]
    rule = DeadlineRule.model_validate({"id": "initial", "name": "Initial", "offsets": offsets})
    assert rule.kind is DeadlineKind.STATUTORY
    assert "kind" not in rule.model_dump(mode="json")
    target = rule.model_copy(update={"kind": DeadlineKind.TARGET})
    assert target.model_dump(mode="json")["kind"] == "target"


def test_a_submission_without_a_delay_reason_serialises_as_before() -> None:
    submission = Submission.model_validate(
        {
            "id": "0b7e4d1a-5c2f-4e8a-b9d3-1f2e3d4c5b6a",
            "ruleId": "initial",
            "submittedAt": "2026-10-27T09:30:00Z",
            "submittedBy": "rkeller",
            "authorityReference": "FINMA-2026-10-0042",
        }
    )
    assert "delayReason" not in submission.model_dump(mode="json")


def test_the_eu_member_states_are_the_27() -> None:
    assert len(EU_MEMBER_STATES) == 27
    assert Jurisdiction.CH not in EU_MEMBER_STATES
    assert Jurisdiction.LU in EU_MEMBER_STATES


def test_a_notice_never_carries_recipients() -> None:
    with pytest.raises(ValidationError):
        BreachNoticeSent.model_validate(
            {
                "channel": "email",
                "recipientCount": 2,
                "sentAt": "2026-10-27T09:30:00Z",
                "mailingReference": "MAIL-1",
                "recipients": ["a@privatbank.example"],
            }
        )


def test_an_assessment_needs_a_rationale() -> None:
    with pytest.raises(ValidationError):
        BreachAssessmentContent.model_validate({"rationaleMd": ""})


def test_the_sign_off_subject_names_the_breach_and_its_revision() -> None:
    assert breach_subject_id("SEC-PDB-48301", 2) == "SEC-PDB-48301:2"
    with pytest.raises(ValueError, match="data_breach"):
        breach_subject_id("SEC-INC-48213", 2)
    with pytest.raises(ValueError, match="revisions"):
        breach_subject_id("SEC-PDB-48301", 0)
