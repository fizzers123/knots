"""AN-021 (ADR 0029 IR2, IR5, IR6): the floors of one case with the ``insider`` version in
force, and the retention sweep's seam.

``opening_floors`` adds IRG1, IRG4, IRG5 (``testing``), IRG7 and IRG8 to AN-020's
``may_open_case`` (IRG2, IRG5's readability), which it does not repeat: the last tests run
both under the demo's insider ``rbac`` version, as AN-022 will. ``retention_plan`` waits,
and deletes nothing, while no version is loaded.
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_contracts.insider import InsiderOutcomeKind, InsiderTriggerKind
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.config.insider import floors
from vibesoar_policy.config.insider.active import active_insider, use_insider
from vibesoar_policy.config.insider.compiler import (
    baseline_documents,
    compile_baseline,
    compile_insider,
)
from vibesoar_policy.config.insider.floors import (
    POLICY_FLOORS,
    ClosedCase,
    Floor,
    FloorReason,
    FloorRefusal,
    OpeningFacts,
)
from vibesoar_policy.insider import may_open_case
from vibesoar_policy.model import Actor, InsiderCaseFacts, Reason, Resource, ResourceKind

V1 = compile_baseline()
NOW = datetime(2026, 11, 17, 9, 0, tzinfo=UTC)
SUBJECT = "user:subject-a"
F, FR = Floor, FloorReason
DEMO_RBAC = Path(__file__).resolve().parents[3] / "config" / "rbac" / "next"


def opening(
    *,
    trigger_kind: str = "dlp_incident",
    trigger_reference: str = "SEC-INC-48198",
    legal_entity_id: str | None = "example-privatbank-ag",
    trigger_entity_ids: frozenset[str] = frozenset({SUBJECT, "user:someone-else"}),
    trigger_from_ueba: bool = False,
    trigger_testing: bool = False,
    case_testing: bool = False,
    subject_count: int = 1,
) -> OpeningFacts:
    return OpeningFacts(
        trigger_kind=trigger_kind,
        trigger_reference=trigger_reference,
        legal_entity_id=legal_entity_id,
        subject_entity_id=SUBJECT,
        trigger_entity_ids=trigger_entity_ids,
        trigger_from_ueba=trigger_from_ueba,
        trigger_testing=trigger_testing,
        case_testing=case_testing,
        subject_count=subject_count,
    )


def test_the_demo_trigger_opens() -> None:
    assert floors.opening_floors(V1, opening()) == ()


@pytest.mark.parametrize("kind", [k.value for k in InsiderTriggerKind])
def test_every_kind_of_ir2_opens_in_version_one(kind: str) -> None:
    ticket = kind in {"dlp_incident", "security_incident"}
    facts = opening(trigger_kind=kind, trigger_reference="SEC-INC-48198" if ticket else "REF-1")
    assert floors.opening_floors(V1, facts) == ()


@pytest.mark.parametrize(
    "facts",
    [
        pytest.param(opening(trigger_kind="ueba_score"), id="ueba-kind"),
        pytest.param(
            opening(trigger_kind="hr_referral", trigger_reference="UEBA-USER-RISK-87"),
            id="ueba-reference",
        ),
        pytest.param(
            opening(trigger_kind="legal_request", trigger_reference="risk score 91 (external UBA)"),
            id="external-uba-score",
        ),
        pytest.param(opening(trigger_from_ueba=True), id="incident-opened-from-ueba"),
    ],
)
def test_irg1_a_ueba_trigger_is_refused(facts: OpeningFacts) -> None:
    assert floors.opening_floors(V1, facts) == (FloorRefusal(F.IRG1, FR.TRIGGER_UEBA_NOT_ALLOWED),)


def test_irg1_a_kind_the_version_does_not_enable_is_refused() -> None:
    text = baseline_documents()["guardrails"].decode()
    off = compile_insider(
        {"guardrails": text.replace("  hr_referral: { enabled: true }\n", "", 1).encode()}
    )
    facts = opening(trigger_kind="hr_referral", trigger_reference="HR-REF-1")
    assert floors.opening_floors(off, facts) == (FloorRefusal(F.IRG1, FR.TRIGGER_KIND_NOT_ENABLED),)
    assert floors.opening_floors(V1, opening(trigger_kind="gut_feeling")) == (
        FloorRefusal(F.IRG1, FR.TRIGGER_KIND_NOT_ENABLED),
    )


def test_irg4_the_subject_is_in_a_ticket_trigger() -> None:
    """HR, whistleblowing and Legal references vouch for the subject instead."""
    outside = opening(trigger_entity_ids=frozenset({"user:someone-else"}))
    assert floors.opening_floors(V1, outside) == (FloorRefusal(F.IRG4, FR.SUBJECT_NOT_IN_TRIGGER),)
    hr = opening(
        trigger_kind="hr_referral", trigger_reference="HR-REF-1", trigger_entity_ids=frozenset()
    )
    assert floors.opening_floors(V1, hr) == ()


def test_irg5_a_testing_trigger_opens_only_a_testing_case() -> None:
    assert floors.opening_floors(V1, opening(trigger_testing=True)) == (
        FloorRefusal(F.IRG5, FR.TRIGGER_TESTING_MISMATCH),
    )
    assert floors.opening_floors(V1, opening(trigger_testing=True, case_testing=True)) == ()


def test_irg7_one_subject_per_case() -> None:
    assert floors.opening_floors(V1, opening(subject_count=2)) == (
        FloorRefusal(F.IRG7, FR.ONE_SUBJECT_PER_CASE),
    )


@pytest.mark.parametrize("entity", [None, "contractor-gmbh"])
def test_irg8_a_subject_of_an_entity_not_covered_is_refused(entity: str | None) -> None:
    assert floors.opening_floors(V1, opening(legal_entity_id=entity)) == (
        FloorRefusal(F.IRG8, FR.LEGAL_ENTITY_NOT_COVERED),
    )


def test_irg8_an_lu_subject_is_accepted_under_the_swiss_rules() -> None:
    assert floors.opening_floors(V1, opening(legal_entity_id="eu-subsidiary")) == ()


def test_every_refusal_is_listed_and_carries_no_value() -> None:
    found = floors.opening_floors(
        V1,
        opening(
            trigger_kind="ueba_score",
            legal_entity_id=None,
            trigger_entity_ids=frozenset(),
            subject_count=3,
        ),
    )
    assert floors.floor_codes(found) == [
        "trigger_ueba_not_allowed",
        "one_subject_per_case",
        "legal_entity_not_covered",
    ]
    assert SUBJECT not in repr(found)


def test_a_collection_within_ninety_days_back_is_allowed() -> None:
    assert (
        floors.collection_floors(V1, window_start=NOW - timedelta(days=90), window_end=NOW, now=NOW)
        == ()
    )


def test_irg6_a_collection_beyond_the_window_is_refused() -> None:
    found = floors.collection_floors(
        V1,
        window_start=NOW - timedelta(days=90, seconds=1),
        window_end=NOW - timedelta(days=1),
        now=NOW,
    )
    assert found == (FloorRefusal(F.IRG6, FR.COLLECTION_WINDOW_TOO_LONG),)


def test_irg3_a_window_into_the_future_is_a_watch() -> None:
    found = floors.collection_floors(
        V1, window_start=NOW - timedelta(days=1), window_end=NOW + timedelta(minutes=1), now=NOW
    )
    assert found == (FloorRefusal(F.IRG3, FR.WATCHLIST_NOT_ALLOWED),)


def test_the_reveal_floors() -> None:
    assert floors.reveal_floors(V1, duration_days=30, reader_count=4) == ()
    assert floors.reveal_floors(V1, duration_days=31, reader_count=5) == (
        FloorRefusal(F.IR5, FR.REVEAL_TOO_LONG),
        FloorRefusal(F.IR5, FR.TOO_MANY_READERS),
    )
    assert floors.reveal_days(V1) == 14
    assert floors.reveal_days(V1, 7) == 7


def test_the_review_date_and_extensions() -> None:
    review = floors.review_at(V1, NOW)
    assert review == NOW + timedelta(days=30)
    assert floors.extension_floors(V1, opened_at=NOW, current_review_at=review, days=30) == ()
    assert floors.extension_floors(V1, opened_at=NOW, current_review_at=review, days=31) == (
        FloorRefusal(F.IR6, FR.EXTENSION_TOO_LONG),
    )
    late = NOW + timedelta(days=350)
    assert floors.extension_floors(V1, opened_at=NOW, current_review_at=late, days=16) == (
        FloorRefusal(F.IR6, FR.CASE_TOO_LONG),
    )
    assert floors.extension_floors(V1, opened_at=NOW, current_review_at=late, days=15) == ()


CLOSED = datetime(2026, 10, 1, 10, 0, tzinfo=UTC)
"""When the case closed, for deletion (IR6) and the sweep's seam."""


def test_retention_per_outcome() -> None:
    due = floors.retention_due
    assert due(V1, InsiderOutcomeKind.NO_FINDING, CLOSED) == CLOSED + timedelta(days=30)
    assert due(V1, InsiderOutcomeKind.REFERRED_HR, CLOSED) == CLOSED.replace(year=2028)
    assert due(V1, InsiderOutcomeKind.REFERRED_LEGAL, CLOSED) is None
    released = CLOSED + timedelta(days=100)
    assert due(V1, InsiderOutcomeKind.REFERRED_LEGAL, CLOSED, hold_released_at=released) == released
    assert due(
        V1, InsiderOutcomeKind.NO_FINDING, CLOSED, hold_released_at=released
    ) == released + timedelta(days=30)
    leap = datetime(2028, 2, 29, 12, 0, tzinfo=UTC)
    assert due(V1, InsiderOutcomeKind.REFERRED_HR, leap) == datetime(2030, 3, 1, 12, 0, tzinfo=UTC)


def test_the_sweep_waits_without_a_loaded_version() -> None:
    """IR8: "the retention sweep waits (it never deletes on an unknown configuration)"."""
    cases = [ClosedCase("SEC-ITP-48401", InsiderOutcomeKind.NO_FINDING, CLOSED)]
    assert active_insider() is None
    plan = floors.retention_plan(active_insider(), cases, NOW)
    assert (plan.waiting, plan.due, plan.held) == (True, (), ())
    with use_insider(V1):
        plan = floors.retention_plan(active_insider(), cases, NOW)
    assert (plan.waiting, plan.due) == (False, ("SEC-ITP-48401",))


def test_the_sweep_skips_a_held_case_and_one_not_yet_due() -> None:
    cases = [
        ClosedCase("SEC-ITP-48401", InsiderOutcomeKind.NO_FINDING, CLOSED),
        ClosedCase("SEC-ITP-48402", InsiderOutcomeKind.NO_FINDING, CLOSED, held=True),
        ClosedCase("SEC-ITP-48403", InsiderOutcomeKind.NO_FINDING, NOW - timedelta(days=29)),
        ClosedCase("SEC-ITP-48404", InsiderOutcomeKind.REFERRED_LEGAL, CLOSED, held=True),
        ClosedCase("SEC-ITP-48405", InsiderOutcomeKind.REFERRED_HR, CLOSED),
    ]
    plan = floors.retention_plan(V1, cases, NOW)
    assert (plan.waiting, plan.due, plan.held) == (False, ("SEC-ITP-48401",), ("SEC-ITP-48402",))


def test_irg2_and_irg5s_readability_are_may_open_cases() -> None:
    """AN-020's floors: ``may_open_case`` first, these second. A UEBA reference the
    policy allows is still refused by the version's floors."""
    assert POLICY_FLOORS == {Reason.TRIGGER_NOT_BY_PERSON: F.IRG2, Reason.OUT_OF_SCOPE: F.IRG5}
    rbac = compile_rbac({p.stem: p.read_bytes() for p in sorted(DEMO_RBAC.glob("*.yaml"))})
    investigator = Actor(
        "pfrei",
        frozenset({Role.ANALYST_L2}),
        frozenset({"insider-risk"}),
        Classification.CID,
        frozenset(),
    )
    case = Resource(
        kind=ResourceKind.TICKET,
        id="SEC-ITP-48401",
        ticket_type=TicketType.INSIDER_CASE,
        state="open",
        classification=Classification.CONFIDENTIAL,
        assignment_group_id="insider-risk",
        requester_id="pfrei",
        creator_id="pfrei",
        insider=InsiderCaseFacts(),
    )
    trigger = Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-48198",
        ticket_type=TicketType.INCIDENT,
        state="contained",
        classification=Classification.CID,
        assignment_group_id="insider-risk",
    )
    dlp = InsiderTriggerKind.DLP_INCIDENT
    with use_policy(rbac.policy), use_attributes(rbac.attributes):
        assert may_open_case(investigator, case, trigger_kind=dlp, trigger=trigger)
        automatic = may_open_case(
            investigator, case, trigger_kind=dlp, trigger=trigger, by_person=False
        )
        assert POLICY_FLOORS[automatic.reason] is F.IRG2
        unreadable = replace(trigger, assignment_group_id="soc-l2")
        hidden = may_open_case(investigator, case, trigger_kind=dlp, trigger=unreadable)
        assert POLICY_FLOORS[hidden.reason] is F.IRG5
    assert floors.opening_floors(V1, opening(trigger_reference="UEBA-7")) == (
        FloorRefusal(F.IRG1, FR.TRIGGER_UEBA_NOT_ALLOWED),
    )
