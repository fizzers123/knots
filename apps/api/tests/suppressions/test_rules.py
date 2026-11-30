"""FT-030 step 2b: the route-level rules of the suppressions, without a database.

One refusing test per route-level refusal, each with its status and reason code; four-eyes
(the creator is refused, an incident responder is refused the peer step, the SOC lead step
is required where the guardrails say so); a revision takes effect only at its last
required approval; Q3 (only a SOC lead other than the creator resumes or ends, and resuming
needs the guardrails in force and an unexpired suppression).
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_api.suppressions import rules
from vibesoar_api.suppressions.rules import DecisionFacts, Waiting
from vibesoar_contracts.enums import Role
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    SuppressionApprovalStep,
    SuppressionDetectionKey,
    SuppressionRefusalReason,
    SuppressionReviewDecision,
    SuppressionScope,
    SuppressionState,
)
from vibesoar_policy.config.detection.compiler import compile_baseline
from vibesoar_policy.suppressions import Approver, approval_steps

R = SuppressionRefusalReason
Step = SuppressionApprovalStep
NOW = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
GUARDRAILS = compile_baseline().guardrails
SCOPE = SuppressionScope(
    source_id="fortianalyzer",
    kinds=[SignalKind.ALERT],
    severities=[SignalSeverity.MEDIUM],
    detection=SuppressionDetectionKey(category="network-anomaly", title_prefix="tcp_port_scan"),
    entities=["ip:198.51.100.110", "device:prt-zh-01"],
)
SCOPE_SHA = "a" * 64
PREVIEW_SHA = "b" * 64
RKELLER = Approver("rkeller", frozenset({Role.ANALYST_L2}))
FACTS = DecisionFacts(
    waiting=Waiting(1, renewal=False),
    revision=1,
    step=Step.PEER,
    scope_sha256=SCOPE_SHA,
    preview_sha256=PREVIEW_SHA,
    expected_scope_sha256=SCOPE_SHA,
    expected_preview_sha256=PREVIEW_SHA,
    required=(Step.PEER,),
    done={},
    creator_id="avogel",
    requester_id="avogel",
    approver=RKELLER,
    may_approve=True,
    in_detection_team=True,
    in_owner_team=False,
    scope=SCOPE,
)
KZIMMERMANN = Approver("kzimmermann", frozenset({Role.SOC_LEAD}))
LEAD_STEP = replace(
    FACTS,
    step=Step.SOC_LEAD,
    required=(Step.PEER, Step.SOC_LEAD),
    done={"rkeller": Step.PEER},
    approver=KZIMMERMANN,
    in_detection_team=False,
    in_owner_team=True,
)
"""K. Zimmermann's only team is ``soc-leads`` (capability ``orchestration``): the
``detection`` owner team (ADR 0025 Q1), not a detection or UEBA team."""


def refusal(found: rules.Refusal | None) -> tuple[int, str] | None:
    return None if found is None else (found.status, found.reason.value)


def test_the_peer_may_decide_the_printer_request() -> None:
    assert rules.decision_refusal(FACTS, GUARDRAILS) is None


def test_without_guardrails_nothing_is_decided() -> None:
    assert refusal(rules.decision_refusal(FACTS, None)) == (422, "guardrails_unavailable")


def test_nothing_waits_on_an_active_suppression() -> None:
    facts = replace(FACTS, waiting=rules.waiting(SuppressionState.ACTIVE, 1, None))
    assert refusal(rules.decision_refusal(facts, GUARDRAILS)) == (409, "state_not_allowed")


@pytest.mark.parametrize(
    "facts",
    [
        replace(FACTS, revision=2),
        replace(FACTS, scope_sha256="c" * 64),
        replace(FACTS, preview_sha256="c" * 64),
    ],
    ids=["revision", "scope", "preview"],
)
def test_a_decision_is_bound_to_the_revision_and_its_hashes(facts: DecisionFacts) -> None:
    assert refusal(rules.decision_refusal(facts, GUARDRAILS)) == (409, "binding_mismatch")


def test_a_step_the_revision_does_not_need_is_refused() -> None:
    facts = replace(FACTS, step=Step.SOC_LEAD)
    assert refusal(rules.decision_refusal(facts, GUARDRAILS)) == (409, "state_not_allowed")


def test_a_step_filled_already_is_refused() -> None:
    facts = replace(FACTS, required=(Step.PEER, Step.SOC_LEAD), done={"lfischer": Step.PEER})
    assert refusal(rules.decision_refusal(facts, GUARDRAILS)) == (409, "state_not_allowed")


def test_four_eyes_the_creator_is_refused_as_approver() -> None:
    lead = Approver("avogel", frozenset({Role.ANALYST_L2, Role.SOC_LEAD}))
    facts = replace(FACTS, approver=lead)
    assert refusal(rules.decision_refusal(facts, GUARDRAILS)) == (403, "approver_is_creator")


def test_four_eyes_the_requester_of_a_renewal_is_refused_too() -> None:
    facts = replace(FACTS, waiting=Waiting(2, renewal=True), revision=2, requester_id="rkeller")
    assert refusal(rules.decision_refusal(facts, GUARDRAILS)) == (403, "approver_is_creator")


def test_four_eyes_an_incident_responder_is_refused_the_peer_step() -> None:
    """Q2: the peer is an L2 analyst or a SOC lead; RBAC gives ``suppression.approve`` to
    those two only, and the pure rule refuses an incident responder on its own too."""
    responder = Approver("mbrunner", frozenset({Role.INCIDENT_RESPONDER}))
    without_rbac = replace(FACTS, approver=responder, may_approve=False)
    assert refusal(rules.decision_refusal(without_rbac, GUARDRAILS)) == (
        403,
        "approver_lacks_role",
    )
    with_rbac = replace(FACTS, approver=responder, may_approve=True)
    assert refusal(rules.decision_refusal(with_rbac, GUARDRAILS)) == (
        403,
        "approver_lacks_role",
    )


def test_an_approver_outside_a_detection_team_is_refused() -> None:
    facts = replace(FACTS, in_detection_team=False)
    assert refusal(rules.decision_refusal(facts, GUARDRAILS)) == (403, "approver_lacks_role")


def test_one_person_fills_at_most_one_step() -> None:
    lead = Approver("kzimmermann", frozenset({Role.SOC_LEAD}), {"kzimmermann": Step.PEER})
    facts = replace(
        FACTS,
        step=Step.SOC_LEAD,
        required=(Step.PEER, Step.SOC_LEAD),
        done={"kzimmermann": Step.PEER},
        approver=lead,
    )
    assert refusal(rules.decision_refusal(facts, GUARDRAILS)) == (
        403,
        "approver_already_approved",
    )


def test_the_soc_lead_step_needs_a_soc_lead() -> None:
    facts = replace(
        FACTS,
        step=Step.SOC_LEAD,
        required=(Step.PEER, Step.SOC_LEAD),
        done={"lfischer": Step.PEER},
    )
    assert refusal(rules.decision_refusal(facts, GUARDRAILS)) == (403, "approver_lacks_role")


def test_a_soc_lead_of_the_owner_team_decides_the_soc_lead_step() -> None:
    """Q1: the SOC leads own ``detection``; K. Zimmermann is in no detection team."""
    assert rules.decision_refusal(LEAD_STEP, GUARDRAILS) is None


def test_a_soc_lead_outside_the_owner_team_is_refused_the_soc_lead_step() -> None:
    outside = replace(LEAD_STEP, in_detection_team=True, in_owner_team=False)
    assert refusal(rules.decision_refusal(outside, GUARDRAILS)) == (403, "approver_lacks_role")


def test_an_l2_analyst_is_refused_the_soc_lead_step_even_in_the_owner_team() -> None:
    l2 = replace(LEAD_STEP, approver=RKELLER, done={"lfischer": Step.PEER})
    assert refusal(rules.decision_refusal(l2, GUARDRAILS)) == (403, "approver_lacks_role")


def test_the_creator_is_refused_the_soc_lead_step_even_as_owner() -> None:
    own = replace(LEAD_STEP, creator_id="kzimmermann", requester_id="kzimmermann")
    assert refusal(rules.decision_refusal(own, GUARDRAILS)) == (403, "approver_is_creator")


def test_the_owner_team_alone_does_not_make_a_peer() -> None:
    """The peer step is unchanged: an L2 analyst or a SOC lead of a detection or UEBA
    team (Q2), never the owner team by itself."""
    peer = replace(LEAD_STEP, step=Step.PEER, done={})
    assert refusal(rules.decision_refusal(peer, GUARDRAILS)) == (403, "approver_lacks_role")


def test_nobody_approves_hiding_their_own_alerts() -> None:
    facts = replace(FACTS, scope=SCOPE.model_copy(update={"entities": ["user:rkeller"]}))
    assert refusal(rules.decision_refusal(facts, GUARDRAILS)) == (403, "self_scope")


def test_the_soc_lead_step_is_required_where_the_guardrails_say_so() -> None:
    """Thirty days is above ``daysAbove: 7``: a peer and a SOC lead, never more (Q2)."""
    steps = approval_steps(SCOPE, timedelta(days=30), GUARDRAILS)
    assert steps == (Step.PEER, Step.SOC_LEAD)
    assert rules.required_steps((Step.PEER,), steps) == (Step.PEER, Step.SOC_LEAD)
    assert rules.required_steps((Step.PEER, Step.SOC_LEAD), (Step.PEER,)) == (
        Step.PEER,
        Step.SOC_LEAD,
    ), "the stricter of the request's and today's guardrails"


def test_a_suppression_takes_effect_only_after_its_last_required_approval() -> None:
    required = (Step.PEER, Step.SOC_LEAD)
    assert not rules.activates(required, set())
    assert not rules.activates(required, {Step.PEER})
    assert rules.activates(required, {Step.PEER, Step.SOC_LEAD})
    assert rules.activates((Step.PEER,), {Step.PEER})


def test_a_renewal_from_suspended_needs_the_soc_lead() -> None:
    assert rules.renewal_steps(SuppressionState.SUSPENDED, (Step.PEER,)) == (
        Step.PEER,
        Step.SOC_LEAD,
    )
    assert rules.renewal_steps(SuppressionState.ACTIVE, (Step.PEER,)) == (Step.PEER,)


def test_which_revision_waits() -> None:
    assert rules.waiting(SuppressionState.REQUESTED, 1, None) == Waiting(1, renewal=False)
    assert rules.waiting(SuppressionState.ACTIVE, 1, 2) == Waiting(2, renewal=True)
    assert rules.waiting(SuppressionState.SUSPENDED, 2, 4) == Waiting(4, renewal=True)
    assert rules.waiting(SuppressionState.EXPIRED, 1, None) is None


def test_only_the_creator_withdraws() -> None:
    found = rules.withdraw_refusal(SuppressionState.REQUESTED, None, "rkeller", {"avogel"})
    assert refusal(found) == (403, "not_the_creator")
    assert rules.withdraw_refusal(SuppressionState.REQUESTED, None, "avogel", {"avogel"}) is None


def test_an_active_suppression_without_a_renewal_cannot_be_withdrawn() -> None:
    found = rules.withdraw_refusal(SuppressionState.ACTIVE, None, "avogel", {"avogel"})
    assert refusal(found) == (409, "state_not_allowed")
    assert rules.withdraw_refusal(SuppressionState.ACTIVE, 2, "avogel", {"avogel"}) is None


def test_only_the_creator_or_a_soc_lead_ends() -> None:
    found = rules.end_refusal(
        SuppressionState.ACTIVE, "rkeller", "avogel", may_end=True, soc_lead=False
    )
    assert refusal(found) == (403, "end_not_allowed")
    assert (
        rules.end_refusal(SuppressionState.ACTIVE, "avogel", "avogel", may_end=True, soc_lead=False)
        is None
    )
    assert (
        rules.end_refusal(
            SuppressionState.SUSPENDED, "kzimmermann", "avogel", may_end=True, soc_lead=True
        )
        is None
    )
    no_rbac = rules.end_refusal(
        SuppressionState.ACTIVE, "avogel", "avogel", may_end=False, soc_lead=False
    )
    assert refusal(no_rbac) == (403, "end_not_allowed")


def test_a_finished_suppression_cannot_be_ended() -> None:
    found = rules.end_refusal(
        SuppressionState.EXPIRED, "avogel", "avogel", may_end=True, soc_lead=False
    )
    assert refusal(found) == (409, "state_not_allowed")


def test_a_renewal_waits_alone() -> None:
    found = rules.renew_refusal(SuppressionState.ACTIVE, 2, None)
    assert refusal(found) == (409, "renewal_pending")


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        (R.RENEWAL_TOO_EARLY, (422, "renewal_too_early")),
        (R.RENEWALS_EXHAUSTED, (422, "renewals_exhausted")),
        (R.EXPIRY_MISSING, (409, "state_not_allowed")),
    ],
)
def test_a_renewal_outside_its_window_is_refused(
    reason: SuppressionRefusalReason, expected: tuple[int, str]
) -> None:
    assert refusal(rules.renew_refusal(SuppressionState.ACTIVE, None, reason)) == expected


def test_a_request_is_not_renewed() -> None:
    found = rules.renew_refusal(SuppressionState.REQUESTED, None, None)
    assert refusal(found) == (409, "state_not_allowed")


def test_a_match_is_flagged_once_while_active() -> None:
    assert rules.flag_refusal(SuppressionState.ACTIVE, may_flag=True, already_flagged=False) is None
    twice = rules.flag_refusal(SuppressionState.ACTIVE, may_flag=True, already_flagged=True)
    assert refusal(twice) == (409, "already_flagged")
    suspended = rules.flag_refusal(SuppressionState.SUSPENDED, may_flag=True, already_flagged=False)
    assert refusal(suspended) == (409, "state_not_allowed")
    nobody = rules.flag_refusal(SuppressionState.ACTIVE, may_flag=False, already_flagged=False)
    assert refusal(nobody) == (403, "approver_lacks_role")


def test_only_a_soc_lead_other_than_the_creator_reviews() -> None:
    analyst = rules.reviewer_refusal("rkeller", {"avogel"}, may_review=False, soc_lead=False)
    assert refusal(analyst) == (403, "reviewer_lacks_role")
    creator = rules.reviewer_refusal("kzimmermann", {"kzimmermann"}, may_review=True, soc_lead=True)
    assert refusal(creator) == (403, "reviewer_is_creator")
    assert rules.reviewer_refusal("kzimmermann", {"avogel"}, may_review=True, soc_lead=True) is None


def test_only_a_suspended_suppression_is_reviewed() -> None:
    found = rules.review_refusal(
        SuppressionState.ACTIVE, SuppressionReviewDecision.END, NOW + timedelta(days=1), NOW, []
    )
    assert refusal(found) == (409, "state_not_allowed")


def test_resuming_keeps_the_expiry_so_an_expired_one_is_not_resumed() -> None:
    found = rules.review_refusal(
        SuppressionState.SUSPENDED, SuppressionReviewDecision.RESUME, NOW, NOW, []
    )
    assert refusal(found) == (409, "state_not_allowed")


def test_resuming_needs_the_guardrails_in_force() -> None:
    found = rules.review_refusal(
        SuppressionState.SUSPENDED,
        SuppressionReviewDecision.RESUME,
        NOW + timedelta(days=1),
        NOW,
        [R.SCOPE_TOO_WIDE_FOR_ROLE],
    )
    assert refusal(found) == (422, "scope_too_wide_for_role")
    ending = rules.review_refusal(
        SuppressionState.SUSPENDED,
        SuppressionReviewDecision.END,
        NOW + timedelta(days=1),
        NOW,
        [R.SCOPE_TOO_WIDE_FOR_ROLE],
    )
    assert ending is None, "ending is always possible"


def test_a_refusal_answers_with_its_codes_only() -> None:
    error = rules.refuse(409, R.BINDING_MISMATCH).error()
    assert (error.status, error.details) == (
        409,
        {"reason": "binding_mismatch", "reasons": ["binding_mismatch"]},
    )


def test_days_and_subjects() -> None:
    assert rules.days_between(NOW, NOW + timedelta(days=7)) == 7
    assert rules.days_between(NOW, NOW + timedelta(hours=1)) == 1
    assert rules.subject_id("SUP-12", 2) == "SUP-12:2"
