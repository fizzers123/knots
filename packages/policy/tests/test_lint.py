"""The content lint's gate rule and its waiver (AN-071): severity decides.

A blocking finding refuses promotion to PROD; only an approved waiver lifts it, and only
for its rule, its location and its content hash of its version row, only after a second
person approved it, and only until its expiry. Warnings never block. A rule that is not
waivable is never lifted, and a request to waive one is refused. Fictional ids only."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from test_connectors import READ_VERSION
from test_connectors import promote as connector_promote
from test_live import ADMIN2, CONFIRMED, VERSION, version
from test_notebooks import SILVER, gate

from vibesoar_contracts.connector_content import ConnectorGateCheckName
from vibesoar_contracts.content_tests import PromotionCheckName
from vibesoar_contracts.lint import LintRefusal
from vibesoar_contracts.notebooks import NotebookGateCheckName, ShadowWaiverStatus
from vibesoar_policy.connectors import connector_promotion_allowed
from vibesoar_policy.content_tests import promotion_allowed
from vibesoar_policy.lint import (
    LintFacts,
    LintFindingFacts,
    LintGateRefusal,
    LintWaiverFacts,
    lint_outcome,
    waiver_decision_refusal,
    waiver_request_refusal,
)

L = LintRefusal
NOW = datetime(2026, 11, 24, 9, 0, tzinfo=UTC)
REF = "00000000-0000-4000-8000-0000000000a1"
HASH = "a1" * 32
OTHER_HASH = "b2" * 32
REASON = "The literal is the vendor's documented test range; CHG-48412."
NOTE = "Reviewed: the value is the vendor's documented sandbox endpoint."
AUTHOR, DEPLOYER, REQUESTER, APPROVER, PROMOTER = "admin1", "admin4", "admin3", "admin2", "admin5"
EXCLUDED = frozenset({AUTHOR, DEPLOYER})

SECRET = LintFindingFacts(HASH, "KL-12", "cell2:line4", blocking=True, waivable=True)
SLEEP = LintFindingFacts(HASH, "KL-18", "cell3:line1", blocking=False, waivable=True)
IMPORT = LintFindingFacts(HASH, "KL-2", "cell1:line1", blocking=True, waivable=False)


def lint(*findings: LintFindingFacts, waivers: tuple[LintWaiverFacts, ...] = ()) -> LintFacts:
    return LintFacts(
        version_ref=REF,
        evaluated_at=NOW,
        content_hashes=frozenset({HASH}),
        findings=findings,
        waivers=waivers,
    )


def approved(
    finding: LintFindingFacts = SECRET,
    *,
    expires: timedelta = timedelta(days=30),
    decided_by: str = APPROVER,
) -> LintWaiverFacts:
    return LintWaiverFacts(
        waiver_id="00000000-0000-4000-8000-0000000000b1",
        status=ShadowWaiverStatus.APPROVED,
        version_ref=REF,
        content_sha256=finding.content_sha256,
        rule_id=finding.rule_id,
        location=finding.location,
        requested_by=REQUESTER,
        requested_at=NOW - timedelta(days=1),
        expires_at=NOW + expires,
        decided_by=decided_by,
        decided_at=NOW - timedelta(hours=1),
    )


def outcome(facts: LintFacts | None, subject: str = PROMOTER) -> LintGateRefusal | None:
    return lint_outcome(facts, excluded=EXCLUDED, subject_id=subject).refusal


def test_a_blocking_finding_refuses_and_a_clean_version_passes() -> None:
    assert outcome(lint(SECRET)) is LintGateRefusal.LINT_BLOCKING
    assert outcome(lint()) is None
    result = lint_outcome(lint(SECRET, SLEEP), excluded=EXCLUDED, subject_id=PROMOTER)
    assert (result.blocking, result.warnings, result.waived) == (1, 1, 0)


def test_warnings_never_block() -> None:
    many = tuple(replace(SLEEP, location=f"cell{n}:line1") for n in range(1, 30))
    result = lint_outcome(lint(*many), excluded=EXCLUDED, subject_id=PROMOTER)
    assert result.refusal is None
    assert (result.blocking, result.warnings) == (0, 29)


def test_no_facts_or_unreadable_facts_refuse() -> None:
    assert outcome(None) is LintGateRefusal.LINT_UNAVAILABLE
    assert outcome(replace(lint(), available=False)) is LintGateRefusal.LINT_UNAVAILABLE


def test_an_approved_waiver_lifts_its_finding_and_names_itself() -> None:
    waiver = approved()
    result = lint_outcome(lint(SECRET, waivers=(waiver,)), excluded=EXCLUDED, subject_id=PROMOTER)
    assert result.refusal is None
    assert (result.blocking, result.waived, result.waiver_ids) == (0, 1, (waiver.waiver_id,))
    assert result.evidence().waiver_ids == [waiver.waiver_id]


@pytest.mark.parametrize(
    "waiver",
    [
        replace(approved(), rule_id="KL-13"),
        replace(approved(), location="cell2:line5"),
        replace(approved(), content_sha256=OTHER_HASH),
        replace(approved(), version_ref="00000000-0000-4000-8000-0000000000a2"),
    ],
    ids=["another-rule", "another-location", "another-hash", "another-version-row"],
)
def test_a_waiver_lifts_only_its_rule_location_hash_and_version(waiver: LintWaiverFacts) -> None:
    assert outcome(lint(SECRET, waivers=(waiver,))) is LintGateRefusal.LINT_BLOCKING


def test_one_waiver_lifts_one_finding_of_a_rule_never_its_others() -> None:
    second = replace(SECRET, location="cell5:line2")
    result = lint_outcome(
        lint(SECRET, second, waivers=(approved(),)), excluded=EXCLUDED, subject_id=PROMOTER
    )
    assert (result.refusal, result.blocking, result.waived) == (
        LintGateRefusal.LINT_BLOCKING,
        1,
        1,
    )


def test_a_new_content_hash_drops_every_waiver() -> None:
    changed = LintFacts(
        version_ref=REF,
        evaluated_at=NOW,
        content_hashes=frozenset({OTHER_HASH}),
        findings=(replace(SECRET, content_sha256=OTHER_HASH),),
        waivers=(approved(),),
    )
    assert outcome(changed) is LintGateRefusal.LINT_BLOCKING


@pytest.mark.parametrize(
    "status", [ShadowWaiverStatus.REQUESTED, ShadowWaiverStatus.REJECTED], ids=str
)
def test_only_after_a_second_approver(status: ShadowWaiverStatus) -> None:
    waiver = replace(approved(), status=status)
    assert outcome(lint(SECRET, waivers=(waiver,))) is LintGateRefusal.LINT_BLOCKING


@pytest.mark.parametrize("approver", [REQUESTER, AUTHOR, DEPLOYER])
def test_a_waiver_its_approver_could_not_give_lifts_nothing(approver: str) -> None:
    """The requester, the author, a contributor or the deployer: an admin never approves
    a waiver of their own content (fail closed whatever the row says)."""
    waiver = approved(decided_by=approver)
    assert outcome(lint(SECRET, waivers=(waiver,))) is LintGateRefusal.LINT_BLOCKING


def test_only_until_its_expiry() -> None:
    waiver = approved(expires=timedelta(minutes=1))
    assert outcome(lint(SECRET, waivers=(waiver,))) is None
    later = replace(lint(SECRET, waivers=(waiver,)), evaluated_at=NOW + timedelta(minutes=1))
    assert outcome(later) is LintGateRefusal.LINT_BLOCKING
    decided_late = replace(approved(), decided_at=NOW + timedelta(days=31))
    assert outcome(lint(SECRET, waivers=(decided_late,))) is LintGateRefusal.LINT_BLOCKING


def test_a_rule_that_is_not_waivable_is_never_lifted() -> None:
    waiver = approved(IMPORT)
    assert outcome(lint(IMPORT, waivers=(waiver,))) is LintGateRefusal.LINT_BLOCKING


def test_the_promoter_never_promotes_on_their_own_waiver_request() -> None:
    facts = lint(SECRET, waivers=(approved(),))
    assert outcome(facts, subject=REQUESTER) is LintGateRefusal.OWN_WAIVER_REQUEST
    assert outcome(facts, subject=APPROVER) is None


def test_a_bank_rule_enters_the_gate_as_a_knots_rule() -> None:
    bank = LintFindingFacts(HASH, "BL-1", "cell2:line1", blocking=True, waivable=True)
    assert outcome(lint(bank)) is LintGateRefusal.LINT_BLOCKING
    assert outcome(lint(bank, waivers=(approved(bank),))) is None


def request(
    facts: LintFacts | None,
    finding: LintFindingFacts = SECRET,
    *,
    expires: timedelta = timedelta(days=30),
    reason: str = REASON,
) -> LintRefusal | None:
    return waiver_request_refusal(
        facts,
        content_sha256=finding.content_sha256,
        rule_id=finding.rule_id,
        location=finding.location,
        reason=reason,
        expires_at=NOW + expires,
    )


def test_a_blocking_waivable_finding_may_be_waived_for_up_to_90_days() -> None:
    assert request(lint(SECRET)) is None
    assert request(lint(SECRET), expires=timedelta(days=90)) is None


@pytest.mark.parametrize(
    "rule_id",
    [
        "KL-1",
        "KL-2",
        "KL-3",
        "KL-4",
        "KL-5",
        "KL-6",
        "KL-7",
        "KL-8",
        "KL-9",
        "KL-10",
        "KL-11",
        "KL-22",
        "KL-31",
    ],
)
def test_a_request_for_a_rule_that_is_not_waivable_is_refused(rule_id: str) -> None:
    finding = LintFindingFacts(HASH, rule_id, "cell1:line1", blocking=True, waivable=False)
    assert request(lint(finding), finding) is L.LINT_NOT_WAIVABLE


def test_a_request_needs_the_finding_blocking_a_reason_and_a_bounded_expiry() -> None:
    assert request(lint()) is L.LINT_FINDING_MISSING
    assert request(lint(replace(SECRET, content_sha256=OTHER_HASH))) is L.LINT_FINDING_MISSING
    assert request(lint(SLEEP), SLEEP) is L.LINT_NOT_BLOCKING
    assert request(lint(SECRET), reason="Too short.") is L.JUSTIFICATION_MISSING
    assert request(lint(SECRET), expires=timedelta(days=90, seconds=1)) is L.LINT_EXPIRY_INVALID
    assert request(lint(SECRET), expires=timedelta(0)) is L.LINT_EXPIRY_INVALID
    assert request(None) is L.LINT_UNAVAILABLE


def test_one_open_or_lifting_waiver_per_finding() -> None:
    pending = replace(
        approved(), status=ShadowWaiverStatus.REQUESTED, decided_by=None, decided_at=None
    )
    assert request(lint(SECRET, waivers=(pending,))) is L.WAIVER_EXISTS
    assert request(lint(SECRET, waivers=(approved(),))) is L.WAIVER_EXISTS
    expired = replace(approved(expires=timedelta(days=-1)), requested_at=NOW - timedelta(days=40))
    assert request(lint(SECRET, waivers=(expired,))) is None, "an expired one is renewed"
    rejected = replace(approved(), status=ShadowWaiverStatus.REJECTED)
    assert request(lint(SECRET, waivers=(rejected,))) is None


PENDING = replace(approved(), status=ShadowWaiverStatus.REQUESTED, decided_by=None, decided_at=None)


def decide(
    facts: LintFacts | None,
    waiver: LintWaiverFacts = PENDING,
    *,
    decider: str = APPROVER,
    approve: bool = True,
    four_eyes: LintRefusal | None = None,
    note: str = NOTE,
) -> LintRefusal | None:
    return waiver_decision_refusal(
        facts, waiver, decider=decider, approve=approve, note=note, four_eyes=four_eyes
    )


def test_a_second_person_with_the_promotions_four_eyes_decides() -> None:
    assert decide(lint(SECRET)) is None
    assert decide(lint(SECRET), approve=False) is None


@pytest.mark.parametrize("approve", [True, False])
def test_the_requester_never_decides(approve: bool) -> None:
    assert decide(lint(SECRET), decider=REQUESTER, approve=approve) is L.OWN_WAIVER_REQUEST


@pytest.mark.parametrize("refusal", [L.OWN_COMMIT, L.OWN_DEPLOYMENT, L.PROMOTER_NOT_ADMIN])
def test_who_fails_the_four_eyes_decides_nothing(refusal: LintRefusal) -> None:
    """An admin never approves a waiver of their own content."""
    assert decide(lint(SECRET), four_eyes=refusal) is refusal
    assert decide(lint(SECRET), four_eyes=refusal, approve=False) is refusal


def test_a_decided_stale_or_expired_waiver_is_not_approved() -> None:
    assert decide(lint(SECRET), approved()) is L.WAIVER_DECIDED
    changed = replace(lint(SECRET), content_hashes=frozenset({OTHER_HASH}))
    assert decide(changed) is L.WAIVER_STALE
    expired = replace(lint(SECRET), evaluated_at=PENDING.expires_at)
    assert decide(expired) is L.WAIVER_EXPIRED
    assert decide(expired, approve=False) is None, "an expired request may still be rejected"
    assert decide(replace(lint(SECRET), available=False)) is L.LINT_UNAVAILABLE


def test_a_decision_needs_a_note_and_the_version_row() -> None:
    assert decide(lint(SECRET), note="Fine.") is L.JUSTIFICATION_MISSING
    other = replace(PENDING, version_ref="00000000-0000-4000-8000-0000000000a2")
    assert decide(lint(SECRET), other) is L.WRONG_RESOURCE


def _gate_lint(facts: LintFacts) -> tuple[str | None, str | None, str | None]:
    """The lint check of the flow, connector and notebook gates for ``facts``, each on a
    version that passes every other check for ``admin2``."""
    flow = promotion_allowed(ADMIN2, version(replace(VERSION, lint=facts)), CONFIRMED)
    connector_facts = replace(READ_VERSION, lint=facts)
    connector = connector_promotion_allowed(
        ADMIN2, connector_facts, connector_promote(connector_facts)
    )
    notebook = gate(ADMIN2, replace(SILVER, lint=facts), None)
    flow_check = next(c for c in flow.checks if c.name is PromotionCheckName.LINT)
    connector_check = connector.check(ConnectorGateCheckName.LINT)
    notebook_check = notebook.check(NotebookGateCheckName.LINT)
    assert flow.allowed == (flow_check.refusal is None)
    assert connector.allowed == (connector_check.refusal is None)
    assert notebook.allowed == (notebook_check.refusal is None)
    return (
        None if flow_check.refusal is None else flow_check.refusal.value,
        None if connector_check.refusal is None else connector_check.refusal.value,
        None if notebook_check.refusal is None else notebook_check.refusal.value,
    )


def test_every_gate_refuses_a_blocking_finding_and_passes_on_its_waiver() -> None:
    assert _gate_lint(lint()) == (None, None, None)
    assert _gate_lint(lint(SECRET)) == ("lint_blocking",) * 3
    assert _gate_lint(lint(SLEEP)) == (None, None, None), "warnings never block"
    waived = replace(lint(SECRET, waivers=(approved(),)), evaluated_at=NOW)
    assert _gate_lint(waived) == (None, None, None)
    expired = replace(waived, evaluated_at=NOW + timedelta(days=31))
    assert _gate_lint(expired) == ("lint_blocking",) * 3, "an expired waiver lifts nothing"
    assert _gate_lint(replace(lint(), available=False)) == ("lint_unavailable",) * 3
    no_bank = replace(lint(SLEEP), available=False, bank_rules_unavailable=True)
    assert _gate_lint(no_bank) == ("lint_config_unavailable",) * 3, "fail closed, by name"
