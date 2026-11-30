"""CF-011: the configuration promotion gate, the rollback and the containment table
(ADR 0017 section 5, C1, C6, C7).

The gate reports every check in order with its evidence and one refusal of the closed
catalog when it fails: the author, a contributor and the deployer never promote, nor does
a gainer; a gain needs an owner approval by an ``approver`` of the owner team who is not
the author and gains nothing; the shadow evaluation needs 24 h and 1000 decisions unless
it is an emergency narrowing; the impact report must be current and reviewed; the change
work item must be open and readable.
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_contracts.config import (
    ConfigDomainId,
    ConfigGateCheckName,
    ConfigGateRefusal,
    ConfigVersionStatus,
    ImpactDirection,
    RestorePrevious,
    ShadowEvaluationStatus,
)
from vibesoar_contracts.enums import Role
from vibesoar_policy.config.gate import (
    ConfigRollbackRefusal,
    ConfigVersionFacts,
    ImpactFacts,
    OwnerApprovalFacts,
    PromoteConfirmation,
    RollbackFacts,
    ShadowFacts,
    SuiteRunFacts,
    combined,
    config_promotion_allowed,
    config_rollback_allowed,
    scope_change,
)
from vibesoar_policy.model import Actor
from vibesoar_policy.policy_set import Scope

C = ConfigGateCheckName
G = ConfigGateRefusal
NOW = datetime(2026, 11, 20, 10, 0, tzinfo=UTC)
COMPILED = "a" * 64
IMPACT = "b" * 64
COMMIT = "c" * 40
SHADOW_ID = "00000000-0000-4000-8000-000000000001"
APPROVAL_ID = "00000000-0000-4000-8000-000000000002"
JUSTIFICATION = "HR need-to-know for Insider Risk (C14), bank change CHG-50001."

ADMIN2 = Actor(user_id="admin2", roles=frozenset({Role.PLATFORM_ADMIN}))
OWNER = OwnerApprovalFacts(
    approval_id=APPROVAL_ID,
    approver_id="sbrunner",
    approver_roles=frozenset({Role.APPROVER}),
    approver_in_owner_group=True,
    compiled_sha256=COMPILED,
    impact_sha256=IMPACT,
)
GAIN = ImpactFacts(
    sha256=IMPACT,
    against_version=1,
    directory_synced_at=NOW - timedelta(hours=1),
    gainers=frozenset({"pfrei"}),
    wider=True,
)
FACTS = ConfigVersionFacts(
    domain=ConfigDomainId.RBAC,
    version=2,
    commit_sha=COMMIT,
    compiled_sha256=COMPILED,
    status=ConfigVersionStatus.IN_TEST,
    author_id="admin1",
    contributor_ids=frozenset({"admin1"}),
    deployed_by="admin1",
    prod_version=1,
    suite_run=SuiteRunFacts(compiled_sha256=COMPILED, guardrails_passed=True),
    shadow=(
        ShadowFacts(SHADOW_ID, 2, 1, ShadowEvaluationStatus.COMPLETED, hours=25.0, decisions=4200),
    ),
    impact=GAIN,
    latest_directory_sync=NOW - timedelta(hours=1),
    owner_approvals=(OWNER,),
    justification=JUSTIFICATION,
)
CONFIRMED = PromoteConfirmation(
    commit_sha=COMMIT,
    compiled_sha256=COMPILED,
    impact_sha256=IMPACT,
    reviewed_shadow_evaluation_ids=frozenset({SHADOW_ID}),
    justification="Shadow and impact reviewed with the CISO office.",
)


def _refusals(
    facts: ConfigVersionFacts = FACTS,
    subject: Actor = ADMIN2,
    confirmed: PromoteConfirmation | None = CONFIRMED,
) -> dict[ConfigGateCheckName, ConfigGateRefusal | None]:
    result = config_promotion_allowed(subject, facts, confirmed)
    return {check.name: check.refusal for check in result.checks}


def test_the_demo_change_passes_with_admin2_after_the_owner_approval() -> None:
    result = config_promotion_allowed(ADMIN2, FACTS, CONFIRMED)
    assert result.allowed, result.checks
    assert [c.name for c in result.checks] == list(ConfigGateCheckName)
    gate = result.to_contract(NOW)
    assert gate.allowed
    assert gate.checks[3].shadow_evaluation_ids == [SHADOW_ID]
    assert gate.checks[5].approval_id == APPROVAL_ID
    assert gate.checks[8].name is C.JUSTIFICATION
    assert gate.checks[8].justification == JUSTIFICATION


def test_the_preview_counts_every_completed_shadow_evaluation() -> None:
    assert config_promotion_allowed(ADMIN2, FACTS, None).allowed


@pytest.mark.parametrize(
    ("subject", "check", "refusal"),
    [
        (
            Actor(user_id="admin1", roles=frozenset({Role.PLATFORM_ADMIN})),
            C.FOUR_EYES,
            G.OWN_COMMIT,
        ),
        (
            Actor(user_id="sbrunner", roles=frozenset({Role.APPROVER})),
            C.FOUR_EYES,
            G.PROMOTER_NOT_ADMIN,
        ),
        (
            Actor(user_id="pfrei", roles=frozenset({Role.PLATFORM_ADMIN})),
            C.NO_SELF_ESCALATION,
            G.PROMOTER_IS_GAINER,
        ),
    ],
)
def test_who_may_not_promote(
    subject: Actor, check: ConfigGateCheckName, refusal: ConfigGateRefusal
) -> None:
    assert _refusals(subject=subject)[check] is refusal


def test_a_contributor_and_the_deployer_do_not_promote() -> None:
    contributed = replace(FACTS, contributor_ids=frozenset({"admin1", "admin2"}))
    assert _refusals(contributed)[C.FOUR_EYES] is G.OWN_CONTRIBUTION
    deployed = replace(FACTS, deployed_by="admin2")
    assert _refusals(deployed)[C.FOUR_EYES] is G.OWN_DEPLOYMENT


@pytest.mark.parametrize(
    ("approval", "refusal"),
    [
        (replace(OWNER, approver_id="admin1"), G.OWNER_IS_AUTHOR),
        (replace(OWNER, approver_id="pfrei"), G.OWNER_IS_GAINER),
        (replace(OWNER, approver_in_owner_group=False), G.OWNER_APPROVAL_MISSING),
        (replace(OWNER, approver_roles=frozenset({Role.SOC_LEAD})), G.OWNER_APPROVAL_MISSING),
        (replace(OWNER, compiled_sha256="d" * 64), G.OWNER_APPROVAL_MISSING),
        (replace(OWNER, impact_sha256="d" * 64), G.OWNER_APPROVAL_MISSING),
        (replace(OWNER, approved=False), G.OWNER_APPROVAL_MISSING),
    ],
)
def test_an_owner_approval_that_does_not_count(
    approval: OwnerApprovalFacts, refusal: ConfigGateRefusal
) -> None:
    assert _refusals(replace(FACTS, owner_approvals=(approval,)))[C.OWNER_APPROVAL] is refusal


def test_an_owner_approval_by_the_deployer_does_not_count() -> None:
    """Checked when the gate counts the approval, not only when it was given."""
    deployed_by_owner = replace(FACTS, deployed_by="sbrunner")
    assert _refusals(deployed_by_owner)[C.OWNER_APPROVAL] is G.OWNER_IS_AUTHOR


def test_an_owner_approver_who_is_also_an_admin_never_promotes_what_they_approved() -> None:
    """One person eligible as ``approver`` of the owner team and as ``platform_admin``:
    their owner approval counts, so their promotion is refused by four-eyes. An approval
    that does not count (another hash) does not make them a party."""
    both = Actor(user_id="sbrunner", roles=frozenset({Role.PLATFORM_ADMIN}))
    assert _refusals(subject=both)[C.FOUR_EYES] is G.OWN_CONTRIBUTION
    assert not config_promotion_allowed(both, FACTS, CONFIRMED).allowed
    stale = replace(FACTS, owner_approvals=(replace(OWNER, impact_sha256="d" * 64),))
    assert _refusals(stale, subject=both)[C.FOUR_EYES] is None
    assert _refusals(subject=ADMIN2)[C.FOUR_EYES] is None


def test_a_gain_without_an_owner_approval_is_refused() -> None:
    assert (
        _refusals(replace(FACTS, owner_approvals=()))[C.OWNER_APPROVAL] is G.OWNER_APPROVAL_MISSING
    )


def test_a_narrowing_needs_the_second_admin_alone() -> None:
    narrowing = ImpactFacts(
        sha256=IMPACT,
        against_version=1,
        directory_synced_at=NOW - timedelta(hours=1),
        losers=frozenset({"avogel"}),
        narrower=True,
    )
    result = config_promotion_allowed(
        ADMIN2, replace(FACTS, impact=narrowing, owner_approvals=()), CONFIRMED
    )
    assert result.allowed
    owner = next(c for c in result.checks if c.name is C.OWNER_APPROVAL)
    assert owner.waived


def test_a_changed_case_expectation_needs_the_owner_approval() -> None:
    narrowing = ImpactFacts(
        sha256=IMPACT, against_version=1, directory_synced_at=NOW, narrower=True
    )
    changed = SuiteRunFacts(COMPILED, guardrails_passed=True, cases_changed=("l1-never-comments",))
    facts = replace(
        FACTS, impact=narrowing, suite_run=changed, owner_approvals=(), latest_directory_sync=NOW
    )
    assert _refusals(facts)[C.OWNER_APPROVAL] is G.OWNER_APPROVAL_MISSING


@pytest.mark.parametrize(
    ("hours", "decisions", "refusal"),
    [(23.5, 4200, G.SHADOW_INSUFFICIENT), (25.0, 999, G.SHADOW_INSUFFICIENT), (24.0, 1000, None)],
)
def test_the_shadow_evaluation_needs_24_hours_and_1000_decisions(
    hours: float, decisions: int, refusal: ConfigGateRefusal | None
) -> None:
    shadow = (ShadowFacts(SHADOW_ID, 2, 1, ShadowEvaluationStatus.COMPLETED, hours, decisions),)
    assert _refusals(replace(FACTS, shadow=shadow))[C.SHADOW] is refusal


def test_a_shadow_evaluation_counts_only_when_reviewed_completed_and_against_prod() -> None:
    unseen = replace(CONFIRMED, reviewed_shadow_evaluation_ids=frozenset())
    assert _refusals(confirmed=unseen)[C.SHADOW] is G.SHADOW_NOT_REVIEWED
    running = (replace(FACTS.shadow[0], status=ShadowEvaluationStatus.RUNNING),)
    assert _refusals(replace(FACTS, shadow=running))[C.SHADOW] is G.SHADOW_INSUFFICIENT
    old_prod = (replace(FACTS.shadow[0], prod_version=0),)
    assert _refusals(replace(FACTS, shadow=old_prod))[C.SHADOW] is G.SHADOW_INSUFFICIENT


def test_an_emergency_narrowing_skips_the_shadow_wait_and_is_flagged() -> None:
    narrowing = ImpactFacts(
        sha256=IMPACT, against_version=1, directory_synced_at=NOW, losers=frozenset({"avogel"})
    )
    facts = replace(
        FACTS, impact=narrowing, shadow=(), owner_approvals=(), latest_directory_sync=NOW
    )
    result = config_promotion_allowed(ADMIN2, facts, replace(CONFIRMED, emergency=True))
    assert result.allowed
    assert result.emergency
    assert result.to_contract(NOW).emergency
    assert next(c for c in result.checks if c.name is C.SHADOW).waived


def test_an_emergency_that_widens_is_refused() -> None:
    result = config_promotion_allowed(
        ADMIN2, replace(FACTS, shadow=()), replace(CONFIRMED, emergency=True)
    )
    assert {c.name: c.refusal for c in result.checks}[C.SHADOW] is G.NOT_AN_EMERGENCY


def test_the_impact_report_must_be_current_and_reviewed() -> None:
    stale = replace(FACTS, latest_directory_sync=NOW)
    assert _refusals(stale)[C.IMPACT_REVIEWED] is G.IMPACT_STALE
    other = replace(CONFIRMED, impact_sha256="d" * 64)
    assert _refusals(confirmed=other)[C.IMPACT_REVIEWED] is G.IMPACT_NOT_REVIEWED
    missing = replace(FACTS, impact=None)
    assert _refusals(missing)[C.IMPACT_REVIEWED] is G.IMPACT_MISSING
    assert _refusals(missing)[C.NO_SELF_ESCALATION] is G.IMPACT_MISSING
    assert _refusals(missing)[C.OWNER_APPROVAL] is G.OWNER_APPROVAL_MISSING
    against_old = replace(FACTS, impact=replace(GAIN, against_version=0))
    assert _refusals(against_old)[C.IMPACT_REVIEWED] is G.IMPACT_MISSING


@pytest.mark.parametrize(
    ("deployed", "promoted", "refusal"),
    [
        (None, "Shadow and impact reviewed with the CISO office.", G.JUSTIFICATION_MISSING),
        ("Too short.", "Shadow and impact reviewed with the CISO office.", G.JUSTIFICATION_MISSING),
        (JUSTIFICATION, "Too short.", G.JUSTIFICATION_MISSING),
        (JUSTIFICATION, "Two lines of reasons:\nthe second one.", G.JUSTIFICATION_MISSING),
        (JUSTIFICATION, "  padded, but long enough inside  ", G.JUSTIFICATION_MISSING),
        (JUSTIFICATION, "x" * 2001, G.JUSTIFICATION_MISSING),
        (JUSTIFICATION, "x" * 2000, None),
        (JUSTIFICATION, "Exactly twenty chars", None),
    ],
)
def test_the_justification(
    deployed: str | None, promoted: str, refusal: ConfigGateRefusal | None
) -> None:
    confirmed = replace(CONFIRMED, justification=promoted)
    refusals = _refusals(replace(FACTS, justification=deployed), confirmed=confirmed)
    assert refusals[C.JUSTIFICATION] is refusal


def test_the_justification_is_the_only_check_that_changed() -> None:
    """BD-001: the check names stay those of C7 apart from the justification."""
    assert ConfigGateCheckName.JUSTIFICATION.value == "justification"
    assert list(ConfigGateCheckName)[:-1] == [
        C.SCHEMA,
        C.GUARDRAILS,
        C.ACCESS_SUITE,
        C.SHADOW,
        C.IMPACT_REVIEWED,
        C.OWNER_APPROVAL,
        C.FOUR_EYES,
        C.NO_SELF_ESCALATION,
    ]


@pytest.mark.parametrize(
    ("facts", "confirmed", "check", "refusal"),
    [
        (replace(FACTS, status=ConfigVersionStatus.INVALID), CONFIRMED, C.SCHEMA, G.NOT_VALIDATED),
        (replace(FACTS, status=ConfigVersionStatus.DRAFT), CONFIRMED, C.SCHEMA, G.NOT_VALIDATED),
        (replace(FACTS, status=ConfigVersionStatus.VALIDATED), CONFIRMED, C.SCHEMA, G.NOT_IN_TEST),
        (FACTS, replace(CONFIRMED, compiled_sha256="d" * 64), C.SCHEMA, G.HASH_MISMATCH),
        (FACTS, replace(CONFIRMED, commit_sha="d" * 40), C.SCHEMA, G.HASH_MISMATCH),
        (replace(FACTS, suite_run=None), CONFIRMED, C.GUARDRAILS, G.GUARDRAILS_MISSING),
        (
            replace(FACTS, suite_run=SuiteRunFacts("d" * 64, True)),
            CONFIRMED,
            C.GUARDRAILS,
            G.GUARDRAILS_MISSING,
        ),
        (
            replace(FACTS, suite_run=SuiteRunFacts(COMPILED, False)),
            CONFIRMED,
            C.GUARDRAILS,
            G.GUARDRAILS_FAILED,
        ),
        (replace(FACTS, suite_run=None), CONFIRMED, C.ACCESS_SUITE, G.ACCESS_SUITE_MISSING),
        (
            replace(FACTS, suite_run=SuiteRunFacts(COMPILED, True, cases_failed=("x-1",))),
            CONFIRMED,
            C.ACCESS_SUITE,
            G.ACCESS_SUITE_FAILED,
        ),
        (
            replace(FACTS, suite_run=SuiteRunFacts(COMPILED, True, cases_removed=("x-1",))),
            CONFIRMED,
            C.ACCESS_SUITE,
            G.ACCESS_CASE_REMOVED,
        ),
    ],
)
def test_the_version_checks(
    facts: ConfigVersionFacts,
    confirmed: PromoteConfirmation,
    check: ConfigGateCheckName,
    refusal: ConfigGateRefusal,
) -> None:
    result = config_promotion_allowed(ADMIN2, facts, confirmed)
    assert {c.name: c.refusal for c in result.checks}[check] is refusal
    assert not result.allowed
    assert result.refusal is not None
    assert not result.to_contract(NOW).allowed


def test_the_access_suite_check_lists_its_case_ids() -> None:
    run = SuiteRunFacts(
        COMPILED, True, cases_failed=("x-1",), cases_removed=("x-2",), cases_changed=("x-3",)
    )
    check = next(
        c
        for c in config_promotion_allowed(ADMIN2, replace(FACTS, suite_run=run), CONFIRMED).checks
        if c.name is C.ACCESS_SUITE
    )
    assert (check.case_ids_failed, check.case_ids_removed, check.case_ids_changed) == (
        ["x-1"],
        ["x-2"],
        ["x-3"],
    )


ROLLBACK = RollbackFacts(
    prod_version=3,
    prod_status=ConfigVersionStatus.DEGRADED,
    previous_prod_version=2,
    restore_previous=RestorePrevious.ALLOWED,
    previous_guardrails_passed=True,
)


def test_any_admin_rolls_back_a_degraded_version_to_the_previous_one() -> None:
    author = Actor(user_id="admin1", roles=frozenset({Role.PLATFORM_ADMIN}))
    assert config_rollback_allowed(author, ROLLBACK, from_version=3, to_version=2)


@pytest.mark.parametrize(
    ("facts", "subject", "versions", "refusal"),
    [
        (
            ROLLBACK,
            Actor(user_id="pfrei", roles=frozenset({Role.SOC_LEAD})),
            (3, 2),
            ConfigRollbackRefusal.NO_RULE,
        ),
        (
            replace(ROLLBACK, prod_status=ConfigVersionStatus.IN_PROD),
            ADMIN2,
            (3, 2),
            ConfigRollbackRefusal.NOT_DEGRADED,
        ),
        (ROLLBACK, ADMIN2, (4, 2), ConfigRollbackRefusal.VERSION_MISMATCH),
        (ROLLBACK, ADMIN2, (3, 1), ConfigRollbackRefusal.NOT_PREVIOUS_VERSION),
        (
            replace(ROLLBACK, previous_prod_version=None),
            ADMIN2,
            (3, 2),
            ConfigRollbackRefusal.NO_PREVIOUS_VERSION,
        ),
        (
            replace(ROLLBACK, restore_previous=RestorePrevious.BLOCKED),
            ADMIN2,
            (3, 2),
            ConfigRollbackRefusal.RESTORE_BLOCKED,
        ),
        (
            replace(ROLLBACK, restore_previous=None),
            ADMIN2,
            (3, 2),
            ConfigRollbackRefusal.RESTORE_BLOCKED,
        ),
        (
            replace(ROLLBACK, previous_guardrails_passed=False),
            ADMIN2,
            (3, 2),
            ConfigRollbackRefusal.GUARDRAILS_FAILED,
        ),
        (
            replace(ROLLBACK, previous_pinned_failed=("x-1",)),
            ADMIN2,
            (3, 2),
            ConfigRollbackRefusal.PINNED_CASE_FAILED,
        ),
    ],
)
def test_a_rollback_is_refused(
    facts: RollbackFacts, subject: Actor, versions: tuple[int, int], refusal: ConfigRollbackRefusal
) -> None:
    decision = config_rollback_allowed(
        subject, facts, from_version=versions[0], to_version=versions[1]
    )
    assert not decision
    assert decision.refusal is refusal


@pytest.mark.parametrize(
    ("before", "after", "direction"),
    [
        (Scope.WORK, Scope.WORK, None),
        (None, Scope.WORK, ImpactDirection.WIDER),
        (Scope.WORK, None, ImpactDirection.NARROWER),
        (Scope.WORK, Scope.GLOBAL, ImpactDirection.WIDER),
        (Scope.GLOBAL, Scope.LINKED, ImpactDirection.NARROWER),
        (Scope.WORK, Scope.INVOLVED, ImpactDirection.WIDER),
        (Scope.INVOLVED, Scope.APPROVAL, ImpactDirection.WIDER),
        (Scope.APPROVAL, Scope.WORK, ImpactDirection.NARROWER),
        (Scope.PROVENANCE, Scope.INVOLVED, ImpactDirection.NARROWER),
        (Scope.RAISED, Scope.NAMED, ImpactDirection.WIDER),
        (Scope.NAMED, Scope.RAISED, ImpactDirection.NARROWER),
        (Scope.PROVENANCE, Scope.APPROVAL, ImpactDirection.WIDER),
        (Scope.APPROVAL, Scope.PROVENANCE, ImpactDirection.WIDER),
        (Scope.LINKED, Scope.WORK, ImpactDirection.WIDER),
    ],
)
def test_the_containment_table(
    before: Scope | None, after: Scope | None, direction: ImpactDirection | None
) -> None:
    assert scope_change(before, after) is direction


def test_directions_combine() -> None:
    assert combined({ImpactDirection.WIDER, ImpactDirection.NARROWER}) is ImpactDirection.BOTH
    assert combined({ImpactDirection.NARROWER}) is ImpactDirection.NARROWER
    assert combined(set()) is None
