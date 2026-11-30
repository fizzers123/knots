"""The rules of connector definitions as content (ADR 0018, CN-001): the promotion gate,
the owner approval, rollback, the emergency stop and the ``connector.*`` rows of RULES."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_contracts.config import RestorePrevious
from vibesoar_contracts.connector_content import (
    ConnectorCheckKind,
    ConnectorDependency,
    ConnectorDependencyKind,
    ConnectorGateCheckName,
    ConnectorGateRefusal,
    ConnectorPromote,
    ConnectorRefusal,
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorTestEnvironment,
    ConnectorVersionStatus,
    ScriptHash,
)
from vibesoar_contracts.enums import Role
from vibesoar_contracts.routes import ROUTES
from vibesoar_policy import Action, Actor, Resource, ResourceKind, can
from vibesoar_policy.connectors import (
    AUDITED,
    CONNECTOR_ACTIONS,
    CONNECTOR_ROUTE_ACTIONS,
    MUTATING_CONNECTOR_ACTIONS,
    AuthorScenario,
    CheckFacts,
    ConnectorDecision,
    ConnectorDiffSummary,
    ConnectorRollbackFacts,
    ConnectorScenarioRunFacts,
    ConnectorShadowRunFacts,
    ConnectorStopFacts,
    ConnectorTestRunFacts,
    ConnectorVersionFacts,
    OwnerApprovalFacts,
    ScriptHashFacts,
    connector_promotion_allowed,
    connector_rollback_allowed,
    mark_degraded_allowed,
    owner_approval_allowed,
    owner_approval_required,
    resume_allowed,
    stop_allowed,
)
from vibesoar_policy.engine import RULES
from vibesoar_policy.lint import LintFacts

A = Action
C = ConnectorGateCheckName
G = ConnectorGateRefusal
R = ConnectorRefusal
T0 = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)
COMMIT = "5f0c6a7e1b2d3c4f5a6b7c8d9e0f1a2b3c4d5e6f"
CONTENT = "a2" * 32
COMPILED = "b2" * 32
SCRIPT = ScriptHashFacts("endpoint.isolate", "c1" * 32, "c2" * 32)
JUSTIFICATION = "Defender XDR in the native Graph shape (K16), bank change CHG-48291."
PROMOTION = "Read shadow reviewed: 3 polls, all items the same."
OWNER_GROUP = "ciso-office"


def person(user_id: str, *roles: Role, groups: frozenset[str] = frozenset()) -> Actor:
    return Actor(user_id=user_id, roles=frozenset(roles), group_ids=groups)


ADMIN1 = person("admin1", Role.PLATFORM_ADMIN)
ADMIN2 = person("admin2", Role.PLATFORM_ADMIN)
ADMIN3 = person("admin3", Role.PLATFORM_ADMIN)
SBRUNNER = person("sbrunner", Role.APPROVER, groups=frozenset({OWNER_GROUP}))
PFREI = person("pfrei", Role.SOC_LEAD, Role.ANALYST_L2)
AUDITOR = person("auditor1", Role.AUDITOR)
ANALYST = person("rkeller", Role.ANALYST_L2)


def sync_checks(
    compiled: str = COMPILED, *, failed: ConnectorCheckKind | None = None
) -> tuple[CheckFacts, ...]:
    return tuple(
        CheckFacts(
            kind,
            passed=kind is not failed,
            compiled_sha256=None
            if kind in (ConnectorCheckKind.SCHEMA, ConnectorCheckKind.COMPILE)
            else compiled,
        )
        for kind in ConnectorCheckKind
    )


def load_test_run(
    run_id: str = "00000000-0000-4000-8000-0000000000e1",
    *,
    status: ConnectorRunStatus = ConnectorRunStatus.PASSED,
    started: datetime = T0,
    compiled_sha256: str = COMPILED,
    guardrail_failures: int = 0,
    tests_failed: int = 0,
    failed_test_ids: tuple[str, ...] = (),
    script_coverage_percent: float | None = None,
) -> ConnectorTestRunFacts:
    return ConnectorTestRunFacts(
        run_id=run_id,
        environment=ConnectorTestEnvironment.TEST,
        status=status,
        compiled_sha256=compiled_sha256,
        started_at=started,
        guardrail_failures=guardrail_failures,
        tests_failed=tests_failed,
        failed_test_ids=failed_test_ids,
        script_coverage_percent=script_coverage_percent,
    )


def scenario_run(
    run_id: str,
    check: ConnectorScenarioCheck,
    *,
    status: ConnectorRunStatus = ConnectorRunStatus.PASSED,
    started: datetime = T0,
    scenario: AuthorScenario | None = None,
    requests: frozenset[str] = frozenset(),
) -> ConnectorScenarioRunFacts:
    return ConnectorScenarioRunFacts(
        run_id=run_id,
        check=check,
        commit_sha=COMMIT,
        status=status,
        started_at=started,
        scenario_id=None if scenario is None else scenario.scenario_id,
        scenario_sha256=None if scenario is None else scenario.sha256,
        request_names=requests,
    )


SCENARIO = AuthorScenario("alerts-since-cursor", "e1" * 32)
SHADOW_ID = "00000000-0000-4000-8000-0000000000f1"
READ_SHADOW = ConnectorShadowRunFacts(
    SHADOW_ID, ConnectorShadowKind.READ, ConnectorShadowStatus.COMPLETED, prod_version=1, polls=3
)
READ_CHANGE = ConnectorDiffSummary(reads_changed=True)
ACTION_CHANGE = ConnectorDiffSummary(scripts_changed=frozenset({"endpoint.isolate"}))

READ_VERSION = ConnectorVersionFacts(
    connector_id="defender-xdr",
    version=2,
    status=ConnectorVersionStatus.IN_TEST,
    commit_sha=COMMIT,
    content_sha256=CONTENT,
    compiled_sha256=COMPILED,
    author_id="admin1",
    contributor_ids=frozenset({"admin1"}),
    deployed_by="admin1",
    justification=JUSTIFICATION,
    promotable=True,
    owner_approval_flag=False,
    diff=READ_CHANGE,
    checks=sync_checks(),
    test_runs=(load_test_run(),),
    generated_checks=frozenset({ConnectorScenarioCheck.ERROR_MAPPING}),
    scenarios=frozenset({SCENARIO}),
    scenario_runs=(
        scenario_run("00000000-0000-4000-8000-0000000000d1", ConnectorScenarioCheck.ERROR_MAPPING),
        scenario_run(
            "00000000-0000-4000-8000-0000000000d2",
            ConnectorScenarioCheck.AUTHOR_SCENARIO,
            scenario=SCENARIO,
        ),
    ),
    prod_version=1,
    shadow_runs=(READ_SHADOW,),
    owner_group=OWNER_GROUP,
    lint=LintFacts(version_ref="00000000-0000-4000-8000-0000000000c9", evaluated_at=T0),
)
"""defender-xdr version 2: the demo's read change (K16), authored and deployed by admin1."""
OWNER_APPROVAL = OwnerApprovalFacts(
    approval_id="00000000-0000-4000-8000-0000000000a1",
    approver_id="sbrunner",
    approver_roles=frozenset({Role.APPROVER}),
    approver_group_ids=frozenset({OWNER_GROUP}),
    content_sha256=CONTENT,
    compiled_sha256=COMPILED,
    script_hashes=frozenset({SCRIPT}),
)
ACTION_VERSION = replace(
    READ_VERSION,
    connector_id="defender-endpoint",
    script_hashes=frozenset({SCRIPT}),
    owner_approval_flag=True,
    diff=ACTION_CHANGE,
    test_runs=(load_test_run(script_coverage_percent=100.0),),
    owner_approvals=(OWNER_APPROVAL,),
)
"""defender-endpoint version 2: endpoint.isolate as a script (K16), owner approval by sbrunner."""


def promote(facts: ConnectorVersionFacts, **changes: object) -> ConnectorPromote:
    body = {
        "commit_sha": facts.commit_sha,
        "content_sha256": facts.content_sha256,
        "compiled_sha256": facts.compiled_sha256 or COMPILED,
        "script_hashes": [
            ScriptHash(
                action_id=s.action_id,
                path="connectors/defender-endpoint/actions/endpoint_isolate.py",
                sha256=s.sha256,
                test_sha256=s.test_sha256,
            )
            for s in facts.script_hashes
        ],
        "reviewed_shadow_run_ids": [SHADOW_ID],
        "justification": PROMOTION,
        "restore_previous": RestorePrevious.ALLOWED,
        "note": "Read shadow reviewed.",
        **changes,
    }
    return ConnectorPromote.model_validate(body)


def refusal_of(
    facts: ConnectorVersionFacts,
    name: ConnectorGateCheckName,
    subject: Actor = ADMIN2,
    confirmed: ConnectorPromote | None = None,
) -> ConnectorGateRefusal | None:
    body = promote(facts) if confirmed is None else confirmed
    return connector_promotion_allowed(subject, facts, body).check(name).refusal


def test_a_read_only_change_is_promoted_by_another_admin_without_the_owner() -> None:
    gate = connector_promotion_allowed(ADMIN2, READ_VERSION, promote(READ_VERSION))
    assert gate.allowed, gate.refusal
    assert gate.owner_approval_required is False
    assert gate.check(C.OWNER_APPROVAL).waived
    contract = gate.to_contract(READ_VERSION, T0)
    assert contract.allowed
    assert [c.name for c in contract.checks] == list(ConnectorGateCheckName)
    assert contract.checks[6].shadow_polls == 3


def test_an_action_change_with_the_owner_approval_is_promoted() -> None:
    """Scripts have no shadow (K7), so the shadow check is waived."""
    gate = connector_promotion_allowed(ADMIN2, ACTION_VERSION, promote(ACTION_VERSION))
    assert gate.allowed, gate.refusal
    assert gate.owner_approval_required is True
    assert gate.check(C.OWNER_APPROVAL).approval_id == OWNER_APPROVAL.approval_id
    assert gate.check(C.SHADOW).waived


def test_the_preview_counts_every_completed_shadow_and_the_version_hashes() -> None:
    gate = connector_promotion_allowed(ADMIN2, READ_VERSION)
    assert gate.allowed
    assert not connector_promotion_allowed(ADMIN1, READ_VERSION).allowed


@pytest.mark.parametrize(
    ("promoter", "facts", "refusal"),
    [
        (ADMIN1, replace(READ_VERSION, deployed_by="admin3"), G.OWN_COMMIT),
        (
            ADMIN3,
            replace(READ_VERSION, contributor_ids=frozenset({"admin1", "admin3"})),
            G.OWN_CONTRIBUTION,
        ),
        (ADMIN3, replace(READ_VERSION, deployed_by="admin3"), G.OWN_DEPLOYMENT),
    ],
    ids=["author", "contributor", "deployer"],
)
def test_the_author_a_contributor_and_the_deployer_cannot_promote(
    promoter: Actor, facts: ConnectorVersionFacts, refusal: ConnectorGateRefusal
) -> None:
    gate = connector_promotion_allowed(promoter, facts, promote(facts))
    assert not gate.allowed
    assert gate.check(C.FOUR_EYES).refusal is refusal
    assert gate.to_contract(facts, T0).allowed is False


@pytest.mark.parametrize("subject", [SBRUNNER, PFREI, AUDITOR, ANALYST], ids=lambda s: s.user_id)
def test_only_a_platform_admin_promotes(subject: Actor) -> None:
    assert refusal_of(READ_VERSION, C.FOUR_EYES, subject) is G.PROMOTER_NOT_ADMIN


def test_an_action_change_without_owner_approval_is_refused() -> None:
    facts = replace(ACTION_VERSION, owner_approvals=())
    gate = connector_promotion_allowed(ADMIN2, facts, promote(facts))
    assert not gate.allowed
    assert gate.refusal is G.OWNER_APPROVAL_MISSING


def test_a_stored_flag_requires_the_owner_even_if_the_diff_does_not() -> None:
    facts = replace(READ_VERSION, owner_approval_flag=True)
    assert refusal_of(facts, C.OWNER_APPROVAL) is G.OWNER_APPROVAL_MISSING


@pytest.mark.parametrize(
    ("approval", "refusal"),
    [
        (replace(OWNER_APPROVAL, approver_group_ids=frozenset({"soc-l2"})), G.OWNER_NOT_IN_TEAM),
        (replace(OWNER_APPROVAL, approver_roles=frozenset({Role.SOC_LEAD})), G.OWNER_NOT_IN_TEAM),
        (replace(OWNER_APPROVAL, approver_id="admin1"), G.OWNER_CONFLICT),
        (replace(OWNER_APPROVAL, approver_id="admin2"), G.OWNER_CONFLICT),
        (replace(OWNER_APPROVAL, compiled_sha256="f" * 64), G.OWNER_APPROVAL_STALE),
        (replace(OWNER_APPROVAL, script_hashes=frozenset()), G.OWNER_APPROVAL_STALE),
    ],
    ids=["other-team", "not-an-approver", "author", "promoter", "other-compile", "other-script"],
)
def test_the_owner_approval_binds_to_the_team_the_people_and_the_hashes(
    approval: OwnerApprovalFacts, refusal: ConnectorGateRefusal
) -> None:
    facts = replace(ACTION_VERSION, owner_approvals=(approval,))
    assert refusal_of(facts, C.OWNER_APPROVAL) is refusal


@pytest.mark.parametrize(
    "diff",
    [
        ConnectorDiffSummary(actions_added=frozenset({"endpoint.block_ioc"})),
        ConnectorDiffSummary(actions_removed=frozenset({"endpoint.isolate"})),
        ConnectorDiffSummary(implementations_changed=frozenset({"endpoint.isolate"})),
        ConnectorDiffSummary(effects_changed=frozenset({"query"})),
        ConnectorDiffSummary(risk_classes_changed=frozenset({"mail.purge"})),
        ConnectorDiffSummary(blast_radius_changed=frozenset({"endpoint.isolate"})),
        ConnectorDiffSummary(scripts_changed=frozenset({"endpoint.isolate"})),
        ConnectorDiffSummary(reads_changed=True, effects_changed=frozenset({"alerts"})),
    ],
    ids=["added", "removed", "implementation", "effect", "risk", "blast", "script", "read-effect"],
)
def test_every_action_change_needs_the_owner(diff: ConnectorDiffSummary) -> None:
    assert owner_approval_required(diff)


@pytest.mark.parametrize(
    "diff",
    [ConnectorDiffSummary(), ConnectorDiffSummary(reads_changed=True)],
    ids=["nothing", "reads"],
)
def test_a_read_only_change_needs_no_owner(diff: ConnectorDiffSummary) -> None:
    assert not owner_approval_required(diff)


def approve(subject: Actor, facts: ConnectorVersionFacts) -> ConnectorDecision:
    return owner_approval_allowed(
        subject,
        facts,
        content_sha256=CONTENT,
        compiled_sha256=COMPILED,
        script_hashes={SCRIPT},
    )


def test_who_gives_the_owner_approval() -> None:
    facts = replace(ACTION_VERSION, owner_approvals=())
    assert approve(SBRUNNER, facts)
    cases = [
        (ADMIN2, facts, R.NO_RULE),
        (AUDITOR, facts, R.NO_RULE),
        (person("mhess", Role.APPROVER, groups=frozenset({"finance"})), facts, R.OWNER_NOT_IN_TEAM),
        (
            person("admin1", Role.APPROVER, groups=frozenset({OWNER_GROUP})),
            facts,
            R.OWNER_CONFLICT,
        ),
        (SBRUNNER, replace(facts, status=ConnectorVersionStatus.VALIDATED), R.NOT_IN_TEST),
        (SBRUNNER, replace(READ_VERSION, owner_approvals=()), R.OWNER_APPROVAL_NOT_REQUIRED),
    ]
    for subject, version, refusal in cases:
        assert approve(subject, version).refusal is refusal, subject.user_id
    stale = owner_approval_allowed(
        SBRUNNER, facts, content_sha256=CONTENT, compiled_sha256="f" * 64, script_hashes={SCRIPT}
    )
    assert stale.refusal is R.HASH_MISMATCH


@pytest.mark.parametrize(
    ("facts", "refusal"),
    [
        (replace(READ_VERSION, compiled_sha256=None), G.NOT_VALIDATED),
        (
            replace(READ_VERSION, checks=sync_checks(failed=ConnectorCheckKind.SCHEMA)),
            G.NOT_VALIDATED,
        ),
        (replace(READ_VERSION, status=ConnectorVersionStatus.VALIDATED), G.NOT_IN_TEST),
        (replace(READ_VERSION, promotable=False), G.NOT_PROMOTABLE),
        (replace(READ_VERSION, connector_id="cyberark"), G.NOT_PROMOTABLE),
    ],
    ids=["not-compiled", "schema-failed", "validated-only", "no-test-model", "tier0"],
)
def test_the_schema_check(facts: ConnectorVersionFacts, refusal: ConnectorGateRefusal) -> None:
    assert refusal_of(facts, C.SCHEMA) is refusal


@pytest.mark.parametrize(
    "changes",
    [
        {"commit_sha": "6a1d7b8f2c3e4d5a6b7c8d9e0f1a2b3c4d5e6f70"},
        {"content_sha256": "f" * 64},
        {"compiled_sha256": "f" * 64},
        {"script_hashes": []},
    ],
    ids=["commit", "content", "compiled", "scripts"],
)
def test_the_promoter_confirms_exactly_the_hashes(changes: dict[str, object]) -> None:
    body = promote(ACTION_VERSION, **changes)
    assert refusal_of(ACTION_VERSION, C.SCHEMA, confirmed=body) is G.HASH_MISMATCH


def test_kinds_guardrails_and_replay_run_on_exactly_this_compiled_hash() -> None:
    other = sync_checks(compiled="f" * 64)
    assert refusal_of(replace(READ_VERSION, checks=other), C.KINDS) is G.KINDS_MISSING
    failed = sync_checks(failed=ConnectorCheckKind.KINDS)
    assert refusal_of(replace(READ_VERSION, checks=failed), C.KINDS) is G.KINDS_FAILED
    stale = replace(READ_VERSION, test_runs=(load_test_run(compiled_sha256="f" * 64),))
    assert refusal_of(stale, C.GUARDRAILS) is G.GUARDRAILS_MISSING
    assert refusal_of(stale, C.REPLAY) is G.REPLAY_MISSING
    broken = replace(
        READ_VERSION,
        test_runs=(load_test_run(status=ConnectorRunStatus.FAILED, guardrail_failures=1),),
    )
    assert refusal_of(broken, C.GUARDRAILS) is G.GUARDRAILS_FAILED


def test_the_last_replay_run_counts_and_scripts_need_full_coverage() -> None:
    later_failure = replace(
        READ_VERSION,
        test_runs=(
            load_test_run(),
            load_test_run(
                "00000000-0000-4000-8000-0000000000e2",
                status=ConnectorRunStatus.FAILED,
                started=T0 + timedelta(minutes=5),
                tests_failed=1,
                failed_test_ids=("replay:alerts",),
            ),
        ),
    )
    gate = connector_promotion_allowed(ADMIN2, later_failure, promote(later_failure))
    assert gate.check(C.REPLAY).refusal is G.REPLAY_FAILED
    assert gate.check(C.REPLAY).failed_test_ids == ["replay:alerts"]
    short = replace(ACTION_VERSION, test_runs=(load_test_run(script_coverage_percent=97.0),))
    assert refusal_of(short, C.REPLAY) is G.COVERAGE_INSUFFICIENT


def test_every_non_get_read_needs_a_passing_purity_proof() -> None:
    needs = replace(ACTION_VERSION, purity_required=frozenset({"query", "action"}))
    gate = connector_promotion_allowed(ADMIN2, needs, promote(needs))
    assert gate.check(C.READ_PURITY).refusal is G.PURITY_MISSING
    assert gate.check(C.READ_PURITY).request_names == ["action", "query"]
    proven = replace(
        needs,
        scenario_runs=(
            *needs.scenario_runs,
            scenario_run(
                "00000000-0000-4000-8000-0000000000d3",
                ConnectorScenarioCheck.READ_PURITY,
                requests=frozenset({"query", "action"}),
            ),
        ),
    )
    assert refusal_of(proven, C.READ_PURITY) is None
    broken = replace(
        proven,
        scenario_runs=(
            *proven.scenario_runs,
            scenario_run(
                "00000000-0000-4000-8000-0000000000d4",
                ConnectorScenarioCheck.READ_PURITY,
                status=ConnectorRunStatus.FAILED,
                started=T0 + timedelta(minutes=5),
                requests=frozenset({"query"}),
            ),
        ),
    )
    assert refusal_of(broken, C.READ_PURITY) is G.PURITY_FAILED


def test_every_generated_check_and_scenario_passed_last() -> None:
    missing = replace(
        READ_VERSION,
        generated_checks=frozenset(
            {ConnectorScenarioCheck.ERROR_MAPPING, ConnectorScenarioCheck.TARGET_CONFINEMENT}
        ),
    )
    gate = connector_promotion_allowed(ADMIN2, missing, promote(missing))
    assert gate.check(C.SCENARIOS).refusal is G.SCENARIOS_MISSING
    assert gate.check(C.SCENARIOS).scenario_ids_missing == ["target_confinement"]
    changed = replace(
        READ_VERSION, scenarios=frozenset({AuthorScenario(SCENARIO.scenario_id, "0" * 64)})
    )
    assert refusal_of(changed, C.SCENARIOS) is G.SCENARIOS_MISSING
    later_failure = replace(
        READ_VERSION,
        scenario_runs=(
            *READ_VERSION.scenario_runs,
            scenario_run(
                "00000000-0000-4000-8000-0000000000d5",
                ConnectorScenarioCheck.AUTHOR_SCENARIO,
                status=ConnectorRunStatus.FAILED,
                started=T0 + timedelta(minutes=5),
                scenario=SCENARIO,
            ),
        ),
    )
    assert refusal_of(later_failure, C.SCENARIOS) is G.SCENARIOS_FAILED


def test_a_read_change_needs_three_reviewed_read_shadow_polls() -> None:
    short = replace(READ_VERSION, shadow_runs=(replace(READ_SHADOW, polls=2),))
    assert refusal_of(short, C.SHADOW) is G.SHADOW_INSUFFICIENT
    unseen = promote(READ_VERSION, reviewed_shadow_run_ids=[])
    assert refusal_of(READ_VERSION, C.SHADOW, confirmed=unseen) is G.SHADOW_NOT_REVIEWED
    against_old = replace(READ_VERSION, prod_version=3)
    assert refusal_of(against_old, C.SHADOW) is G.SHADOW_INSUFFICIENT
    missing = replace(READ_VERSION, shadow_runs=(replace(READ_SHADOW, missing=4),))
    assert refusal_of(missing, C.SHADOW) is G.SHADOW_MISSING_UNCONFIRMED
    confirmed = promote(missing, missing_confirmed=True)
    assert refusal_of(missing, C.SHADOW, confirmed=confirmed) is None


def test_the_shadow_is_waived_for_a_first_promotion() -> None:
    first = replace(READ_VERSION, prod_version=None, shadow_runs=())
    gate = connector_promotion_allowed(ADMIN2, first, promote(first))
    assert gate.check(C.SHADOW).waived


def test_a_declarative_action_change_needs_its_plan_shadow_reviewed() -> None:
    plan = ConnectorShadowRunFacts(
        "00000000-0000-4000-8000-0000000000f2",
        ConnectorShadowKind.PLAN,
        ConnectorShadowStatus.COMPLETED,
        prod_version=1,
        plan_runs=2,
    )
    diff = ConnectorDiffSummary(
        implementations_changed=frozenset({"endpoint.release_isolation"}),
        declarative_actions_changed=frozenset({"endpoint.release_isolation"}),
    )
    facts = replace(ACTION_VERSION, diff=diff, shadow_runs=(plan,))
    assert refusal_of(facts, C.SHADOW) is G.PLAN_SHADOW_NOT_REVIEWED
    seen = promote(facts, reviewed_shadow_run_ids=[plan.run_id])
    assert refusal_of(facts, C.SHADOW, confirmed=seen) is None
    none_ran = replace(facts, shadow_runs=(replace(plan, plan_runs=0),))
    assert refusal_of(none_ran, C.SHADOW) is None


@pytest.mark.parametrize(
    ("dependency", "refusal"),
    [
        (
            ConnectorDependency(
                kind=ConnectorDependencyKind.ACTION_IN_USE,
                action_id="endpoint.isolate",
                playbook_id="credential-stealer-response",
            ),
            G.ACTION_IN_USE,
        ),
        (
            ConnectorDependency(
                kind=ConnectorDependencyKind.AUTOMATION_RISK_RAISED,
                action_id="mail.purge",
                automation_rule_id="purge-reported-phish",
            ),
            G.AUTOMATION_RISK_RAISED,
        ),
    ],
)
def test_cross_domain_dependencies_refuse_the_promotion(
    dependency: ConnectorDependency, refusal: ConnectorGateRefusal
) -> None:
    facts = replace(ACTION_VERSION, dependencies=(dependency,))
    gate = connector_promotion_allowed(ADMIN2, facts, promote(facts))
    assert gate.check(C.DEPENDENCIES).refusal is refusal
    assert gate.check(C.DEPENDENCIES).dependencies == [dependency]


@pytest.mark.parametrize(
    ("facts", "body", "refusal"),
    [
        (replace(READ_VERSION, justification=None), None, G.JUSTIFICATION_MISSING),
        (replace(READ_VERSION, justification="Too short."), None, G.JUSTIFICATION_MISSING),
        (
            replace(READ_VERSION, justification="Two lines of reasons:\nthe second one."),
            None,
            G.JUSTIFICATION_MISSING,
        ),
        (
            READ_VERSION,
            promote(READ_VERSION).model_copy(update={"justification": "Too short."}),
            G.JUSTIFICATION_MISSING,
        ),
        (
            READ_VERSION,
            promote(READ_VERSION).model_copy(update={"justification": "x" * 2001}),
            G.JUSTIFICATION_MISSING,
        ),
        (READ_VERSION, promote(READ_VERSION), None),
    ],
    ids=["none", "short", "control", "promoter-short", "promoter-long", "given"],
)
def test_the_justification(
    facts: ConnectorVersionFacts,
    body: ConnectorPromote | None,
    refusal: ConnectorGateRefusal | None,
) -> None:
    assert refusal_of(facts, C.JUSTIFICATION, confirmed=body) is refusal


def test_the_justification_check_names_the_deploy_justification() -> None:
    gate = connector_promotion_allowed(ADMIN2, READ_VERSION, promote(READ_VERSION))
    assert gate.check(C.JUSTIFICATION).passed
    assert gate.check(C.JUSTIFICATION).justification == JUSTIFICATION
    preview = connector_promotion_allowed(ADMIN2, READ_VERSION)
    assert preview.check(C.JUSTIFICATION).justification == JUSTIFICATION


def test_a_gate_without_facts_fails_closed() -> None:
    nothing = ConnectorVersionFacts(
        connector_id="defender-xdr",
        version=2,
        status=ConnectorVersionStatus.IN_TEST,
        commit_sha=COMMIT,
        content_sha256=CONTENT,
        compiled_sha256=COMPILED,
        author_id="admin1",
        diff=READ_CHANGE,
        prod_version=1,
    )
    gate = connector_promotion_allowed(ADMIN2, nothing)
    failed = {c.name for c in gate.checks if not c.passed}
    assert failed == {
        C.SCHEMA,
        C.KINDS,
        C.GUARDRAILS,
        C.REPLAY,
        C.SCENARIOS,
        C.SHADOW,
        C.LINT,
        C.JUSTIFICATION,
    }
    assert gate.to_contract(nothing, T0).allowed is False


DEGRADED = ConnectorRollbackFacts(
    prod_version=2,
    prod_status=ConnectorVersionStatus.DEGRADED,
    previous_version=1,
    restore_previous=RestorePrevious.ALLOWED,
    previous_passes_today=True,
)


def test_any_admin_rolls_back_a_degraded_version_to_the_previous_one() -> None:
    for admin in (ADMIN1, ADMIN2):
        assert connector_rollback_allowed(admin, DEGRADED, from_version=2, to_version=1)


@pytest.mark.parametrize(
    ("subject", "facts", "versions", "refusal"),
    [
        (
            ADMIN1,
            replace(DEGRADED, prod_status=ConnectorVersionStatus.IN_PROD),
            (2, 1),
            R.NOT_DEGRADED,
        ),
        (
            ADMIN1,
            replace(DEGRADED, prod_version=3, previous_version=2),
            (3, 1),
            R.NOT_IMMEDIATE_PREDECESSOR,
        ),
        (
            ADMIN1,
            replace(DEGRADED, restore_previous=RestorePrevious.BLOCKED),
            (2, 1),
            R.RESTORE_BLOCKED,
        ),
        (ADMIN1, replace(DEGRADED, previous_passes_today=False), (2, 1), R.PREVIOUS_FAILS_CHECKS),
        (ADMIN1, replace(DEGRADED, previous_version=None), (2, 1), R.NO_PREVIOUS_VERSION),
        (ADMIN1, DEGRADED, (3, 1), R.VERSION_MISMATCH),
        (PFREI, DEGRADED, (2, 1), R.NO_RULE),
        (AUDITOR, DEGRADED, (2, 1), R.NO_RULE),
    ],
    ids=[
        "not-degraded",
        "not-predecessor",
        "restore-blocked",
        "previous-fails-today",
        "no-previous",
        "stale-view",
        "soc-lead",
        "auditor",
    ],
)
def test_a_rollback_is_bounded(
    subject: Actor,
    facts: ConnectorRollbackFacts,
    versions: tuple[int, int],
    refusal: ConnectorRefusal,
) -> None:
    decision = connector_rollback_allowed(
        subject, facts, from_version=versions[0], to_version=versions[1]
    )
    assert decision.refusal is refusal


def test_a_platform_admin_or_soc_lead_marks_the_prod_version_degraded() -> None:
    assert mark_degraded_allowed(PFREI, ConnectorVersionStatus.IN_PROD)
    assert mark_degraded_allowed(ADMIN1, ConnectorVersionStatus.IN_PROD)
    assert mark_degraded_allowed(ANALYST, ConnectorVersionStatus.IN_PROD).refusal is R.NO_RULE
    in_test = mark_degraded_allowed(PFREI, ConnectorVersionStatus.IN_TEST)
    assert in_test.refusal is R.NOT_IN_PROD


STOP_ID = "00000000-0000-4000-8000-0000000000b1"
STOPPED = ConnectorStopFacts(stop_activation_id=STOP_ID, stopped_by="pfrei")


def test_the_emergency_stop_and_its_resume_by_another_person() -> None:
    assert stop_allowed(PFREI, ConnectorStopFacts())
    assert stop_allowed(ADMIN1, ConnectorStopFacts())
    assert stop_allowed(ANALYST, ConnectorStopFacts()).refusal is R.NO_RULE
    assert stop_allowed(AUDITOR, ConnectorStopFacts()).refusal is R.NO_RULE
    assert stop_allowed(ADMIN1, STOPPED).refusal is R.ALREADY_STOPPED
    assert resume_allowed(PFREI, STOPPED, stop_activation_id=STOP_ID).refusal is R.SAME_PERSON
    assert resume_allowed(ADMIN1, STOPPED, stop_activation_id=STOP_ID)
    other = person("mmeier", Role.SOC_LEAD)
    assert resume_allowed(other, STOPPED, stop_activation_id=STOP_ID)
    stale = resume_allowed(
        ADMIN1, STOPPED, stop_activation_id="00000000-0000-4000-8000-0000000000b2"
    )
    assert stale.refusal is R.STOP_MISMATCH
    running = resume_allowed(ADMIN1, ConnectorStopFacts(), stop_activation_id=STOP_ID)
    assert running.refusal is R.NOT_STOPPED
    assert resume_allowed(ANALYST, STOPPED, stop_activation_id=STOP_ID).refusal is R.NO_RULE


EXPECTED_ROLES: dict[Action, frozenset[Role]] = {
    A.CONNECTOR_READ: frozenset({Role.PLATFORM_ADMIN, Role.SOC_LEAD, Role.AUDITOR}),
    A.CONNECTOR_SYNC: frozenset({Role.PLATFORM_ADMIN}),
    A.CONNECTOR_DEPLOY: frozenset({Role.PLATFORM_ADMIN}),
    A.CONNECTOR_TEST_RUN: frozenset({Role.PLATFORM_ADMIN}),
    A.CONNECTOR_PROMOTE: frozenset({Role.PLATFORM_ADMIN}),
    A.CONNECTOR_ROLLBACK: frozenset({Role.PLATFORM_ADMIN}),
    A.CONNECTOR_MARK_DEGRADED: frozenset({Role.PLATFORM_ADMIN, Role.SOC_LEAD}),
    A.CONNECTOR_EMERGENCY_STOP: frozenset({Role.PLATFORM_ADMIN, Role.SOC_LEAD}),
    A.CONNECTOR_APPROVE_OWNER: frozenset({Role.APPROVER}),
    A.CONNECTOR_EVIDENCE_READ: frozenset({Role.PLATFORM_ADMIN, Role.AUDITOR}),
}
"""ADR 0018 section 8, "Roles and actions": the connector.* rows of RULES (K17)."""


def test_the_connector_rules_are_exactly_those_of_the_adr() -> None:
    assert set(EXPECTED_ROLES) == CONNECTOR_ACTIONS
    assert {a for a in Action if a.value.startswith("connector.")} == CONNECTOR_ACTIONS
    for action, roles in EXPECTED_ROLES.items():
        granted = frozenset(role for role, rules in RULES.items() if action in rules)
        assert granted == roles, action


@pytest.mark.parametrize("action", sorted(CONNECTOR_ACTIONS), ids=str)
def test_an_auditor_reads_and_cannot_mutate(action: Action) -> None:
    kind = (
        ResourceKind.CONNECTOR
        if action in (A.CONNECTOR_SYNC, A.CONNECTOR_ROLLBACK, A.CONNECTOR_EMERGENCY_STOP)
        else ResourceKind.CONNECTOR_VERSION
    )
    decision = can(AUDITOR, action, Resource(kind=kind, id="defender-xdr"))
    assert decision.allowed is (action not in MUTATING_CONNECTOR_ACTIONS)


def test_an_auditor_can_neither_promote_roll_back_stop_nor_approve() -> None:
    assert refusal_of(READ_VERSION, C.FOUR_EYES, AUDITOR) is G.PROMOTER_NOT_ADMIN
    assert connector_rollback_allowed(AUDITOR, DEGRADED, from_version=2, to_version=1).refusal
    assert stop_allowed(AUDITOR, ConnectorStopFacts()).refusal is R.NO_RULE
    assert approve(AUDITOR, ACTION_VERSION).refusal is R.NO_RULE


def test_analysts_and_employees_get_no_connector_action() -> None:
    for role in (Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.EMPLOYEE):
        assert not CONNECTOR_ACTIONS & set(RULES[role]), role


def test_every_connector_route_names_its_action_and_every_mutation_its_audit_event() -> None:
    routes = {r.operation_id: r for r in ROUTES if r.tag == "connectors"}
    assert set(CONNECTOR_ROUTE_ACTIONS) == set(routes)
    mutating = {op for op, r in routes.items() if r.method != "GET"}
    assert mutating <= set(AUDITED)
    assert set(AUDITED) - mutating == {"getConnectorEvidence"}
    for operation, action in CONNECTOR_ROUTE_ACTIONS.items():
        assert (routes[operation].method == "GET") is (action not in MUTATING_CONNECTOR_ACTIONS)
