"""The rules of notebooks and capabilities (NB-002, ADR 0021 section 6, backlog section 5).

**Gate parity**: for every value of ``PromotionRefusal`` (flows) and of
``ConnectorGateRefusal`` (connectors), a notebook of a kind where the refusal applies gets
exactly that refusal from ``notebook_promotion_allowed``, and so does every new value of
``NotebookGateRefusal``. A value without a case fails the test.
"""

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum

import pytest

from vibesoar_contracts.config import RestorePrevious
from vibesoar_contracts.connector_content import (
    ConnectorCheckKind,
    ConnectorDependency,
    ConnectorDependencyKind,
    ConnectorGateRefusal,
    ConnectorRefusal,
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorTestEnvironment,
    ConnectorVersionStatus,
)
from vibesoar_contracts.content_tests import (
    PromotionRefusal,
    ScenarioEnvironment,
    ScenarioRunStatus,
    ShadowRunStatus,
)
from vibesoar_contracts.enums import Capability, Role
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.notebooks import (
    AUDIT_EVENTS,
    GATE_CHECKS,
    GATE_REFUSALS_INHERITED,
    CapabilitySwitch,
    CapabilitySwitchMode,
    EquivalenceRunStatus,
    NotebookGateCheckName,
    NotebookGateRefusal,
    NotebookKind,
    NotebookPromote,
    NotebookRefusal,
    ShadowWaiverStatus,
)
from vibesoar_contracts.routes import ROUTES
from vibesoar_policy import BASELINE, Action, Actor, Resource, ResourceKind, can
from vibesoar_policy.active import use_policy
from vibesoar_policy.connectors import (
    AuthorScenario,
    CheckFacts,
    ConnectorDiffSummary,
    ConnectorRollbackFacts,
    ConnectorScenarioRunFacts,
    ConnectorShadowRunFacts,
    ConnectorTestRunFacts,
    ConnectorVersionFacts,
    OwnerApprovalFacts,
    ScriptHashFacts,
)
from vibesoar_policy.engine import ACTION_KINDS, RULES
from vibesoar_policy.lint import LintFacts, LintFindingFacts, LintWaiverFacts
from vibesoar_policy.model import (
    ContentTestFacts,
    FlowVersionFacts,
    ScenarioFacts,
    ScenarioRunFacts,
    ShadowRunFacts,
)
from vibesoar_policy.notebooks import (
    AUDITED,
    CAPABILITY_ACTIONS,
    MUTATING_ACTIONS,
    NOTEBOOK_ACTIONS,
    NOTEBOOK_ROUTE_ACTIONS,
    OWNER_APPROVAL_KINDS,
    READ_ACTIONS,
    CapabilitySwitchFacts,
    EquivalenceRunFacts,
    NotebookDiffSummary,
    NotebookGateResult,
    NotebookVersionFacts,
    OwnerTeamFacts,
    RequestShadowRunFacts,
    ShadowWaiverFacts,
    SourceStopFacts,
    capability_switch_allowed,
    endpoint_pair,
    equivalence_run_allowed,
    notebook_mark_degraded_allowed,
    notebook_owner_approval_allowed,
    notebook_promotion_allowed,
    notebook_rollback_allowed,
    owner_approval_required,
    owner_team_refusal,
    source_resume_allowed,
    source_stop_allowed,
)

A = Action
K = NotebookKind
N = NotebookGateCheckName
G = NotebookGateRefusal
R = NotebookRefusal
T0 = datetime(2026, 11, 6, 9, 0, tzinfo=UTC)
COMMIT = "5f0c6a7e1b2d3c4f5a6b7c8d9e0f1a2b3c4d5e6f"
NOTEBOOK_SHA = "a1" * 32
TEST_SHA = "a3" * 32
REQUESTS_SHA = "a4" * 32
COMPILED = "b2" * 32
OTHER = "f0" * 32
JUSTIFICATION = "Defender for Endpoint alerts as a Bronze notebook, bank change CHG-48300."
PROMOTION = "Shadow reviewed: every item the same as PROD, CHG-48300 approved by the CAB."
OWNER_GROUP = "ciso-office"
DETECTION_TEAMS = frozenset({"soc-l1", "soc-l2"})
"""The assignment groups of detection (``vibesoar_db.seed.demo.org``)."""
OWNER_TEAM = OwnerTeamFacts(
    in_force=OWNER_GROUP, declared=OWNER_GROUP, known=DETECTION_TEAMS | {OWNER_GROUP}
)
"""Today's group for every capability (ADR 0024 M1), declared at the version's commit."""
SHADOW_ID = "00000000-0000-4000-8000-0000000000f1"
PLAN_ID = "00000000-0000-4000-8000-0000000000f2"
RUN_ID = "00000000-0000-4000-8000-0000000000e9"
APPROVAL_ID = "00000000-0000-4000-8000-0000000000a1"
STOP_ID = "00000000-0000-4000-8000-0000000000c1"


def person(user_id: str, *roles: Role, groups: frozenset[str] = frozenset()) -> Actor:
    return Actor(user_id=user_id, roles=frozenset(roles), group_ids=groups)


ADMIN1 = person("admin1", Role.PLATFORM_ADMIN)
"""The author and the deployer of every version below."""
ADMIN2 = person("admin2", Role.PLATFORM_ADMIN)
ADMIN3 = person("admin3", Role.PLATFORM_ADMIN)
CONTRIBUTOR = person("admin4", Role.PLATFORM_ADMIN)
SBRUNNER = person("sbrunner", Role.APPROVER, groups=frozenset({OWNER_GROUP}))
PFREI = person("pfrei", Role.SOC_LEAD, Role.ANALYST_L2)
LEAD2 = person("mhuber", Role.SOC_LEAD)
AUDITOR = person("auditor1", Role.AUDITOR)
ANALYST = person("rkeller", Role.ANALYST_L2)


SCENARIOS = (ScenarioFacts("alert-to-signal", "e1" * 32), ScenarioFacts("noise-ignored", "e2" * 32))


def flow_content(*, batches: int = 3) -> ContentTestFacts:
    return ContentTestFacts(
        version=2,
        scenarios=SCENARIOS,
        scenario_runs=tuple(
            ScenarioRunFacts(
                s.scenario_id,
                s.sha256,
                COMMIT,
                ScenarioEnvironment.TEST,
                ScenarioRunStatus.PASSED,
                T0,
            )
            for s in SCENARIOS
        ),
        shadow_runs=(ShadowRunFacts(SHADOW_ID, 2, 1, ShadowRunStatus.COMPLETED, batches),),
        prod_version=1,
    )


CLEAN_LINT = LintFacts(version_ref="00000000-0000-4000-8000-0000000000c9", evaluated_at=T0)
"""AN-071: a version whose content has no lint finding."""
LINT_SECRET = LintFindingFacts("a1" * 32, "KL-12", "cell2:line4", blocking=True, waivable=True)
BLOCKED_LINT = replace(CLEAN_LINT, content_hashes=frozenset({"a1" * 32}), findings=(LINT_SECRET,))
"""A blocking finding without a waiver."""
WAIVED_LINT = replace(
    BLOCKED_LINT,
    waivers=(
        LintWaiverFacts(
            waiver_id="00000000-0000-4000-8000-0000000000c8",
            status=ShadowWaiverStatus.APPROVED,
            version_ref=CLEAN_LINT.version_ref,
            content_sha256=LINT_SECRET.content_sha256,
            rule_id=LINT_SECRET.rule_id,
            location=LINT_SECRET.location,
            requested_by="admin3",
            requested_at=T0,
            expires_at=T0 + timedelta(days=30),
            decided_by="admin2",
            decided_at=T0 + timedelta(hours=1),
        ),
    ),
)
"""The finding waived: requested by ``admin3``, approved by ``admin2``."""
NO_BANK_RULES = replace(CLEAN_LINT, available=False, bank_rules_unavailable=True)
"""AN-074's ``lint`` domain has no loaded version: every promotion is refused."""


def flow_facts(content: ContentTestFacts | None = None) -> FlowVersionFacts:
    return FlowVersionFacts(
        author_id="admin1",
        author_is_platform_admin=True,
        status=FlowVersionStatus.IN_TEST,
        commit_sha=COMMIT,
        notebook_sha256=NOTEBOOK_SHA,
        test_sha256=TEST_SHA,
        test_passed=True,
        tests_run=6,
        tests_failed=0,
        coverage_percent=100.0,
        contributor_ids=frozenset({"admin1"}),
        contributors_are_admins=True,
        content_tests=content,
        deployed_by="admin1",
        clean_test_run=True,
    )


def sync_checks(
    *, failed: ConnectorCheckKind | None = None, missing: ConnectorCheckKind | None = None
) -> tuple[CheckFacts, ...]:
    return tuple(
        CheckFacts(
            kind,
            passed=kind is not failed,
            compiled_sha256=None
            if kind in (ConnectorCheckKind.SCHEMA, ConnectorCheckKind.COMPILE)
            else COMPILED,
        )
        for kind in ConnectorCheckKind
        if kind is not missing
    )


def scenario_run(
    run: str,
    check: ConnectorScenarioCheck,
    *,
    status: ConnectorRunStatus = ConnectorRunStatus.PASSED,
    scenario: AuthorScenario | None = None,
    requests: frozenset[str] = frozenset(),
) -> ConnectorScenarioRunFacts:
    return ConnectorScenarioRunFacts(
        run_id=f"00000000-0000-4000-8000-0000000000{run}",
        check=check,
        commit_sha=COMMIT,
        status=status,
        started_at=T0,
        scenario_id=None if scenario is None else scenario.scenario_id,
        scenario_sha256=None if scenario is None else scenario.sha256,
        request_names=requests,
    )


AUTHOR_SCENARIO = AuthorScenario("alerts-since-cursor", "e3" * 32)
TEST_RUN = ConnectorTestRunFacts(
    run_id="00000000-0000-4000-8000-0000000000b1",
    environment=ConnectorTestEnvironment.TEST,
    status=ConnectorRunStatus.PASSED,
    compiled_sha256=COMPILED,
    started_at=T0,
)
READ_SHADOW = ConnectorShadowRunFacts(
    SHADOW_ID, ConnectorShadowKind.READ, ConnectorShadowStatus.COMPLETED, prod_version=1, polls=3
)
CONNECTOR = ConnectorVersionFacts(
    connector_id="defender-endpoint",
    version=2,
    status=ConnectorVersionStatus.IN_TEST,
    commit_sha=COMMIT,
    content_sha256=NOTEBOOK_SHA,
    compiled_sha256=COMPILED,
    author_id="admin1",
    contributor_ids=frozenset({"admin1"}),
    deployed_by="admin1",
    justification=JUSTIFICATION,
    promotable=True,
    owner_approval_flag=False,
    checks=sync_checks(),
    test_runs=(TEST_RUN,),
    generated_checks=frozenset({ConnectorScenarioCheck.ERROR_MAPPING}),
    scenarios=frozenset({AUTHOR_SCENARIO}),
    scenario_runs=(
        scenario_run("d1", ConnectorScenarioCheck.ERROR_MAPPING),
        scenario_run("d2", ConnectorScenarioCheck.AUTHOR_SCENARIO, scenario=AUTHOR_SCENARIO),
    ),
    prod_version=1,
    shadow_runs=(READ_SHADOW,),
    owner_group=OWNER_GROUP,
)
OWNER_APPROVAL = OwnerApprovalFacts(
    approval_id=APPROVAL_ID,
    approver_id="sbrunner",
    approver_roles=frozenset({Role.APPROVER}),
    approver_group_ids=frozenset({OWNER_GROUP}),
    content_sha256=NOTEBOOK_SHA,
    compiled_sha256=COMPILED,
)
ACT_CHECKS = frozenset(
    {
        ConnectorScenarioCheck.ERROR_MAPPING,
        ConnectorScenarioCheck.TARGET_CONFINEMENT,
        ConnectorScenarioCheck.IDEMPOTENCY,
    }
)
ACT_CONNECTOR = replace(
    CONNECTOR,
    generated_checks=ACT_CHECKS,
    scenario_runs=(
        scenario_run("d1", ConnectorScenarioCheck.ERROR_MAPPING),
        scenario_run("d2", ConnectorScenarioCheck.AUTHOR_SCENARIO, scenario=AUTHOR_SCENARIO),
        scenario_run("d3", ConnectorScenarioCheck.TARGET_CONFINEMENT),
        scenario_run("d4", ConnectorScenarioCheck.IDEMPOTENCY),
    ),
    shadow_runs=(),
    owner_approvals=(OWNER_APPROVAL,),
)
EQUIVALENCE = EquivalenceRunFacts(
    RUN_ID, Capability.DETECTION, 2, EquivalenceRunStatus.PASSED, "admin3", T0
)


def facts(kind: NotebookKind) -> NotebookVersionFacts:
    """A version of ``kind`` that passes every check for ``ADMIN2``."""
    match kind:
        case K.BRONZE_INTAKE:
            return NotebookVersionFacts(
                notebook_id="detection/bronze-defender-endpoint",
                kind=kind,
                version=2,
                commit_sha=COMMIT,
                notebook_sha256=NOTEBOOK_SHA,
                test_sha256=TEST_SHA,
                flow=flow_facts(),
                connector=CONNECTOR,
                requests_sha256=REQUESTS_SHA,
                justification=JUSTIFICATION,
                owner_team=OWNER_TEAM,
                lint=CLEAN_LINT,
            )
        case K.BRONZE_REQUESTS:
            return replace(
                facts(K.BRONZE_INTAKE),
                notebook_id="detection/bronze-defender-endpoint-requests",
                kind=kind,
                connector=replace(CONNECTOR, shadow_runs=()),
                request_shadow_runs=(
                    RequestShadowRunFacts(SHADOW_ID, ConnectorShadowStatus.COMPLETED, 2, 1, 3),
                ),
            )
        case K.ACT:
            return replace(
                facts(K.BRONZE_INTAKE),
                notebook_id="detection/act-defender-endpoint-endpoint-isolate",
                kind=kind,
                connector=ACT_CONNECTOR,
                action_id="endpoint.isolate",
            )
        case K.SILVER | K.GOLD | K.DECIDE | K.ENRICH:
            ids = {
                K.SILVER: "detection/silver-defender-endpoint",
                K.GOLD: "detection/gold",
                K.DECIDE: "ueba/decide-ueba-user-risk",
                K.ENRICH: "ticketing/enrich-service-context",
            }
            return NotebookVersionFacts(
                notebook_id=ids[kind],
                kind=kind,
                version=2,
                commit_sha=COMMIT,
                notebook_sha256=NOTEBOOK_SHA,
                test_sha256=TEST_SHA,
                flow=flow_facts(flow_content()),
                justification=JUSTIFICATION,
                decision_outcomes=frozenset({"low", "high"}) if kind is K.DECIDE else None,
                equivalence_runs=(EQUIVALENCE,) if kind is K.GOLD else (),
                lint=CLEAN_LINT,
            )
    raise AssertionError(kind)


def promote(f: NotebookVersionFacts, **changes: object) -> NotebookPromote:
    """The promoter's body for ``f``: its hashes, every shadow run, a justification."""
    body: dict[str, object] = {
        "commitSha": f.commit_sha,
        "notebookSha256": f.notebook_sha256,
        "testSha256": f.test_sha256,
        "requestsSha256": f.requests_sha256,
        "reviewedShadowRunIds": [SHADOW_ID, PLAN_ID],
        "equivalenceRunId": RUN_ID if f.kind is K.GOLD else None,
        "justification": PROMOTION,
        "restorePrevious": RestorePrevious.ALLOWED,
        **changes,
    }
    return NotebookPromote.model_validate(body)


def gate(
    subject: Actor, f: NotebookVersionFacts, confirmed: NotebookPromote | None = None
) -> NotebookGateResult:
    """The promotion gate, whose every answer is a valid contract: the kind's checks, in
    order, with their evidence."""
    result = notebook_promotion_allowed(subject, f, confirmed)
    result.to_contract(f, T0)
    return result


SILVER = facts(K.SILVER)
GOLD = facts(K.GOLD)
DECIDE = facts(K.DECIDE)
BRONZE = facts(K.BRONZE_INTAKE)
REQUESTS = facts(K.BRONZE_REQUESTS)
ACT = facts(K.ACT)


def flow_of(f: NotebookVersionFacts, flow: FlowVersionFacts) -> NotebookVersionFacts:
    return replace(f, flow=flow)


def content_of(f: NotebookVersionFacts, content: ContentTestFacts) -> NotebookVersionFacts:
    return replace(f, flow=replace(f.flow, content_tests=content))


def connector_of(f: NotebookVersionFacts, connector: ConnectorVersionFacts) -> NotebookVersionFacts:
    return replace(f, connector=connector)


def checks_of(f: NotebookVersionFacts, checks: tuple[CheckFacts, ...]) -> NotebookVersionFacts:
    assert f.connector is not None
    return connector_of(f, replace(f.connector, checks=checks))


def act_approved_by(approval: OwnerApprovalFacts) -> NotebookVersionFacts:
    return connector_of(ACT, replace(ACT_CONNECTOR, owner_approvals=(approval,)))


def in_test(status: FlowVersionStatus, connector: ConnectorVersionStatus) -> NotebookVersionFacts:
    return connector_of(
        flow_of(BRONZE, replace(BRONZE.flow, status=status)),
        replace(CONNECTOR, status=connector),
    )


SCRIPT = ScriptHashFacts("endpoint.isolate", "c1" * 32, "c2" * 32)
IN_USE = ConnectorDependency(
    kind=ConnectorDependencyKind.ACTION_IN_USE,
    action_id="endpoint.isolate",
    playbook_id="credential-stealer-response",
)
RISK_RAISED = ConnectorDependency(
    kind=ConnectorDependencyKind.AUTOMATION_RISK_RAISED,
    action_id="endpoint.isolate",
    automation_rule_id="isolate-on-stealer",
)
NO_NOTEBOOK_PROMOTE = replace(
    BASELINE,
    rules={
        **BASELINE.rules,
        Role.PLATFORM_ADMIN: {
            a: s
            for a, s in BASELINE.rules[Role.PLATFORM_ADMIN].items()
            if a is not A.NOTEBOOK_PROMOTE
        },
    },
)
"""``BASELINE`` whose platform admins lack only ``notebook.promote``."""

type Case = Callable[[], tuple[Actor, NotebookVersionFacts, NotebookPromote | None]]

FLOW_CASES: dict[PromotionRefusal, Case] = {
    PromotionRefusal.TEST_INSUFFICIENT: lambda: (
        ADMIN2,
        flow_of(SILVER, replace(SILVER.flow, coverage_percent=96.5)),
        None,
    ),
    PromotionRefusal.TEST_RUN_MISSING: lambda: (
        ADMIN2,
        flow_of(SILVER, replace(SILVER.flow, clean_test_run=False)),
        None,
    ),
    PromotionRefusal.NOT_IN_TEST: lambda: (
        ADMIN2,
        flow_of(SILVER, replace(SILVER.flow, status=FlowVersionStatus.TESTED)),
        None,
    ),
    PromotionRefusal.HASH_MISMATCH: lambda: (ADMIN2, SILVER, promote(SILVER, testSha256=OTHER)),
    PromotionRefusal.SCENARIOS_MISSING: lambda: (
        ADMIN2,
        content_of(SILVER, replace(flow_content(), scenario_runs=())),
        None,
    ),
    PromotionRefusal.SCENARIOS_FAILED: lambda: (
        ADMIN2,
        content_of(
            DECIDE,
            replace(
                flow_content(),
                scenario_runs=(
                    *flow_content().scenario_runs,
                    ScenarioRunFacts(
                        SCENARIOS[0].scenario_id,
                        SCENARIOS[0].sha256,
                        COMMIT,
                        ScenarioEnvironment.TEST,
                        ScenarioRunStatus.FAILED,
                        T0 + timedelta(minutes=5),
                    ),
                ),
            ),
        ),
        None,
    ),
    PromotionRefusal.SHADOW_INSUFFICIENT: lambda: (
        ADMIN2,
        content_of(GOLD, flow_content(batches=2)),
        None,
    ),
    PromotionRefusal.SHADOW_NOT_REVIEWED: lambda: (
        ADMIN2,
        SILVER,
        promote(SILVER, reviewedShadowRunIds=[]),
    ),
    PromotionRefusal.OWN_COMMIT: lambda: (
        ADMIN1,
        replace(SILVER, flow=replace(SILVER.flow, deployed_by="admin3")),
        None,
    ),
    PromotionRefusal.OWN_DEPLOYMENT: lambda: (
        ADMIN3,
        flow_of(SILVER, replace(SILVER.flow, deployed_by="admin3")),
        None,
    ),
    PromotionRefusal.AUTHOR_NOT_ADMIN: lambda: (
        ADMIN2,
        flow_of(SILVER, replace(SILVER.flow, author_is_platform_admin=False)),
        None,
    ),
    PromotionRefusal.NO_RULE: lambda: (PFREI, SILVER, None),
    PromotionRefusal.WRONG_RESOURCE: lambda: (ADMIN2, replace(SILVER, connector=CONNECTOR), None),
    PromotionRefusal.LINT_BLOCKING: lambda: (ADMIN2, replace(SILVER, lint=BLOCKED_LINT), None),
    PromotionRefusal.LINT_UNAVAILABLE: lambda: (ADMIN2, replace(SILVER, lint=None), None),
    PromotionRefusal.LINT_CONFIG_UNAVAILABLE: lambda: (
        ADMIN2,
        replace(SILVER, lint=NO_BANK_RULES),
        None,
    ),
    PromotionRefusal.OWN_WAIVER_REQUEST: lambda: (ADMIN3, replace(SILVER, lint=WAIVED_LINT), None),
}
"""Each flow refusal on a flow kind (Silver, Gold, Decide), everything else passing."""

CONNECTOR_CASES: dict[ConnectorGateRefusal, Case] = {
    ConnectorGateRefusal.LINT_CONFIG_UNAVAILABLE: lambda: (
        ADMIN2,
        replace(BRONZE, lint=NO_BANK_RULES),
        None,
    ),
    ConnectorGateRefusal.LINT_BLOCKING: lambda: (ADMIN2, replace(BRONZE, lint=BLOCKED_LINT), None),
    ConnectorGateRefusal.LINT_UNAVAILABLE: lambda: (
        ADMIN2,
        replace(BRONZE, lint=replace(CLEAN_LINT, available=False)),
        None,
    ),
    ConnectorGateRefusal.OWN_WAIVER_REQUEST: lambda: (
        ADMIN3,
        replace(BRONZE, lint=WAIVED_LINT),
        None,
    ),
    ConnectorGateRefusal.NOT_VALIDATED: lambda: (
        ADMIN2,
        checks_of(BRONZE, sync_checks(failed=ConnectorCheckKind.SCHEMA)),
        None,
    ),
    ConnectorGateRefusal.NOT_IN_TEST: lambda: (
        ADMIN2,
        in_test(FlowVersionStatus.TESTED, ConnectorVersionStatus.VALIDATED),
        None,
    ),
    ConnectorGateRefusal.HASH_MISMATCH: lambda: (
        ADMIN2,
        BRONZE,
        promote(BRONZE, notebookSha256=OTHER),
    ),
    ConnectorGateRefusal.NOT_PROMOTABLE: lambda: (
        ADMIN2,
        connector_of(BRONZE, replace(CONNECTOR, promotable=False)),
        None,
    ),
    ConnectorGateRefusal.KINDS_MISSING: lambda: (
        ADMIN2,
        checks_of(BRONZE, sync_checks(missing=ConnectorCheckKind.KINDS)),
        None,
    ),
    ConnectorGateRefusal.KINDS_FAILED: lambda: (
        ADMIN2,
        checks_of(BRONZE, sync_checks(failed=ConnectorCheckKind.KINDS)),
        None,
    ),
    ConnectorGateRefusal.GUARDRAILS_MISSING: lambda: (
        ADMIN2,
        checks_of(REQUESTS, sync_checks(missing=ConnectorCheckKind.GUARDRAILS)),
        None,
    ),
    ConnectorGateRefusal.GUARDRAILS_FAILED: lambda: (
        ADMIN2,
        checks_of(BRONZE, sync_checks(failed=ConnectorCheckKind.GUARDRAILS)),
        None,
    ),
    ConnectorGateRefusal.REPLAY_MISSING: lambda: (
        ADMIN2,
        checks_of(BRONZE, sync_checks(missing=ConnectorCheckKind.REPLAY)),
        None,
    ),
    ConnectorGateRefusal.REPLAY_FAILED: lambda: (
        ADMIN2,
        connector_of(
            REQUESTS,
            replace(
                CONNECTOR,
                shadow_runs=(),
                test_runs=(
                    replace(TEST_RUN, tests_failed=1, failed_test_ids=("replay:advanced_hunting",)),
                ),
            ),
        ),
        None,
    ),
    ConnectorGateRefusal.COVERAGE_INSUFFICIENT: lambda: (
        ADMIN2,
        connector_of(
            ACT,
            replace(
                ACT_CONNECTOR,
                script_hashes=frozenset({SCRIPT}),
                owner_approvals=(replace(OWNER_APPROVAL, script_hashes=frozenset({SCRIPT})),),
            ),
        ),
        None,
    ),
    ConnectorGateRefusal.PURITY_MISSING: lambda: (
        ADMIN2,
        connector_of(BRONZE, replace(CONNECTOR, purity_required=frozenset({"alerts"}))),
        None,
    ),
    ConnectorGateRefusal.PURITY_FAILED: lambda: (
        ADMIN2,
        connector_of(
            BRONZE,
            replace(
                CONNECTOR,
                purity_required=frozenset({"alerts"}),
                scenario_runs=(
                    *CONNECTOR.scenario_runs,
                    scenario_run(
                        "d5",
                        ConnectorScenarioCheck.READ_PURITY,
                        status=ConnectorRunStatus.FAILED,
                        requests=frozenset({"alerts"}),
                    ),
                ),
            ),
        ),
        None,
    ),
    ConnectorGateRefusal.SCENARIOS_MISSING: lambda: (
        ADMIN2,
        connector_of(ACT, replace(ACT_CONNECTOR, scenario_runs=ACT_CONNECTOR.scenario_runs[:3])),
        None,
    ),
    ConnectorGateRefusal.SCENARIOS_FAILED: lambda: (
        ADMIN2,
        connector_of(
            BRONZE,
            replace(
                CONNECTOR,
                scenario_runs=(
                    scenario_run("d1", ConnectorScenarioCheck.ERROR_MAPPING),
                    scenario_run(
                        "d2",
                        ConnectorScenarioCheck.AUTHOR_SCENARIO,
                        scenario=AUTHOR_SCENARIO,
                        status=ConnectorRunStatus.FAILED,
                    ),
                ),
            ),
        ),
        None,
    ),
    ConnectorGateRefusal.SHADOW_INSUFFICIENT: lambda: (
        ADMIN2,
        connector_of(BRONZE, replace(CONNECTOR, shadow_runs=(replace(READ_SHADOW, polls=2),))),
        None,
    ),
    ConnectorGateRefusal.SHADOW_NOT_REVIEWED: lambda: (
        ADMIN2,
        BRONZE,
        promote(BRONZE, reviewedShadowRunIds=[]),
    ),
    ConnectorGateRefusal.SHADOW_MISSING_UNCONFIRMED: lambda: (
        ADMIN2,
        connector_of(BRONZE, replace(CONNECTOR, shadow_runs=(replace(READ_SHADOW, missing=2),))),
        None,
    ),
    ConnectorGateRefusal.PLAN_SHADOW_NOT_REVIEWED: lambda: (
        ADMIN2,
        connector_of(
            ACT,
            replace(
                ACT_CONNECTOR,
                shadow_runs=(
                    ConnectorShadowRunFacts(
                        PLAN_ID,
                        ConnectorShadowKind.PLAN,
                        ConnectorShadowStatus.COMPLETED,
                        prod_version=1,
                        plan_runs=2,
                    ),
                ),
            ),
        ),
        promote(ACT, reviewedShadowRunIds=[]),
    ),
    ConnectorGateRefusal.ACTION_IN_USE: lambda: (
        ADMIN2,
        connector_of(ACT, replace(ACT_CONNECTOR, dependencies=(IN_USE, RISK_RAISED))),
        None,
    ),
    ConnectorGateRefusal.AUTOMATION_RISK_RAISED: lambda: (
        ADMIN2,
        connector_of(ACT, replace(ACT_CONNECTOR, dependencies=(RISK_RAISED,))),
        None,
    ),
    ConnectorGateRefusal.OWNER_APPROVAL_MISSING: lambda: (
        ADMIN2,
        connector_of(ACT, replace(ACT_CONNECTOR, owner_approvals=())),
        None,
    ),
    ConnectorGateRefusal.OWNER_APPROVAL_STALE: lambda: (
        ADMIN2,
        act_approved_by(replace(OWNER_APPROVAL, content_sha256=OTHER)),
        None,
    ),
    ConnectorGateRefusal.OWNER_NOT_IN_TEAM: lambda: (
        ADMIN2,
        act_approved_by(replace(OWNER_APPROVAL, approver_group_ids=frozenset({"iam"}))),
        None,
    ),
    ConnectorGateRefusal.OWNER_CONFLICT: lambda: (
        ADMIN2,
        act_approved_by(replace(OWNER_APPROVAL, approver_id="admin1")),
        None,
    ),
    ConnectorGateRefusal.OWN_COMMIT: lambda: (
        ADMIN1,
        BRONZE,
        None,
    ),
    ConnectorGateRefusal.OWN_CONTRIBUTION: lambda: (
        CONTRIBUTOR,
        connector_of(
            flow_of(BRONZE, replace(BRONZE.flow, contributor_ids=frozenset({"admin1", "admin4"}))),
            replace(CONNECTOR, contributor_ids=frozenset({"admin1", "admin4"})),
        ),
        None,
    ),
    ConnectorGateRefusal.OWN_DEPLOYMENT: lambda: (
        ADMIN3,
        connector_of(
            flow_of(BRONZE, replace(BRONZE.flow, deployed_by="admin3")),
            replace(CONNECTOR, deployed_by="admin3"),
        ),
        None,
    ),
    ConnectorGateRefusal.PROMOTER_NOT_ADMIN: lambda: (PFREI, BRONZE, None),
    ConnectorGateRefusal.JUSTIFICATION_MISSING: lambda: (
        ADMIN2,
        replace(BRONZE, justification=None),
        None,
    ),
    ConnectorGateRefusal.NO_RULE: lambda: (ADMIN2, REQUESTS, None),
}
"""Each connector refusal on a kind that declares requests (Bronze intake, Bronze requests,
Act), everything else passing. ``no_rule`` runs with :data:`NO_NOTEBOOK_PROMOTE`."""


ROW_ID = "00000000-0000-4000-8000-0000000000d7"
PROD_ROW_ID = "00000000-0000-4000-8000-0000000000d6"
WAIVER_ID = "00000000-0000-4000-8000-0000000000d8"
PAIR = endpoint_pair(
    prod_instance="deployment:mock-world",
    candidate_instance="https://cti.bank.example/taxii2/root/",
    prod_api_root="/taxii/api1",
    candidate_api_root="",
)
"""The knots-test case: the mock world's TAXII paths in PROD, the bank's API root next."""
WAIVER = ShadowWaiverFacts(
    waiver_id=WAIVER_ID,
    status=ShadowWaiverStatus.APPROVED,
    version_row_id=ROW_ID,
    deployed_at=T0,
    prod_version_id=PROD_ROW_ID,
    prod_endpoint_sha256=PAIR.prod_sha256,
    candidate_endpoint_sha256=PAIR.candidate_sha256,
    requested_by="admin3",
    decided_by="admin2",
    decided_at=T0 + timedelta(hours=1),
)
"""Requested by ``admin3``, approved by ``admin2``; ``admin1`` authored and deployed."""


def unfilled(f: NotebookVersionFacts, *waivers: ShadowWaiverFacts) -> NotebookVersionFacts:
    """``f`` (a Bronze intake or requests version) bound for a waiver, its shadow empty
    (``shadow_insufficient``: the candidate is refused on PROD's endpoint), with
    ``waivers``."""
    assert f.connector is not None
    return replace(
        f,
        connector=replace(f.connector, shadow_runs=()),
        request_shadow_runs=(),
        version_row_id=ROW_ID,
        deployed_at=T0,
        prod_version_id=PROD_ROW_ID,
        endpoints=PAIR,
        shadow_waivers=waivers,
    )


NEW_CASES: dict[NotebookGateRefusal, Case] = {
    G.EQUIVALENCE_MISSING: lambda: (ADMIN2, replace(GOLD, equivalence_runs=()), None),
    G.REQUEST_CONFLICT: lambda: (
        ADMIN2,
        replace(BRONZE, request_conflicts=frozenset({"alerts"})),
        None,
    ),
    G.OUTPUT_UNDECLARED: lambda: (
        ADMIN2,
        replace(SILVER, undeclared_outputs=frozenset({"silver.devices"})),
        None,
    ),
    G.CURSOR_AHEAD: lambda: (ADMIN2, replace(BRONZE, cursor_ahead=True), None),
    G.OWNER_TEAM_MISSING: lambda: (ADMIN2, replace(ACT, owner_team=None), None),
    G.OWNER_TEAM_UNKNOWN: lambda: (
        ADMIN2,
        replace(ACT, owner_team=replace(OWNER_TEAM, known=frozenset({"soc-l2"}))),
        None,
    ),
    G.SHADOW_WAIVER_STALE: lambda: (
        ADMIN2,
        replace(unfilled(BRONZE, WAIVER), prod_version_id="00000000-0000-4000-8000-0000000000d5"),
        None,
    ),
    G.OWN_WAIVER_REQUEST: lambda: (ADMIN3, unfilled(BRONZE, WAIVER), None),
}
"""The refusals the notebook gate adds (NB-001, NB-093, AN-048)."""


def _expect_only(result: NotebookGateResult, refusal: StrEnum) -> None:
    assert not result.allowed
    assert result.refusals == {G(refusal.value)}, [
        (c.name.value, c.refusal) for c in result.checks if c.refusal is not None
    ]


@pytest.mark.parametrize("kind", list(K))
def test_a_good_version_of_every_kind_passes_preview_and_promotion(kind: NotebookKind) -> None:
    f = facts(kind)
    preview = gate(ADMIN2, f)
    assert preview.allowed, [(c.name.value, c.refusal) for c in preview.checks]
    promoted = gate(ADMIN2, f, promote(f))
    assert promoted.allowed, [(c.name.value, c.refusal) for c in promoted.checks]
    assert tuple(c.name for c in promoted.checks) == GATE_CHECKS[kind]


@pytest.mark.parametrize("refusal", list(PromotionRefusal))
def test_gate_parity_every_flow_refusal(refusal: PromotionRefusal) -> None:
    subject, f, confirmed = FLOW_CASES[refusal]()
    assert f.kind not in (K.BRONZE_INTAKE, K.BRONZE_REQUESTS, K.ACT)
    _expect_only(gate(subject, f, confirmed), refusal)


@pytest.mark.parametrize("refusal", list(ConnectorGateRefusal))
def test_gate_parity_every_connector_refusal(refusal: ConnectorGateRefusal) -> None:
    subject, f, confirmed = CONNECTOR_CASES[refusal]()
    assert f.kind in (K.BRONZE_INTAKE, K.BRONZE_REQUESTS, K.ACT)
    if refusal is ConnectorGateRefusal.NO_RULE:
        with use_policy(NO_NOTEBOOK_PROMOTE):
            result = gate(subject, f, confirmed)
    else:
        result = gate(subject, f, confirmed)
    _expect_only(result, refusal)


@pytest.mark.parametrize("refusal", sorted(NEW_CASES))
def test_the_new_refusals(refusal: NotebookGateRefusal) -> None:
    subject, f, confirmed = NEW_CASES[refusal]()
    _expect_only(gate(subject, f, confirmed), refusal)


def test_every_refusal_value_has_a_case() -> None:
    """A new value of either source enum, or of the notebook gate, needs its case here."""
    assert set(FLOW_CASES) == set(PromotionRefusal)
    assert set(CONNECTOR_CASES) == set(ConnectorGateRefusal)
    covered = {r.value for r in FLOW_CASES} | {r.value for r in CONNECTOR_CASES}
    covered |= {r.value for r in NEW_CASES}
    assert covered == {r.value for r in NotebookGateRefusal}
    assert covered >= GATE_REFUSALS_INHERITED


def test_the_four_eyes_hold_for_every_kind() -> None:
    """The author, a contributor and the deployer never promote, whatever the kind."""
    for kind in K:
        f = facts(kind)
        flow = replace(
            f.flow, contributor_ids=frozenset({"admin1", "admin4"}), deployed_by="admin3"
        )
        connector = (
            None
            if f.connector is None
            else replace(
                f.connector, contributor_ids=frozenset({"admin1", "admin4"}), deployed_by="admin3"
            )
        )
        version = replace(f, flow=flow, connector=connector)
        assert gate(ADMIN2, version, promote(version)).allowed, kind
        for subject in (ADMIN1, CONTRIBUTOR, ADMIN3):
            result = gate(subject, version, promote(version))
            assert not result.allowed, (kind, subject.user_id)
            assert not result.check(N.FOUR_EYES).passed


def test_a_bronze_read_needs_its_shadow_even_when_its_requests_stay() -> None:
    """Stricter than the connector gate: a notebook's code decides what it fetches."""
    unchanged = connector_of(BRONZE, replace(CONNECTOR, diff=ConnectorDiffSummary()))
    first = connector_of(
        unchanged, replace(CONNECTOR, diff=ConnectorDiffSummary(), prod_version=None)
    )
    no_shadow = connector_of(
        unchanged, replace(CONNECTOR, diff=ConnectorDiffSummary(), shadow_runs=())
    )
    assert gate(ADMIN2, unchanged).allowed
    assert gate(ADMIN2, first).check(N.SHADOW).waived
    _expect_only(gate(ADMIN2, no_shadow), G.SHADOW_INSUFFICIENT)


def test_a_requests_notebook_needs_reviewed_calls_and_confirmed_missing_items() -> None:
    def requests(*runs: RequestShadowRunFacts) -> NotebookVersionFacts:
        return replace(REQUESTS, request_shadow_runs=runs)

    done = ConnectorShadowStatus.COMPLETED
    _expect_only(gate(ADMIN2, requests()), G.SHADOW_INSUFFICIENT)
    _expect_only(
        gate(ADMIN2, requests(RequestShadowRunFacts(SHADOW_ID, done, 2, 1, 2))),
        G.SHADOW_INSUFFICIENT,
    )
    _expect_only(
        gate(
            ADMIN2,
            requests(RequestShadowRunFacts(SHADOW_ID, ConnectorShadowStatus.ABORTED, 2, 1, 5)),
        ),
        G.SHADOW_INSUFFICIENT,
    )
    _expect_only(
        gate(ADMIN2, requests(RequestShadowRunFacts(SHADOW_ID, done, 1, 1, 5))),
        G.SHADOW_INSUFFICIENT,
    )
    missing = requests(RequestShadowRunFacts(SHADOW_ID, done, 2, 1, 4, missing=1))
    _expect_only(gate(ADMIN2, missing), G.SHADOW_MISSING_UNCONFIRMED)
    _expect_only(gate(ADMIN2, missing, promote(missing)), G.SHADOW_MISSING_UNCONFIRMED)
    assert gate(ADMIN2, missing, promote(missing, missingConfirmed=True)).allowed
    _expect_only(
        gate(ADMIN2, REQUESTS, promote(REQUESTS, reviewedShadowRunIds=[])), G.SHADOW_NOT_REVIEWED
    )
    first = connector_of(REQUESTS, replace(CONNECTOR, shadow_runs=(), prod_version=None))
    assert gate(ADMIN2, replace(first, request_shadow_runs=())).check(N.SHADOW).waived


def test_gold_promotes_only_with_a_passing_run_of_exactly_this_version() -> None:
    for runs in (
        (replace(EQUIVALENCE, gold_version=1),),
        (replace(EQUIVALENCE, status=EquivalenceRunStatus.FAILED),),
        (replace(EQUIVALENCE, capability=Capability.IDENTITY),),
        (replace(EQUIVALENCE, ended_at=None),),
    ):
        _expect_only(gate(ADMIN2, replace(GOLD, equivalence_runs=runs)), G.EQUIVALENCE_MISSING)
    other = "00000000-0000-4000-8000-0000000000ea"
    _expect_only(gate(ADMIN2, GOLD, promote(GOLD, equivalenceRunId=other)), G.EQUIVALENCE_MISSING)
    _expect_only(gate(ADMIN2, GOLD, promote(GOLD, equivalenceRunId=None)), G.EQUIVALENCE_MISSING)
    assert gate(ADMIN2, GOLD).check(N.EQUIVALENCE).equivalence_run_id == RUN_ID


def test_the_flow_kinds_need_a_justification_too() -> None:
    _expect_only(gate(ADMIN2, replace(SILVER, justification=None)), G.JUSTIFICATION_MISSING)
    _expect_only(gate(ADMIN2, replace(SILVER, justification="  padded  ")), G.JUSTIFICATION_MISSING)
    with pytest.raises(ValueError, match="justification"):
        promote(SILVER, justification="short")


def test_the_declared_requests_hash_is_confirmed() -> None:
    _expect_only(gate(ADMIN2, BRONZE, promote(BRONZE, requestsSha256=OTHER)), G.HASH_MISMATCH)
    _expect_only(gate(ADMIN2, BRONZE, promote(BRONZE, requestsSha256=None)), G.HASH_MISMATCH)


def test_facts_of_another_version_fail_every_check() -> None:
    for f in (
        replace(BRONZE, connector=None),
        replace(BRONZE, requests_sha256=None),
        replace(SILVER, requests_sha256=REQUESTS_SHA),
        flow_of(SILVER, replace(SILVER.flow, notebook_sha256=OTHER)),
        connector_of(BRONZE, replace(CONNECTOR, content_sha256=OTHER)),
        connector_of(BRONZE, replace(CONNECTOR, author_id="admin3")),
        connector_of(BRONZE, replace(CONNECTOR, deployed_by="admin3")),
        connector_of(BRONZE, replace(CONNECTOR, commit_sha="0" * 40)),
    ):
        result = notebook_promotion_allowed(ADMIN2, f)
        assert all(c.refusal is G.WRONG_RESOURCE for c in result.checks), f.notebook_id


def test_a_preview_by_someone_without_a_rule_is_refused() -> None:
    for subject in (AUDITOR, ANALYST, SBRUNNER, PFREI):
        for kind in K:
            assert not gate(subject, facts(kind)).allowed, (subject.user_id, kind)


def test_owner_approval_is_required_for_act_effects_and_named_statements_only() -> None:
    read_change = NotebookDiffSummary(requests_changed=frozenset({"alerts"}), code_changed=True)
    effect = NotebookDiffSummary(effects_changed=frozenset({"alerts"}))
    statements = NotebookDiffSummary(named_statements=True)
    nothing = NotebookDiffSummary()
    assert owner_approval_required(K.ACT, nothing)
    assert owner_approval_required(K.ACT, read_change)
    for kind in (K.BRONZE_INTAKE, K.BRONZE_REQUESTS):
        assert not owner_approval_required(kind, read_change), "a read-only change needs none"
        assert owner_approval_required(kind, effect)
        assert owner_approval_required(kind, statements)
    for kind in (K.SILVER, K.GOLD, K.DECIDE, K.ENRICH):
        assert not owner_approval_required(kind, effect)
    assert {K.BRONZE_INTAKE, K.BRONZE_REQUESTS, K.ACT} == OWNER_APPROVAL_KINDS


def test_a_bronze_read_only_change_promotes_without_owner_approval() -> None:
    change = replace(BRONZE, diff=NotebookDiffSummary(requests_changed=frozenset({"alerts"})))
    result = gate(ADMIN2, change, promote(change))
    assert result.allowed
    assert result.check(N.OWNER_APPROVAL).waived
    assert not result.owner_approval_required


def test_an_act_change_without_owner_approval_is_refused() -> None:
    unapproved = connector_of(
        ACT, replace(ACT_CONNECTOR, owner_approvals=(), owner_approval_flag=False)
    )
    result = gate(ADMIN2, unapproved, promote(unapproved))
    _expect_only(result, G.OWNER_APPROVAL_MISSING)
    assert result.owner_approval_required
    assert result.to_contract(unapproved, T0).owner_approval_required


def plan_window(
    run_id: str = PLAN_ID,
    *,
    runs: int = 1,
    render_errors: int = 0,
    status: ConnectorShadowStatus = ConnectorShadowStatus.COMPLETED,
    prod_version: int = 1,
) -> ConnectorShadowRunFacts:
    return ConnectorShadowRunFacts(
        run_id,
        ConnectorShadowKind.PLAN,
        status,
        prod_version=prod_version,
        plan_runs=runs,
        plan_render_errors=render_errors,
    )


def act_with(*windows: ConnectorShadowRunFacts) -> NotebookVersionFacts:
    return connector_of(ACT, replace(ACT_CONNECTOR, shadow_runs=windows))


def test_an_act_candidate_whose_plan_shadow_could_not_run_is_never_promoted() -> None:
    """NB-050c, fail closed: a PROD run the candidate could not be planned on (the worker
    could not run it, or it stopped) is a render error, and the gate refuses it whether
    the promoter reviewed that window or not. Reviewing only the good window does not hide
    the one that could not run."""
    failed = act_with(plan_window(render_errors=1))
    _expect_only(gate(ADMIN2, failed), G.SHADOW_INSUFFICIENT)
    _expect_only(gate(ADMIN2, failed, promote(failed)), G.SHADOW_INSUFFICIENT)
    assert gate(ADMIN2, failed).check(N.SHADOW).shadow_run_ids == [PLAN_ID]
    other = "00000000-0000-4000-8000-0000000000f3"
    mixed = act_with(plan_window(), plan_window(other, render_errors=1))
    _expect_only(
        gate(ADMIN2, mixed, promote(mixed, reviewedShadowRunIds=[PLAN_ID])), G.SHADOW_INSUFFICIENT
    )
    running = act_with(plan_window(render_errors=1, status=ConnectorShadowStatus.RUNNING))
    _expect_only(gate(ADMIN2, running), G.SHADOW_INSUFFICIENT)


def test_an_act_plan_shadow_that_ran_or_belongs_elsewhere_passes() -> None:
    """``ACT`` itself has no PROD run during TEST."""
    ran = act_with(plan_window(runs=2))
    assert gate(ADMIN2, ran, promote(ran)).allowed
    aborted = act_with(plan_window(render_errors=1, status=ConnectorShadowStatus.ABORTED))
    assert gate(ADMIN2, aborted, promote(aborted)).allowed
    older = act_with(plan_window(render_errors=1, prod_version=0))
    assert gate(ADMIN2, older, promote(older)).allowed
    assert gate(ADMIN2, ACT, promote(ACT)).allowed


def test_an_effect_change_of_a_bronze_notebook_needs_the_owner() -> None:
    effect = replace(BRONZE, diff=NotebookDiffSummary(effects_changed=frozenset({"alerts"})))
    _expect_only(gate(ADMIN2, effect), G.OWNER_APPROVAL_MISSING)
    approved = connector_of(effect, replace(CONNECTOR, owner_approvals=(OWNER_APPROVAL,)))
    assert gate(ADMIN2, approved, promote(approved)).allowed


def test_who_gives_the_owner_approval() -> None:
    effect = replace(
        BRONZE,
        diff=NotebookDiffSummary(effects_changed=frozenset({"alerts"})),
    )

    def approve(
        subject: Actor, f: NotebookVersionFacts, requests: str | None = REQUESTS_SHA
    ) -> NotebookRefusal | None:
        return notebook_owner_approval_allowed(
            subject, f, notebook_sha256=NOTEBOOK_SHA, requests_sha256=requests
        ).refusal

    assert approve(SBRUNNER, effect) is None
    assert approve(SBRUNNER, BRONZE) is R.OWNER_APPROVAL_NOT_REQUIRED
    assert approve(SBRUNNER, effect, OTHER) is R.HASH_MISMATCH
    assert approve(SBRUNNER, SILVER) is R.WRONG_RESOURCE
    assert approve(ADMIN2, effect) is R.NO_RULE
    assert approve(AUDITOR, effect) is R.NO_RULE
    outsider = person("lmeier", Role.APPROVER, groups=frozenset({"iam"}))
    assert approve(outsider, effect) is R.OWNER_NOT_IN_TEAM
    author = person("admin1", Role.APPROVER, groups=frozenset({OWNER_GROUP}))
    assert approve(author, effect) is R.OWNER_CONFLICT
    stale = notebook_owner_approval_allowed(
        SBRUNNER, effect, notebook_sha256=OTHER, requests_sha256=REQUESTS_SHA
    )
    assert stale.refusal is R.HASH_MISMATCH


SOC_L2 = OwnerTeamFacts(in_force="soc-l2", declared="soc-l2", known=OWNER_TEAM.known)
"""Detection after the bank gave it to its SOC: ``ownerGroupId: soc-l2`` in force (owner
teams per capability, NB-093, ADR 0024)."""
RKELLER = person("rkeller", Role.APPROVER, groups=frozenset({"soc-l2"}))
INSIDER_RISK = person("ifrei", Role.APPROVER, groups=frozenset({"insider-risk"}))
"""An approver of UEBA's team: another capability's."""


def owner_approve(subject: Actor, f: NotebookVersionFacts) -> NotebookRefusal | None:
    return notebook_owner_approval_allowed(
        subject, f, notebook_sha256=NOTEBOOK_SHA, requests_sha256=REQUESTS_SHA
    ).refusal


def approval_by(user_id: str, *groups: str) -> OwnerApprovalFacts:
    return replace(OWNER_APPROVAL, approver_id=user_id, approver_group_ids=frozenset(groups))


def test_the_owner_in_force_of_the_capability_approves_not_the_configured_group() -> None:
    """sbrunner is in ciso-office, the single owner group before NB-093: no longer
    detection's. An approval given for another team never counts at the promotion."""
    act = replace(ACT, owner_team=SOC_L2)
    assert owner_approve(RKELLER, act) is None
    assert owner_approve(SBRUNNER, act) is R.OWNER_NOT_IN_TEAM
    assert owner_approve(INSIDER_RISK, act) is R.OWNER_NOT_IN_TEAM
    by_soc = connector_of(
        act, replace(ACT_CONNECTOR, owner_approvals=(approval_by("rkeller", "soc-l2"),))
    )
    assert gate(ADMIN2, by_soc, promote(by_soc)).allowed
    by_ciso = connector_of(act, replace(ACT_CONNECTOR, owner_approvals=(OWNER_APPROVAL,)))
    _expect_only(gate(ADMIN2, by_ciso, promote(by_ciso)), G.OWNER_NOT_IN_TEAM)


def test_an_owner_approval_fails_closed_without_a_known_owner_team() -> None:
    missing = (
        None,
        OwnerTeamFacts(in_force=None, declared="soc-l2", known=SOC_L2.known),
        OwnerTeamFacts(in_force="soc-l2", declared=None, known=SOC_L2.known),
    )
    unknown = (
        OwnerTeamFacts(in_force="soc-l2", declared="soc-l2", known=frozenset({OWNER_GROUP})),
        OwnerTeamFacts(in_force="soc-l2", declared="insider-risk", known=SOC_L2.known),
    )
    for owner, code in [(o, G.OWNER_TEAM_MISSING) for o in missing] + [
        (o, G.OWNER_TEAM_UNKNOWN) for o in unknown
    ]:
        assert owner_team_refusal(owner) is code
        act = replace(ACT, owner_team=owner)
        assert owner_approve(RKELLER, act) is R(code.value), owner
        assert owner_approve(SBRUNNER, act) is R(code.value), owner
        _expect_only(gate(ADMIN2, act, promote(act)), code)
    assert owner_team_refusal(SOC_L2) is None
    assert owner_team_refusal(OWNER_TEAM) is None


def test_no_owner_team_is_needed_where_no_owner_approval_is() -> None:
    read_only = replace(
        BRONZE, owner_team=None, diff=NotebookDiffSummary(requests_changed=frozenset({"alerts"}))
    )
    result = gate(ADMIN2, read_only, promote(read_only))
    assert result.allowed
    assert result.check(N.OWNER_APPROVAL).waived
    assert replace(SILVER, owner_team=None).owner_refusal is None


def test_a_change_of_owner_needs_the_outgoing_owner_team() -> None:
    """``BRONZE`` is otherwise a read-only change, so the change of owner alone needs the
    owner approval. The incoming team cannot approve its own appointment; the outgoing one
    hands over. Only a known team can be appointed; no declaration is no change, never a
    removal. A flow kind never changes the owner in force and has no owner approval."""
    to_soc = OwnerTeamFacts(in_force=OWNER_GROUP, declared="soc-l2", known=OWNER_TEAM.known)
    assert to_soc.changed
    change = replace(BRONZE, owner_team=to_soc)
    assert change.needs_owner_approval
    _expect_only(gate(ADMIN2, change), G.OWNER_APPROVAL_MISSING)
    assert owner_approve(RKELLER, change) is R.OWNER_NOT_IN_TEAM
    assert owner_approve(SBRUNNER, change) is None
    handed_over = connector_of(change, replace(CONNECTOR, owner_approvals=(OWNER_APPROVAL,)))
    assert gate(ADMIN2, handed_over, promote(handed_over)).allowed
    by_incoming = connector_of(
        change, replace(CONNECTOR, owner_approvals=(approval_by("rkeller", "soc-l2"),))
    )
    _expect_only(gate(ADMIN2, by_incoming, promote(by_incoming)), G.OWNER_NOT_IN_TEAM)
    to_other = replace(BRONZE, owner_team=replace(to_soc, declared="insider-risk"))
    _expect_only(gate(ADMIN2, to_other), G.OWNER_TEAM_UNKNOWN)
    assert owner_approve(SBRUNNER, to_other) is R.OWNER_TEAM_UNKNOWN
    assert not replace(to_soc, declared=None).changed
    assert not replace(SILVER, owner_team=to_soc).needs_owner_approval


def test_segregation_of_duties_holds_for_every_owner_team() -> None:
    """admin1 is the author and the deployer of every version here: an admin in the team.
    The promoter is never the approver, and the four eyes stay a second platform admin."""
    act = replace(ACT, owner_team=SOC_L2)
    author = person("admin1", Role.APPROVER, Role.PLATFORM_ADMIN, groups=frozenset({"soc-l2"}))
    assert owner_approve(author, act) is R.OWNER_CONFLICT
    contributor = person("admin4", Role.APPROVER, groups=frozenset({"soc-l2"}))
    with_contributor = connector_of(
        act, replace(ACT_CONNECTOR, contributor_ids=frozenset({"admin1", "admin4"}))
    )
    assert owner_approve(contributor, with_contributor) is R.OWNER_CONFLICT
    promoter = person("admin2", Role.PLATFORM_ADMIN, Role.APPROVER, groups=frozenset({"soc-l2"}))
    by_promoter = connector_of(
        act, replace(ACT_CONNECTOR, owner_approvals=(approval_by("admin2", "soc-l2"),))
    )
    _expect_only(gate(promoter, by_promoter, promote(by_promoter)), G.OWNER_CONFLICT)
    by_soc = connector_of(
        act, replace(ACT_CONNECTOR, owner_approvals=(approval_by("rkeller", "soc-l2"),))
    )
    _expect_only(gate(ADMIN1, by_soc, promote(by_soc)), G.OWN_COMMIT)


def test_mark_degraded_and_rollback() -> None:
    assert notebook_mark_degraded_allowed(PFREI, prod=True)
    assert notebook_mark_degraded_allowed(ADMIN1, prod=True)
    assert notebook_mark_degraded_allowed(ADMIN1, prod=False).refusal is R.NOT_IN_PROD
    assert notebook_mark_degraded_allowed(AUDITOR, prod=True).refusal is R.NO_RULE
    degraded = ConnectorRollbackFacts(
        prod_version=3,
        prod_status=ConnectorVersionStatus.DEGRADED,
        previous_version=2,
        restore_previous=RestorePrevious.ALLOWED,
        previous_passes_today=True,
    )
    assert notebook_rollback_allowed(ADMIN1, degraded, from_version=3, to_version=2)
    for facts_, versions, refusal in (
        (replace(degraded, prod_status=ConnectorVersionStatus.IN_PROD), (3, 2), R.NOT_DEGRADED),
        (degraded, (3, 1), R.NOT_IMMEDIATE_PREDECESSOR),
        (degraded, (2, 1), R.VERSION_MISMATCH),
        (replace(degraded, restore_previous=RestorePrevious.BLOCKED), (3, 2), R.RESTORE_BLOCKED),
        (replace(degraded, previous_passes_today=False), (3, 2), R.PREVIOUS_FAILS_CHECKS),
        (replace(degraded, previous_version=None), (3, 2), R.NO_PREVIOUS_VERSION),
    ):
        decision = notebook_rollback_allowed(
            ADMIN1, facts_, from_version=versions[0], to_version=versions[1]
        )
        assert decision.refusal is refusal
    for subject in (PFREI, AUDITOR):
        decision = notebook_rollback_allowed(subject, degraded, from_version=3, to_version=2)
        assert decision.refusal is R.NO_RULE


def test_who_stopped_a_source_does_not_resume_it() -> None:
    running = SourceStopFacts("defender-endpoint")
    stopped = SourceStopFacts("defender-endpoint", STOP_ID, "pfrei")
    for subject in (PFREI, ADMIN1, LEAD2):
        assert source_stop_allowed(subject, running, justification=JUSTIFICATION)
    assert source_stop_allowed(PFREI, stopped, justification=JUSTIFICATION).refusal is (
        R.ALREADY_STOPPED
    )
    assert source_stop_allowed(PFREI, running, justification="now").refusal is (
        R.JUSTIFICATION_MISSING
    )

    def resume(
        subject: Actor, facts_: SourceStopFacts, stop: str = STOP_ID
    ) -> NotebookRefusal | None:
        return source_resume_allowed(
            subject, facts_, stop_activation_id=stop, justification=JUSTIFICATION
        ).refusal

    assert resume(PFREI, stopped) is R.SAME_PERSON
    assert resume(LEAD2, stopped) is None
    assert resume(ADMIN1, stopped) is None
    assert resume(LEAD2, running) is R.NOT_STOPPED
    assert resume(LEAD2, stopped, "00000000-0000-4000-8000-0000000000c2") is R.STOP_MISMATCH
    for subject in (AUDITOR, ANALYST, SBRUNNER):
        assert source_stop_allowed(subject, running, justification=JUSTIFICATION).refusal is (
            R.NO_RULE
        )
        assert resume(subject, stopped) is R.NO_RULE


def test_connector_refusals_answer_with_the_same_code() -> None:
    """The life cycle steps reuse the connector rules: every code they can answer is a
    notebook route's code too."""
    used = {
        ConnectorRefusal.NO_RULE,
        ConnectorRefusal.NOT_IN_TEST,
        ConnectorRefusal.NOT_IN_PROD,
        ConnectorRefusal.HASH_MISMATCH,
        ConnectorRefusal.OWNER_APPROVAL_NOT_REQUIRED,
        ConnectorRefusal.OWNER_NOT_IN_TEAM,
        ConnectorRefusal.OWNER_CONFLICT,
        ConnectorRefusal.NOT_DEGRADED,
        ConnectorRefusal.NO_PREVIOUS_VERSION,
        ConnectorRefusal.NOT_IMMEDIATE_PREDECESSOR,
        ConnectorRefusal.VERSION_MISMATCH,
        ConnectorRefusal.RESTORE_BLOCKED,
        ConnectorRefusal.PREVIOUS_FAILS_CHECKS,
        ConnectorRefusal.ALREADY_STOPPED,
        ConnectorRefusal.NOT_STOPPED,
        ConnectorRefusal.STOP_MISMATCH,
        ConnectorRefusal.SAME_PERSON,
    }
    assert {r.value for r in used} <= {r.value for r in NotebookRefusal}


NOW = T0 + timedelta(hours=2)
DETECTION = CapabilitySwitchFacts(
    Capability.DETECTION, prod_gold_version=2, equivalence_runs=(EQUIVALENCE,)
)


def switch(
    mode: CapabilitySwitchMode, run: str | None = RUN_ID, version: int | None = 2
) -> CapabilitySwitch:
    gold = mode is CapabilitySwitchMode.GOLD
    return CapabilitySwitch(
        mode=mode,
        gold_version=version if gold else None,
        equivalence_run_id=run if gold else None,
        justification=JUSTIFICATION,
    )


GOLD_SWITCH = switch(CapabilitySwitchMode.GOLD)


def test_a_second_admin_switches_to_gold_on_a_recent_run() -> None:
    assert capability_switch_allowed(ADMIN2, DETECTION, GOLD_SWITCH, now=NOW)
    assert capability_switch_allowed(ADMIN2, DETECTION, GOLD_SWITCH, now=T0 + timedelta(hours=24))


@pytest.mark.parametrize(
    ("subject", "state", "body", "now", "refusal"),
    [
        (ADMIN3, DETECTION, GOLD_SWITCH, NOW, R.SAME_PERSON),
        (ADMIN2, replace(DETECTION, equivalence_runs=()), GOLD_SWITCH, NOW, R.EQUIVALENCE_MISSING),
        (
            ADMIN2,
            DETECTION,
            switch(CapabilitySwitchMode.GOLD, run="00000000-0000-4000-8000-0000000000ea"),
            NOW,
            R.EQUIVALENCE_MISSING,
        ),
        (ADMIN2, DETECTION, GOLD_SWITCH, T0 + timedelta(hours=24, seconds=1), R.EQUIVALENCE_STALE),
        (
            ADMIN2,
            replace(DETECTION, equivalence_runs=(replace(EQUIVALENCE, gold_version=1),)),
            GOLD_SWITCH,
            NOW,
            R.EQUIVALENCE_STALE,
        ),
        (
            ADMIN2,
            replace(
                DETECTION,
                equivalence_runs=(replace(EQUIVALENCE, status=EquivalenceRunStatus.FAILED),),
            ),
            GOLD_SWITCH,
            NOW,
            R.EQUIVALENCE_FAILED,
        ),
        (
            ADMIN2,
            replace(DETECTION, equivalence_runs=(replace(EQUIVALENCE, ended_at=None),)),
            GOLD_SWITCH,
            NOW,
            R.EQUIVALENCE_MISSING,
        ),
        (
            ADMIN2,
            replace(
                DETECTION, equivalence_runs=(replace(EQUIVALENCE, capability=Capability.UEBA),)
            ),
            GOLD_SWITCH,
            NOW,
            R.EQUIVALENCE_MISSING,
        ),
        (ADMIN2, DETECTION, switch(CapabilitySwitchMode.GOLD, version=3), NOW, R.VERSION_MISMATCH),
        (ADMIN2, replace(DETECTION, prod_gold_version=None), GOLD_SWITCH, NOW, R.VERSION_MISMATCH),
        (
            ADMIN2,
            replace(DETECTION, mode=CapabilitySwitchMode.GOLD),
            GOLD_SWITCH,
            NOW,
            R.ALREADY_IN_MODE,
        ),
        (ADMIN2, DETECTION, switch(CapabilitySwitchMode.LEGACY), NOW, R.ALREADY_IN_MODE),
        (
            ADMIN2,
            replace(DETECTION, capability=Capability.ORCHESTRATION),
            switch(CapabilitySwitchMode.LEGACY),
            NOW,
            R.NO_CONTRACT,
        ),
        (PFREI, DETECTION, GOLD_SWITCH, NOW, R.NO_RULE),
        (AUDITOR, DETECTION, GOLD_SWITCH, NOW, R.NO_RULE),
    ],
)
def test_a_switch_to_gold_is_refused_without_its_evidence(
    subject: Actor,
    state: CapabilitySwitchFacts,
    body: CapabilitySwitch,
    now: datetime,
    refusal: NotebookRefusal,
) -> None:
    assert capability_switch_allowed(subject, state, body, now=now).refusal is refusal


def test_back_to_legacy_at_once_by_any_admin() -> None:
    on_gold = replace(DETECTION, mode=CapabilitySwitchMode.GOLD, equivalence_runs=())
    for subject in (ADMIN1, ADMIN2, ADMIN3):
        assert capability_switch_allowed(
            subject, on_gold, switch(CapabilitySwitchMode.LEGACY), now=NOW
        )
    short = CapabilitySwitch.model_construct(mode=CapabilitySwitchMode.LEGACY, justification="now")
    assert capability_switch_allowed(ADMIN1, on_gold, short, now=NOW).refusal is (
        R.JUSTIFICATION_MISSING
    )


def test_equivalence_runs_are_started_by_admins_with_a_justification() -> None:
    assert equivalence_run_allowed(ADMIN3, Capability.DETECTION, justification=JUSTIFICATION)
    assert (
        equivalence_run_allowed(
            ADMIN3, Capability.ORCHESTRATION, justification=JUSTIFICATION
        ).refusal
        is R.NO_CONTRACT
    )
    assert equivalence_run_allowed(ADMIN3, Capability.DETECTION, justification="x").refusal is (
        R.JUSTIFICATION_MISSING
    )
    for subject in (PFREI, AUDITOR):
        assert (
            equivalence_run_allowed(
                subject, Capability.DETECTION, justification=JUSTIFICATION
            ).refusal
            is R.NO_RULE
        )


def _holders(action: Action) -> set[Role]:
    return {role for role, rules in RULES.items() if action in rules}


def test_the_notebook_and_capability_rows() -> None:
    admin_only = {Role.PLATFORM_ADMIN}
    readers = {Role.PLATFORM_ADMIN, Role.SOC_LEAD, Role.AUDITOR}
    expected = {
        A.NOTEBOOK_READ: readers,
        A.NOTEBOOK_SYNC: admin_only,
        A.NOTEBOOK_DEPLOY: admin_only,
        A.NOTEBOOK_PROMOTE: admin_only,
        A.NOTEBOOK_ROLLBACK: admin_only,
        A.NOTEBOOK_MARK_DEGRADED: {Role.PLATFORM_ADMIN, Role.SOC_LEAD},
        A.NOTEBOOK_APPROVE_OWNER: {Role.APPROVER},
        A.NOTEBOOK_EVIDENCE_READ: {Role.PLATFORM_ADMIN, Role.AUDITOR},
        A.NOTEBOOK_SOURCE_STOP: {Role.PLATFORM_ADMIN, Role.SOC_LEAD},
        A.CAPABILITY_READ: readers,
        A.CAPABILITY_CONNECTION_READ: admin_only,
        A.CAPABILITY_EQUIVALENCE_RUN: admin_only,
        A.CAPABILITY_SWITCH: admin_only,
    }
    assert set(expected) == NOTEBOOK_ACTIONS | CAPABILITY_ACTIONS
    for action, roles in expected.items():
        assert _holders(action) == roles, action
    for action in NOTEBOOK_ACTIONS | CAPABILITY_ACTIONS:
        assert all(rules[action].value == "global" for rules in RULES.values() if action in rules)


def test_an_auditor_reads_and_cannot_mutate() -> None:
    for action in READ_ACTIONS - {A.CAPABILITY_CONNECTION_READ}:
        resource_kind = sorted(ACTION_KINDS[action])[0]
        assert can(AUDITOR, action, Resource(kind=resource_kind)), action
    assert not can(
        AUDITOR, A.CAPABILITY_CONNECTION_READ, Resource(kind=ResourceKind.NOTEBOOK_SOURCE)
    )
    for action in MUTATING_ACTIONS:
        assert Role.AUDITOR not in _holders(action), action
        assert not can(AUDITOR, action, Resource(kind=sorted(ACTION_KINDS[action])[0]))
    for kind in K:
        assert not gate(AUDITOR, facts(kind)).allowed
    assert (
        source_stop_allowed(
            AUDITOR, SourceStopFacts("defender-endpoint"), justification=JUSTIFICATION
        ).refusal
        is R.NO_RULE
    )


def test_every_route_names_its_action_and_every_mutating_route_its_audit_event() -> None:
    route_ids = {r.operation_id for r in ROUTES}
    assert set(NOTEBOOK_ROUTE_ACTIONS) <= route_ids
    notebook_routes = {r.operation_id for r in ROUTES if r.tag in ("notebooks", "capabilities")}
    assert notebook_routes == set(NOTEBOOK_ROUTE_ACTIONS)
    mutating = {r for r, a in NOTEBOOK_ROUTE_ACTIONS.items() if a in MUTATING_ACTIONS}
    assert mutating <= set(AUDITED)
    assert set(AUDITED.values()) <= AUDIT_EVENTS
    assert set(AUDITED) - mutating == {"getNotebookEvidence"}
