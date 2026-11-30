"""The rules of connector definitions as versioned content (ADR 0018, CN-001, K5, K17, K18).

Pure functions over plain values, like :func:`vibesoar_policy.content_tests.promotion_allowed`:
no database, no clock unless passed in. The rules of the pipeline itself are code; no
definition and no RBAC document can change them (CG17, G18).

- :func:`connector_promotion_allowed`: the whole promotion gate, every check of
  ``ConnectorGateCheckName`` in order with its evidence. Deny by default: a missing fact
  fails the check that needs it. Its ``lint`` check (AN-071) is
  :func:`vibesoar_policy.lint.lint_outcome` over the action scripts' findings.
- :func:`owner_approval_required`: whether a change needs the owner team (K5). Any change
  to an action (added, removed, implementation, risk class, blast radius, script) or to a
  request's effect does; a change of reads, mappings or limits alone does not.
- :func:`owner_approval_allowed`: who may give the owner approval of a version.
- :func:`connector_rollback_allowed`: one click by any platform admin, but only from a
  degraded version, only to the immediately previous PROD version, only if that one still
  passes today's checks, never past ``restorePrevious: blocked`` (CN-T5).
- :func:`stop_allowed` and :func:`resume_allowed`: the emergency stop by a platform admin or
  SOC lead, the resume by another person (K18).

The roles come from the rules of the active policy (``active_policy().rules``, the
``connector.*`` rows); every function here asks :func:`vibesoar_policy.engine.can`
first, so nothing here is ever wider than the table.
"""

from collections.abc import Set
from dataclasses import dataclass, field
from datetime import datetime

from vibesoar_contracts.config import RestorePrevious, justification_valid
from vibesoar_contracts.connector_content import (
    AUDIT_DEGRADED,
    AUDIT_DEPLOYED_TO_TEST,
    AUDIT_EMERGENCY_STOPPED,
    AUDIT_EVIDENCE_READ,
    AUDIT_OWNER_APPROVED,
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_RESUMED,
    AUDIT_ROLLED_BACK,
    AUDIT_SCENARIOS_RUN,
    AUDIT_TESTS_RUN,
    AUDIT_VERSIONS_SYNCED,
    CODE_CONNECTORS,
    DEFAULT_SHADOW_MIN_POLLS,
    REQUIRED_SCRIPT_COVERAGE,
    ConnectorCheckKind,
    ConnectorDependency,
    ConnectorDependencyKind,
    ConnectorGateCheck,
    ConnectorGateCheckName,
    ConnectorGateRefusal,
    ConnectorPromote,
    ConnectorPromotionGate,
    ConnectorRefusal,
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorTestEnvironment,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import Role
from vibesoar_policy.active import active_policy
from vibesoar_policy.engine import can
from vibesoar_policy.lint import LintFacts, lint_outcome
from vibesoar_policy.model import Action, Resource, ResourceKind, Subject

A = Action
C = ConnectorGateCheckName
G = ConnectorGateRefusal
R = ConnectorRefusal

CONNECTOR_ACTIONS = frozenset(
    {
        A.CONNECTOR_READ,
        A.CONNECTOR_SYNC,
        A.CONNECTOR_DEPLOY,
        A.CONNECTOR_TEST_RUN,
        A.CONNECTOR_PROMOTE,
        A.CONNECTOR_ROLLBACK,
        A.CONNECTOR_MARK_DEGRADED,
        A.CONNECTOR_EMERGENCY_STOP,
        A.CONNECTOR_APPROVE_OWNER,
        A.CONNECTOR_EVIDENCE_READ,
    }
)
"""Every ``connector.*`` action (ADR 0018 section 8, K17)."""
MUTATING_CONNECTOR_ACTIONS = CONNECTOR_ACTIONS - {A.CONNECTOR_READ, A.CONNECTOR_EVIDENCE_READ}
"""The ``connector.*`` actions that change something. In the RBAC document (CF-011) only the
``admin`` kind may hold them, and ``connector.approve_owner`` only an approver (G18)."""

CONNECTOR_ROUTE_ACTIONS: dict[str, Action] = {
    "listConnectorDefinitions": A.CONNECTOR_READ,
    "listConnectorVersions": A.CONNECTOR_READ,
    "getConnectorVersion": A.CONNECTOR_READ,
    "getConnectorVersionDiff": A.CONNECTOR_READ,
    "listConnectorTestRuns": A.CONNECTOR_READ,
    "listConnectorScenarioRuns": A.CONNECTOR_READ,
    "listConnectorShadowRuns": A.CONNECTOR_READ,
    "getConnectorPromotionGate": A.CONNECTOR_READ,
    "getConnectorActionDetail": A.CONNECTOR_READ,
    "syncConnectorDefinitions": A.CONNECTOR_SYNC,
    "startConnectorTestRun": A.CONNECTOR_TEST_RUN,
    "startConnectorScenarioRuns": A.CONNECTOR_TEST_RUN,
    "deployConnectorVersionToTest": A.CONNECTOR_DEPLOY,
    "approveConnectorVersionOwner": A.CONNECTOR_APPROVE_OWNER,
    "promoteConnectorVersionToProd": A.CONNECTOR_PROMOTE,
    "markConnectorVersionDegraded": A.CONNECTOR_MARK_DEGRADED,
    "rollbackConnector": A.CONNECTOR_ROLLBACK,
    "emergencyStopConnector": A.CONNECTOR_EMERGENCY_STOP,
    "resumeConnector": A.CONNECTOR_EMERGENCY_STOP,
    "getConnectorEvidence": A.CONNECTOR_EVIDENCE_READ,
    "getConnectorAsOf": A.CONNECTOR_EVIDENCE_READ,
}
"""The policy action each connector route checks (CN-020). Resume is checked as
``connector.emergency_stop`` plus :func:`resume_allowed`."""

AUDITED: dict[str, str] = {
    "syncConnectorDefinitions": AUDIT_VERSIONS_SYNCED,
    "startConnectorTestRun": AUDIT_TESTS_RUN,
    "startConnectorScenarioRuns": AUDIT_SCENARIOS_RUN,
    "deployConnectorVersionToTest": AUDIT_DEPLOYED_TO_TEST,
    "approveConnectorVersionOwner": AUDIT_OWNER_APPROVED,
    "promoteConnectorVersionToProd": AUDIT_PROMOTED_TO_PROD,
    "markConnectorVersionDegraded": AUDIT_DEGRADED,
    "rollbackConnector": AUDIT_ROLLED_BACK,
    "emergencyStopConnector": AUDIT_EMERGENCY_STOPPED,
    "resumeConnector": AUDIT_RESUMED,
    "getConnectorEvidence": AUDIT_EVIDENCE_READ,
}
"""The audit event of every mutating route, and of the evidence read (one audit record each)."""


@dataclass(frozen=True)
class ScriptHashFacts:
    action_id: str
    sha256: str
    test_sha256: str


@dataclass(frozen=True)
class ConnectorDiffSummary:
    """What a version changes against PROD, from the structural diff (CN-011). Names only."""

    reads_changed: bool = False
    """A read request, a mapping, a query or a limit changed."""
    actions_added: frozenset[str] = frozenset()
    actions_removed: frozenset[str] = frozenset()
    implementations_changed: frozenset[str] = frozenset()
    """Actions whose request, ``forEach``, dry-run mode or implementation kind changed."""
    effects_changed: frozenset[str] = frozenset()
    """Requests whose effect changed (``read`` and ``write``)."""
    risk_classes_changed: frozenset[str] = frozenset()
    """Actions whose risk class was raised or lowered."""
    blast_radius_changed: frozenset[str] = frozenset()
    """Actions whose blast-radius limit was raised or lowered."""
    scripts_changed: frozenset[str] = frozenset()
    """Actions whose script or script test changed."""
    declarative_actions_changed: frozenset[str] = frozenset()
    """The changed actions implemented declaratively: their PROD runs get a plan shadow."""

    @property
    def actions_changed(self) -> bool:
        return bool(
            self.actions_added
            or self.actions_removed
            or self.implementations_changed
            or self.risk_classes_changed
            or self.blast_radius_changed
            or self.scripts_changed
        )


def owner_approval_required(diff: ConnectorDiffSummary) -> bool:
    """K5: an action added, removed or reimplemented, an effect changed, a risk class or a
    blast radius raised or lowered, or a script changed needs the owner team. A change of
    reads, mappings or limits alone needs the second admin only."""
    return diff.actions_changed or bool(diff.effects_changed)


@dataclass(frozen=True)
class CheckFacts:
    """One sync check of the version (``connector_checks``)."""

    kind: ConnectorCheckKind
    passed: bool
    compiled_sha256: str | None = None


@dataclass(frozen=True)
class ConnectorTestRunFacts:
    run_id: str
    environment: ConnectorTestEnvironment
    status: ConnectorRunStatus
    compiled_sha256: str
    started_at: datetime
    guardrail_failures: int = 0
    tests_failed: int = 0
    failed_test_ids: tuple[str, ...] = ()
    script_coverage_percent: float | None = None


@dataclass(frozen=True)
class ConnectorScenarioRunFacts:
    run_id: str
    check: ConnectorScenarioCheck
    commit_sha: str
    status: ConnectorRunStatus
    started_at: datetime
    scenario_id: str | None = None
    scenario_sha256: str | None = None
    request_names: frozenset[str] = frozenset()


@dataclass(frozen=True)
class AuthorScenario:
    """One file of ``scenarios/`` at the version's commit."""

    scenario_id: str
    sha256: str


@dataclass(frozen=True)
class ConnectorShadowRunFacts:
    run_id: str
    kind: ConnectorShadowKind
    status: ConnectorShadowStatus
    prod_version: int
    polls: int = 0
    missing: int = 0
    plan_runs: int = 0
    plan_render_errors: int = 0
    """PROD runs the candidate could not be planned on (NB-050c: an Act notebook's gate
    refuses them)."""


@dataclass(frozen=True)
class OwnerApprovalFacts:
    """One recorded owner approval of the version (``approvals``, subject
    ``connector_version``) with the approver's roles and teams at the time."""

    approval_id: str
    approver_id: str
    approver_roles: frozenset[Role]
    approver_group_ids: frozenset[str]
    content_sha256: str
    compiled_sha256: str
    script_hashes: frozenset[ScriptHashFacts] = frozenset()


@dataclass(frozen=True)
class ConnectorVersionFacts:
    """What the gate needs to know about one version (ADR 0018 section 8)."""

    connector_id: str
    version: int
    status: ConnectorVersionStatus
    commit_sha: str
    content_sha256: str
    author_id: str
    compiled_sha256: str | None = None
    script_hashes: frozenset[ScriptHashFacts] = frozenset()
    contributor_ids: frozenset[str] = frozenset()
    """Authors of every commit to the folder since the PROD version; never the promoter."""
    deployed_by: str | None = None
    justification: str | None = None
    """The justification given at deploy-test (``connector_versions.justification``, K15)."""
    promotable: bool = False
    """The mock world models the product, so it has a TEST stage (K13)."""
    owner_approval_flag: bool | None = None
    """``connector_versions.owner_approval_required`` as stored at validation."""
    diff: ConnectorDiffSummary = field(default_factory=ConnectorDiffSummary)
    checks: tuple[CheckFacts, ...] = ()
    test_runs: tuple[ConnectorTestRunFacts, ...] = ()
    purity_required: frozenset[str] = frozenset()
    """Requests that need the purity proof: every non-``GET`` read and the request of
    every ``native`` dry run (CG7, K6)."""
    generated_checks: frozenset[ConnectorScenarioCheck] = frozenset(
        {ConnectorScenarioCheck.ERROR_MAPPING}
    )
    """The generated checks this version needs besides purity: error mapping always,
    target confinement and idempotency with actions (CN-022 decides)."""
    scenarios: frozenset[AuthorScenario] = frozenset()
    scenario_runs: tuple[ConnectorScenarioRunFacts, ...] = ()
    prod_version: int | None = None
    """The version PROD runs; ``None`` before the first promotion."""
    shadow_runs: tuple[ConnectorShadowRunFacts, ...] = ()
    shadow_min_polls: int = DEFAULT_SHADOW_MIN_POLLS
    dependencies: tuple[ConnectorDependency, ...] = ()
    """CG20, computed against the PROD playbooks and the switched-on automation rules."""
    owner_approvals: tuple[OwnerApprovalFacts, ...] = ()
    owner_group: str = "ciso-office"
    """``VIBESOAR_CONFIG_OWNER_GROUP`` (K5)."""
    lint: LintFacts | None = None
    """The content lint of the action scripts (AN-071); ``None`` refuses the ``lint`` check."""

    @property
    def needs_owner_approval(self) -> bool:
        """The stricter of the stored flag and the diff."""
        return bool(self.owner_approval_flag) or owner_approval_required(self.diff)

    def resource(self) -> Resource:
        return Resource(
            kind=ResourceKind.CONNECTOR_VERSION, id=f"{self.connector_id}:{self.version}"
        )


@dataclass(frozen=True)
class ConnectorGateResult:
    checks: tuple[ConnectorGateCheck, ...]
    owner_approval_required: bool
    shadow_min_polls: int = DEFAULT_SHADOW_MIN_POLLS

    @property
    def allowed(self) -> bool:
        return all(c.passed for c in self.checks)

    @property
    def refusal(self) -> ConnectorGateRefusal | None:
        """The first refusal in check order."""
        return next((c.refusal for c in self.checks if c.refusal is not None), None)

    def check(self, name: ConnectorGateCheckName) -> ConnectorGateCheck:
        return next(c for c in self.checks if c.name is name)

    def to_contract(self, facts: ConnectorVersionFacts, now: datetime) -> ConnectorPromotionGate:
        if facts.compiled_sha256 is None:
            msg = "a gate is shown for a compiled version"
            raise ValueError(msg)
        return ConnectorPromotionGate(
            connector_id=facts.connector_id,
            version=facts.version,
            commit_sha=facts.commit_sha,
            content_sha256=facts.content_sha256,
            compiled_sha256=facts.compiled_sha256,
            allowed=self.allowed,
            checks=list(self.checks),
            owner_approval_required=self.owner_approval_required,
            shadow_min_polls=self.shadow_min_polls,
            evaluated_at=now,
        )


def _ok(name: ConnectorGateCheckName, **evidence: object) -> ConnectorGateCheck:
    return ConnectorGateCheck.model_validate({"name": name, "passed": True, **evidence})


def _no(
    name: ConnectorGateCheckName, refusal: ConnectorGateRefusal, **evidence: object
) -> ConnectorGateCheck:
    return ConnectorGateCheck.model_validate(
        {"name": name, "passed": False, "refusal": refusal, **evidence}
    )


def _sync_check(facts: ConnectorVersionFacts, kind: ConnectorCheckKind) -> CheckFacts | None:
    """The sync check of ``kind``; after the compile only one on this compiled hash counts."""
    after_compile = kind not in (ConnectorCheckKind.SCHEMA, ConnectorCheckKind.COMPILE)
    found = [
        c
        for c in facts.checks
        if c.kind is kind
        and (
            not after_compile
            or (facts.compiled_sha256 is not None and c.compiled_sha256 == facts.compiled_sha256)
        )
    ]
    return found[-1] if found else None


def _script_hashes(facts: ConnectorVersionFacts, confirmed: ConnectorPromote) -> bool:
    given = {ScriptHashFacts(s.action_id, s.sha256, s.test_sha256) for s in confirmed.script_hashes}
    return given == set(facts.script_hashes)


def _schema(facts: ConnectorVersionFacts, confirmed: ConnectorPromote | None) -> ConnectorGateCheck:
    schema = _sync_check(facts, ConnectorCheckKind.SCHEMA)
    compiled = _sync_check(facts, ConnectorCheckKind.COMPILE)
    if (
        facts.compiled_sha256 is None
        or schema is None
        or not schema.passed
        or compiled is None
        or not compiled.passed
        or facts.status in (ConnectorVersionStatus.DRAFT, ConnectorVersionStatus.INVALID)
    ):
        return _no(C.SCHEMA, G.NOT_VALIDATED)
    if facts.connector_id in CODE_CONNECTORS or not facts.promotable:
        return _no(C.SCHEMA, G.NOT_PROMOTABLE)
    if facts.status is not ConnectorVersionStatus.IN_TEST:
        return _no(C.SCHEMA, G.NOT_IN_TEST)
    if confirmed is not None and (
        (confirmed.commit_sha, confirmed.content_sha256, confirmed.compiled_sha256)
        != (facts.commit_sha, facts.content_sha256, facts.compiled_sha256)
        or not _script_hashes(facts, confirmed)
    ):
        return _no(C.SCHEMA, G.HASH_MISMATCH)
    return _ok(C.SCHEMA)


def _kinds(facts: ConnectorVersionFacts) -> ConnectorGateCheck:
    check = _sync_check(facts, ConnectorCheckKind.KINDS)
    if check is None:
        return _no(C.KINDS, G.KINDS_MISSING)
    return _ok(C.KINDS) if check.passed else _no(C.KINDS, G.KINDS_FAILED)


def _last_test_run(facts: ConnectorVersionFacts) -> ConnectorTestRunFacts | None:
    """The last finished TEST or CI run on exactly this compiled hash."""
    runs = [
        r
        for r in facts.test_runs
        if r.compiled_sha256 == facts.compiled_sha256
        and r.environment is not ConnectorTestEnvironment.PROD
        and r.status is not ConnectorRunStatus.RUNNING
    ]
    return max(runs, key=lambda r: r.started_at) if runs else None


def _guardrails(facts: ConnectorVersionFacts) -> ConnectorGateCheck:
    check = _sync_check(facts, ConnectorCheckKind.GUARDRAILS)
    run = _last_test_run(facts)
    if check is None or run is None:
        return _no(C.GUARDRAILS, G.GUARDRAILS_MISSING)
    ids = [run.run_id]
    if not check.passed or run.guardrail_failures > 0 or run.status is ConnectorRunStatus.ERROR:
        return _no(C.GUARDRAILS, G.GUARDRAILS_FAILED, test_run_ids=ids)
    return _ok(C.GUARDRAILS, test_run_ids=ids)


def _replay(facts: ConnectorVersionFacts) -> ConnectorGateCheck:
    check = _sync_check(facts, ConnectorCheckKind.REPLAY)
    run = _last_test_run(facts)
    if check is None or run is None:
        return _no(C.REPLAY, G.REPLAY_MISSING)
    ids = [run.run_id]
    failed = list(run.failed_test_ids)
    if not check.passed or run.tests_failed > 0 or run.status is not ConnectorRunStatus.PASSED:
        return _no(C.REPLAY, G.REPLAY_FAILED, test_run_ids=ids, failed_test_ids=failed)
    coverage = run.script_coverage_percent
    if facts.script_hashes and (coverage is None or coverage < REQUIRED_SCRIPT_COVERAGE):
        return _no(C.REPLAY, G.COVERAGE_INSUFFICIENT, test_run_ids=ids)
    return _ok(C.REPLAY, test_run_ids=ids)


def _last_runs(
    facts: ConnectorVersionFacts, check: ConnectorScenarioCheck
) -> list[ConnectorScenarioRunFacts]:
    """Finished TEST runs of ``check`` for this commit, newest first."""
    runs = [
        r
        for r in facts.scenario_runs
        if r.check is check
        and r.commit_sha == facts.commit_sha
        and r.status is not ConnectorRunStatus.RUNNING
    ]
    return sorted(runs, key=lambda r: r.started_at, reverse=True)


def _read_purity(facts: ConnectorVersionFacts) -> ConnectorGateCheck:
    """Every request that needs the proof: the newest finished purity run covering it
    passed (a later failure overrides an earlier pass)."""
    if not facts.purity_required:
        return _ok(C.READ_PURITY)
    runs = _last_runs(facts, ConnectorScenarioCheck.READ_PURITY)
    failed: list[str] = []
    missing: list[str] = []
    counted: list[str] = []
    for name in sorted(facts.purity_required):
        last = next((r for r in runs if name in r.request_names), None)
        if last is None:
            missing.append(name)
            continue
        counted.append(last.run_id)
        if last.status is not ConnectorRunStatus.PASSED:
            failed.append(name)
    evidence: dict[str, object] = {"scenario_run_ids": sorted(set(counted))}
    if failed:
        return _no(C.READ_PURITY, G.PURITY_FAILED, request_names=failed + missing, **evidence)
    if missing:
        return _no(C.READ_PURITY, G.PURITY_MISSING, request_names=missing, **evidence)
    return _ok(C.READ_PURITY, **evidence)


def _scenarios(facts: ConnectorVersionFacts) -> ConnectorGateCheck:
    """Every generated check and every author scenario of this commit: the newest finished
    TEST run passed (ADR 0015 rule)."""
    failed: list[str] = []
    missing: list[str] = []
    counted: list[str] = []
    for check in sorted(facts.generated_checks - {ConnectorScenarioCheck.READ_PURITY}):
        runs = _last_runs(facts, check)
        if not runs:
            missing.append(check.value)
            continue
        counted.append(runs[0].run_id)
        if runs[0].status is not ConnectorRunStatus.PASSED:
            failed.append(check.value)
    authored = _last_runs(facts, ConnectorScenarioCheck.AUTHOR_SCENARIO)
    for scenario in sorted(facts.scenarios, key=lambda s: s.scenario_id):
        last = next(
            (
                r
                for r in authored
                if r.scenario_id == scenario.scenario_id and r.scenario_sha256 == scenario.sha256
            ),
            None,
        )
        if last is None:
            missing.append(scenario.scenario_id)
            continue
        counted.append(last.run_id)
        if last.status is not ConnectorRunStatus.PASSED:
            failed.append(scenario.scenario_id)
    evidence: dict[str, object] = {
        "scenario_run_ids": counted,
        "scenario_ids_failed": failed,
        "scenario_ids_missing": missing,
    }
    if failed:
        return _no(C.SCENARIOS, G.SCENARIOS_FAILED, **evidence)
    if missing:
        return _no(C.SCENARIOS, G.SCENARIOS_MISSING, **evidence)
    return _ok(C.SCENARIOS, **evidence)


def _shadow(facts: ConnectorVersionFacts, confirmed: ConnectorPromote | None) -> ConnectorGateCheck:
    """K7. A changed read: at least ``shadow_min_polls`` reviewed read shadow polls against
    the PROD version, and any ``missing`` item confirmed. A changed declarative action: the
    plan shadow reviewed, waived when no PROD run happened during TEST. Waived for a first
    promotion and for script-only changes (scripts have no shadow)."""
    prod = facts.prod_version
    required = facts.shadow_min_polls
    reads = facts.diff.reads_changed
    plans = bool(facts.diff.declarative_actions_changed)
    if prod is None or not (reads or plans):
        return _ok(C.SHADOW, waived=True)
    reviewed = None if confirmed is None else frozenset(confirmed.reviewed_shadow_run_ids)
    done = [
        r
        for r in facts.shadow_runs
        if r.prod_version == prod and r.status is ConnectorShadowStatus.COMPLETED
    ]
    counted = [r for r in done if reviewed is None or r.run_id in reviewed]
    read_runs = [r for r in counted if r.kind is ConnectorShadowKind.READ]
    polls = sum(r.polls for r in read_runs)
    missing = sum(r.missing for r in read_runs)
    evidence: dict[str, object] = {
        "shadow_run_ids": sorted(r.run_id for r in counted),
        "shadow_polls": polls,
        "shadow_polls_required": required,
        "shadow_missing": missing,
    }
    if reads:
        if polls < required:
            ran = sum(r.polls for r in done if r.kind is ConnectorShadowKind.READ)
            refusal = G.SHADOW_NOT_REVIEWED if ran >= required else G.SHADOW_INSUFFICIENT
            return _no(C.SHADOW, refusal, **evidence)
        if missing and (confirmed is None or not confirmed.missing_confirmed):
            return _no(C.SHADOW, G.SHADOW_MISSING_UNCONFIRMED, **evidence)
    if plans:
        plan_done = [r for r in done if r.kind is ConnectorShadowKind.PLAN and r.plan_runs > 0]
        plan_seen = [r for r in counted if r.kind is ConnectorShadowKind.PLAN and r.plan_runs > 0]
        if plan_done and not plan_seen:
            return _no(C.SHADOW, G.PLAN_SHADOW_NOT_REVIEWED, **evidence)
    return _ok(C.SHADOW, **evidence)


def _dependencies(facts: ConnectorVersionFacts) -> ConnectorGateCheck:
    if not facts.dependencies:
        return _ok(C.DEPENDENCIES)
    deps = list(facts.dependencies)
    in_use = any(d.kind is ConnectorDependencyKind.ACTION_IN_USE for d in deps)
    refusal = G.ACTION_IN_USE if in_use else G.AUTOMATION_RISK_RAISED
    return _no(C.DEPENDENCIES, refusal, dependencies=deps)


def _owner_refusal(
    facts: ConnectorVersionFacts, approval: OwnerApprovalFacts, promoter: str | None
) -> ConnectorGateRefusal | None:
    if Role.APPROVER not in approval.approver_roles or (
        facts.owner_group not in approval.approver_group_ids
    ):
        return G.OWNER_NOT_IN_TEAM
    conflicts = {facts.author_id, *facts.contributor_ids, facts.deployed_by, promoter}
    if approval.approver_id in conflicts:
        return G.OWNER_CONFLICT
    if (approval.content_sha256, approval.compiled_sha256, approval.script_hashes) != (
        facts.content_sha256,
        facts.compiled_sha256,
        facts.script_hashes,
    ):
        return G.OWNER_APPROVAL_STALE
    return None


def _owner_approval(facts: ConnectorVersionFacts, promoter: str | None) -> ConnectorGateCheck:
    if not facts.needs_owner_approval:
        return _ok(C.OWNER_APPROVAL, waived=True)
    if not facts.owner_approvals:
        return _no(C.OWNER_APPROVAL, G.OWNER_APPROVAL_MISSING)
    refusals: list[ConnectorGateRefusal] = []
    for approval in facts.owner_approvals:
        refusal = _owner_refusal(facts, approval, promoter)
        if refusal is None:
            return _ok(C.OWNER_APPROVAL, approval_id=approval.approval_id)
        refusals.append(refusal)
    return _no(C.OWNER_APPROVAL, refusals[-1])


def _four_eyes(subject: Subject, facts: ConnectorVersionFacts) -> ConnectorGateCheck:
    if Role.PLATFORM_ADMIN not in subject.roles or not any(
        A.CONNECTOR_PROMOTE in active_policy().rules.get(role, {}) for role in subject.roles
    ):
        return _no(C.FOUR_EYES, G.PROMOTER_NOT_ADMIN)
    uid = subject.user_id
    if uid == facts.author_id:
        return _no(C.FOUR_EYES, G.OWN_COMMIT)
    if uid in facts.contributor_ids:
        return _no(C.FOUR_EYES, G.OWN_CONTRIBUTION)
    if uid == facts.deployed_by:
        return _no(C.FOUR_EYES, G.OWN_DEPLOYMENT)
    return _ok(C.FOUR_EYES)


def four_eyes_check(subject: Subject, facts: ConnectorVersionFacts) -> ConnectorGateCheck:
    """The gate's ``four_eyes`` check alone: who may decide a lint waiver (AN-071)."""
    return _four_eyes(subject, facts)


def lint_check(subject: Subject, facts: ConnectorVersionFacts) -> ConnectorGateCheck:
    """AN-071: the one gate rule of :mod:`vibesoar_policy.lint` over the scripts' lint;
    the author, the contributors and the deployer never approve a waiver of it."""
    excluded = frozenset({facts.author_id, *facts.contributor_ids}) | (
        frozenset({facts.deployed_by}) if facts.deployed_by is not None else frozenset()
    )
    outcome = lint_outcome(facts.lint, excluded=excluded, subject_id=subject.user_id)
    if outcome.refusal is None:
        return _ok(C.LINT, lint=outcome.evidence())
    return _no(C.LINT, G(outcome.refusal.value), lint=outcome.evidence())


def _justification(
    facts: ConnectorVersionFacts, confirmed: ConnectorPromote | None
) -> ConnectorGateCheck:
    """K15 (BD-001): the version was deployed with a valid justification, and the promoter
    gives one too. No work item is read: change management is outside KNOTS."""
    given = facts.justification
    if given is None or not justification_valid(given):
        return _no(C.JUSTIFICATION, G.JUSTIFICATION_MISSING)
    if confirmed is not None and not justification_valid(confirmed.justification):
        return _no(C.JUSTIFICATION, G.JUSTIFICATION_MISSING, justification=given)
    return _ok(C.JUSTIFICATION, justification=given)


def connector_promotion_allowed(
    subject: Subject,
    facts: ConnectorVersionFacts,
    confirmed: ConnectorPromote | None = None,
) -> ConnectorGateResult:
    """The promotion gate of ADR 0018 section 8, every check in order with its evidence.

    For the preview (``getConnectorPromotionGate``) pass ``confirmed=None``: the version's
    own hashes count, every completed shadow run counts as reviewed, and ``missing`` read
    shadow items show as unconfirmed. For the promotion pass the ``ConnectorPromote`` body.

    Never wider than the engine's own promote rule: when every other check passes and
    ``can`` refuses ``CONNECTOR_PROMOTE``, the four-eyes check fails with ``no_rule``.
    """
    promoter = subject.user_id if confirmed is not None else None
    checks = (
        _schema(facts, confirmed),
        _kinds(facts),
        _guardrails(facts),
        _replay(facts),
        _read_purity(facts),
        _scenarios(facts),
        _shadow(facts, confirmed),
        _dependencies(facts),
        _owner_approval(facts, promoter),
        lint_check(subject, facts),
        _four_eyes(subject, facts),
        _justification(facts, confirmed),
    )
    result = ConnectorGateResult(checks, facts.needs_owner_approval, facts.shadow_min_polls)
    others = all(c.passed for c in checks if c.name is not C.LINT)
    if others and not can(subject, A.CONNECTOR_PROMOTE, facts.resource()):
        refused = tuple(_no(C.FOUR_EYES, G.NO_RULE) if c.name is C.FOUR_EYES else c for c in checks)
        return ConnectorGateResult(refused, facts.needs_owner_approval, facts.shadow_min_polls)
    return result


@dataclass(frozen=True)
class ConnectorDecision:
    refusal: ConnectorRefusal | None = None

    @property
    def allowed(self) -> bool:
        return self.refusal is None

    def __bool__(self) -> bool:
        return self.allowed


ALLOWED = ConnectorDecision()


def _role(subject: Subject, action: Action, kind: ResourceKind) -> ConnectorDecision | None:
    if not can(subject, action, Resource(kind=kind)):
        return ConnectorDecision(R.NO_RULE)
    return None


def owner_approval_allowed(
    subject: Subject,
    facts: ConnectorVersionFacts,
    *,
    content_sha256: str,
    compiled_sha256: str,
    script_hashes: Set[ScriptHashFacts] = frozenset(),
) -> ConnectorDecision:
    """``approveConnectorVersionOwner``: an ``approver`` of the owner team (K5) who is not
    the author, a contributor or the deployer, for a version in TEST that needs it, bound
    to the hashes the approver saw (CN-T15)."""
    denied = _role(subject, A.CONNECTOR_APPROVE_OWNER, ResourceKind.CONNECTOR_VERSION)
    if denied is not None:
        return denied
    if facts.status is not ConnectorVersionStatus.IN_TEST:
        return ConnectorDecision(R.NOT_IN_TEST)
    if not facts.needs_owner_approval:
        return ConnectorDecision(R.OWNER_APPROVAL_NOT_REQUIRED)
    if facts.owner_group not in subject.group_ids:
        return ConnectorDecision(R.OWNER_NOT_IN_TEAM)
    if subject.user_id in {facts.author_id, *facts.contributor_ids, facts.deployed_by}:
        return ConnectorDecision(R.OWNER_CONFLICT)
    if (content_sha256, compiled_sha256, frozenset(script_hashes)) != (
        facts.content_sha256,
        facts.compiled_sha256,
        facts.script_hashes,
    ):
        return ConnectorDecision(R.HASH_MISMATCH)
    return ALLOWED


def mark_degraded_allowed(subject: Subject, status: ConnectorVersionStatus) -> ConnectorDecision:
    """``markConnectorVersionDegraded``: a platform admin or SOC lead, on the PROD version."""
    denied = _role(subject, A.CONNECTOR_MARK_DEGRADED, ResourceKind.CONNECTOR_VERSION)
    if denied is not None:
        return denied
    if status is not ConnectorVersionStatus.IN_PROD:
        return ConnectorDecision(R.NOT_IN_PROD)
    return ALLOWED


@dataclass(frozen=True)
class ConnectorRollbackFacts:
    """The PROD side of a connector, as the activations and versions say."""

    prod_version: int | None
    prod_status: ConnectorVersionStatus | None
    previous_version: int | None
    """The immediately previous PROD version (the ``from`` of the activation that switched
    to the PROD version), ``None`` if there is none."""
    restore_previous: RestorePrevious | None
    """What the promotion of the PROD version recorded."""
    previous_passes_today: bool
    """The previous version passes today's guardrails, kinds and replay tests."""


def connector_rollback_allowed(
    subject: Subject, facts: ConnectorRollbackFacts, *, from_version: int, to_version: int
) -> ConnectorDecision:
    """``rollbackConnector``: any platform admin, without a second person, from a
    degraded PROD version to the immediately previous PROD version exactly as confirmed,
    if it passes today's checks and the promotion did not block the restore. Anything else
    is a new commit through the whole life cycle."""
    denied = _role(subject, A.CONNECTOR_ROLLBACK, ResourceKind.CONNECTOR)
    if denied is not None:
        return denied
    if facts.prod_version is None or facts.prod_status is not ConnectorVersionStatus.DEGRADED:
        return ConnectorDecision(R.NOT_DEGRADED)
    if from_version != facts.prod_version:
        return ConnectorDecision(R.VERSION_MISMATCH)
    if facts.previous_version is None:
        return ConnectorDecision(R.NO_PREVIOUS_VERSION)
    if to_version != facts.previous_version:
        return ConnectorDecision(R.NOT_IMMEDIATE_PREDECESSOR)
    if facts.restore_previous is RestorePrevious.BLOCKED:
        return ConnectorDecision(R.RESTORE_BLOCKED)
    if not facts.previous_passes_today:
        return ConnectorDecision(R.PREVIOUS_FAILS_CHECKS)
    return ALLOWED


@dataclass(frozen=True)
class ConnectorStopFacts:
    """The open emergency stop of a connector, if any (``connector_activations``)."""

    stop_activation_id: str | None = None
    stopped_by: str | None = None


def stop_allowed(subject: Subject, facts: ConnectorStopFacts) -> ConnectorDecision:
    """``emergencyStopConnector``: any platform admin or SOC lead, at once (K18)."""
    denied = _role(subject, A.CONNECTOR_EMERGENCY_STOP, ResourceKind.CONNECTOR)
    if denied is not None:
        return denied
    if facts.stop_activation_id is not None:
        return ConnectorDecision(R.ALREADY_STOPPED)
    return ALLOWED


def resume_allowed(
    subject: Subject, facts: ConnectorStopFacts, *, stop_activation_id: str
) -> ConnectorDecision:
    """``resumeConnector``: a platform admin or SOC lead who is not the person who stopped
    it, for exactly the open stop (K18). The database repeats the rule."""
    denied = _role(subject, A.CONNECTOR_EMERGENCY_STOP, ResourceKind.CONNECTOR)
    if denied is not None:
        return denied
    if facts.stop_activation_id is None or facts.stopped_by is None:
        return ConnectorDecision(R.NOT_STOPPED)
    if stop_activation_id != facts.stop_activation_id:
        return ConnectorDecision(R.STOP_MISMATCH)
    if subject.user_id == facts.stopped_by:
        return ConnectorDecision(R.SAME_PERSON)
    return ALLOWED
