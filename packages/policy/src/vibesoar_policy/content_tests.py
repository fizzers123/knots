"""The promotion gate and the rollback of flows (LIVE L8, L10, ADR 0015).

:func:`promotion_allowed` is the whole gate for promoting a flow version from TEST to
PROD. It checks, in this order, and reports every check with its evidence:

1. ``unit_test``: a passing test report at 100 % line coverage;
2. ``test_run``: the version is in TEST with the hashes the promoter confirmed, and its
   last TEST pipeline run was clean;
3. ``scenarios``: the version has at least :data:`MIN_SCENARIOS` scenarios (a positive
   story and a negative or edge case, ADR 0015; LR-15), and the last finished TEST run
   of each one, for the version's commit and the scenario's current content, passed.
   A **decision flow** (SIMPLE S3) also needs scenarios that expect at least
   :data:`MIN_DECISION_OUTCOMES` different outcomes (verdict, risk class, score bucket,
   detections; ``ExpectedDecision.outcome``): a flow that always answers "low" must not
   pass two "low" scenarios;
4. ``shadow``: completed shadow runs of this version against the version PROD runs now
   add up to at least N batches (default 3), counting only the runs the promoter
   confirmed having seen. Waived for a flow's first promotion (nothing in PROD yet).
   **Recorded** runs (batches from Bronze, LAYERS L8) count like live ones if their
   window lies within the 7 days before the run started; the check lists them as
   recorded (``recorded_shadow_run_ids``). A recorded run with an older or missing
   window counts not;
5. ``lint`` (AN-071): no blocking lint finding of the notebook without an approved,
   unexpired waiver (:func:`vibesoar_policy.lint.lint_outcome`); warnings never block, and
   missing lint facts refuse (``lint_unavailable``);
6. ``four_eyes``: the caller is a platform admin and neither the author, a contributor
   since the version in PROD, nor the deployer.

``can(subject, FLOW_PROMOTE, ...)`` keeps checking 1, 2 and 6 only; the promote route
must use :func:`promotion_allowed` (LV-012). :func:`rollback_allowed` lets any platform
admin roll PROD back from a ``degraded`` version to the previous good one: no second
person, because it returns to what was approved before. It is audited as
``flow.rolled_back`` like every flow change.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from vibesoar_contracts.content_tests import (
    AUDIT_FLOW_ROLLED_BACK,
    DEFAULT_SHADOW_BATCHES,
    MAX_RECORDED_DAYS,
    PromotionCheck,
    PromotionCheckName,
    PromotionGate,
    PromotionRefusal,
    ScenarioEnvironment,
    ScenarioRunStatus,
    ShadowRunStatus,
)
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.lint_gate import LintCheckEvidence
from vibesoar_policy.active import active_policy
from vibesoar_policy.engine import can, promotion_four_eyes
from vibesoar_policy.lint import lint_outcome
from vibesoar_policy.model import (
    Action,
    ContentTestFacts,
    Context,
    Decision,
    FlowVersionFacts,
    Reason,
    Resource,
    ResourceKind,
    RollbackFacts,
    ScenarioFacts,
    ScenarioRunFacts,
    ShadowRunFacts,
    Subject,
    allow,
    deny,
)

AUDITED: dict[Action, str] = {Action.FLOW_ROLLBACK: AUDIT_FLOW_ROLLED_BACK}
"""The audit event every allowed rollback writes (one audit record, one activity entry)."""

C = PromotionCheckName

MIN_SCENARIOS = 2
"""Scenarios a flow version needs at least (LR-15): one alone is too easy to weaken."""
MIN_DECISION_OUTCOMES = 2
"""Different expected outcomes the scenarios of a decision flow need at least (SIMPLE S3)."""


@dataclass(frozen=True)
class GateCheck:
    name: PromotionCheckName
    refusal: Reason | None = None
    waived: bool = False
    scenario_ids_passed: tuple[str, ...] = ()
    scenario_ids_failed: tuple[str, ...] = ()
    scenario_ids_missing: tuple[str, ...] = ()
    shadow_batches: int | None = None
    shadow_batches_required: int | None = None
    shadow_run_ids: tuple[str, ...] = ()
    recorded_shadow_run_ids: tuple[str, ...] = ()
    """The counted runs whose batches came from Bronze (LAYERS L8)."""
    lint: LintCheckEvidence | None = None

    @property
    def passed(self) -> bool:
        return self.refusal is None


@dataclass(frozen=True)
class PromotionGateResult:
    checks: tuple[GateCheck, ...] = field(default_factory=tuple)
    required_shadow_batches: int = DEFAULT_SHADOW_BATCHES

    @property
    def allowed(self) -> bool:
        return all(c.passed for c in self.checks)

    @property
    def decision(self) -> Decision:
        """The first refusal in check order, else allowed."""
        for check in self.checks:
            if check.refusal is not None:
                return deny(check.refusal)
        return allow()

    def to_contract(
        self, *, flow_id: str, version: int, commit_sha: str, now: datetime
    ) -> PromotionGate:
        return PromotionGate(
            flow_id=flow_id,
            version=version,
            commit_sha=commit_sha,
            allowed=self.allowed,
            checks=[_check_contract(c) for c in self.checks],
            shadow_batches_required=self.required_shadow_batches,
            evaluated_at=now,
        )


def _check_contract(check: GateCheck) -> PromotionCheck:
    return PromotionCheck(
        name=check.name,
        passed=check.passed,
        refusal=None if check.refusal is None else PromotionRefusal(check.refusal.value),
        waived=check.waived,
        scenario_ids_passed=list(check.scenario_ids_passed),
        scenario_ids_failed=list(check.scenario_ids_failed),
        scenario_ids_missing=list(check.scenario_ids_missing),
        shadow_batches=check.shadow_batches,
        shadow_batches_required=check.shadow_batches_required,
        shadow_run_ids=list(check.shadow_run_ids),
        recorded_shadow_run_ids=list(check.recorded_shadow_run_ids),
        lint=check.lint,
    )


def _unit_test(facts: FlowVersionFacts) -> GateCheck:
    return GateCheck(C.UNIT_TEST, None if facts.sufficient_test else Reason.TEST_INSUFFICIENT)


def _test_run(facts: FlowVersionFacts, ctx: Context) -> GateCheck:
    if facts.status is not FlowVersionStatus.IN_TEST:
        return GateCheck(C.TEST_RUN, Reason.NOT_IN_TEST)
    if not facts.clean_test_run:
        return GateCheck(C.TEST_RUN, Reason.TEST_RUN_MISSING)
    confirmed = (ctx.confirmed_commit_sha, ctx.confirmed_notebook_sha256, ctx.confirmed_test_sha256)
    if confirmed != (facts.commit_sha, facts.notebook_sha256, facts.test_sha256):
        return GateCheck(C.TEST_RUN, Reason.HASH_MISMATCH)
    return GateCheck(C.TEST_RUN)


def _last_finished(
    scenario: ScenarioFacts, runs: tuple[ScenarioRunFacts, ...], commit_sha: str
) -> ScenarioRunFacts | None:
    matching = [
        r
        for r in runs
        if r.scenario_id == scenario.scenario_id
        and r.scenario_sha256 == scenario.sha256
        and r.commit_sha == commit_sha
        and r.environment is ScenarioEnvironment.TEST
        and r.status is not ScenarioRunStatus.RUNNING
    ]
    return max(matching, key=lambda r: r.started_at) if matching else None


def scenario_check(
    content: ContentTestFacts | None,
    commit_sha: str,
    decision_outcomes: frozenset[str] | None = None,
) -> GateCheck:
    """At least :data:`MIN_SCENARIOS` scenarios, and every one's last finished TEST run
    for ``commit_sha`` passed. A later failure overrides an earlier pass; a CI run or a
    run of other scenario content counts not. ``decision_outcomes``: for a decision flow,
    the outcomes its scenarios expect (at least :data:`MIN_DECISION_OUTCOMES`
    different ones); ``None`` for a data flow."""
    if content is None or not content.scenarios:
        return GateCheck(C.SCENARIOS, Reason.SCENARIOS_MISSING)
    passed: list[str] = []
    failed: list[str] = []
    missing: list[str] = []
    for scenario in sorted(content.scenarios, key=lambda s: s.scenario_id):
        last = _last_finished(scenario, content.scenario_runs, commit_sha)
        if last is None:
            missing.append(scenario.scenario_id)
        elif last.status is ScenarioRunStatus.PASSED:
            passed.append(scenario.scenario_id)
        else:
            failed.append(scenario.scenario_id)
    refusal = Reason.SCENARIOS_FAILED if failed else Reason.SCENARIOS_MISSING if missing else None
    if refusal is None and len({s.scenario_id for s in content.scenarios}) < MIN_SCENARIOS:
        refusal = Reason.SCENARIOS_MISSING
    if (
        refusal is None
        and decision_outcomes is not None
        and len(decision_outcomes) < MIN_DECISION_OUTCOMES
    ):
        refusal = Reason.SCENARIOS_MISSING
    return GateCheck(
        C.SCENARIOS,
        refusal,
        scenario_ids_passed=tuple(passed),
        scenario_ids_failed=tuple(failed),
        scenario_ids_missing=tuple(missing),
    )


def recorded_window_counts(run: ShadowRunFacts) -> bool:
    """A live run counts; a recorded run (LAYERS L8) only if its Bronze window lies within
    the :data:`MAX_RECORDED_DAYS` days before the run started. Missing facts count not."""
    if not run.recorded:
        return True
    start, end, started = run.window_from, run.window_to, run.started_at
    if start is None or end is None or started is None:
        return False
    return started - timedelta(days=MAX_RECORDED_DAYS) <= start < end <= started


def shadow_check(content: ContentTestFacts | None, reviewed: frozenset[str] | None) -> GateCheck:
    """At least ``required_shadow_batches`` completed batches against the PROD version,
    among the runs the promoter reviewed (``None``: a preview, every completed run).
    Recorded runs count within their 7-day window and are listed as recorded (L8)."""
    if content is None:
        return GateCheck(C.SHADOW, Reason.SHADOW_INSUFFICIENT)
    required = content.required_shadow_batches
    if content.prod_version is None:
        return GateCheck(C.SHADOW, waived=True, shadow_batches_required=required)
    completed = [
        r
        for r in content.shadow_runs
        if r.candidate_version == content.version
        and r.prod_version == content.prod_version
        and r.status is ShadowRunStatus.COMPLETED
        and recorded_window_counts(r)
    ]
    counted = [r for r in completed if reviewed is None or r.run_id in reviewed]
    batches = sum(r.batches for r in counted)
    refusal: Reason | None = None
    if batches < required:
        enough_ran = sum(r.batches for r in completed) >= required
        refusal = Reason.SHADOW_NOT_REVIEWED if enough_ran else Reason.SHADOW_INSUFFICIENT
    return GateCheck(
        C.SHADOW,
        refusal,
        shadow_batches=batches,
        shadow_batches_required=required,
        shadow_run_ids=tuple(sorted(r.run_id for r in counted)),
        recorded_shadow_run_ids=tuple(sorted(r.run_id for r in counted if r.recorded)),
    )


def _four_eyes(subject: Subject, facts: FlowVersionFacts) -> GateCheck:
    rules = active_policy().rules
    if not any(Action.FLOW_PROMOTE in rules.get(role, {}) for role in subject.roles):
        return GateCheck(C.FOUR_EYES, Reason.NO_RULE)
    return GateCheck(C.FOUR_EYES, promotion_four_eyes(subject, facts))


def four_eyes_check(subject: Subject, facts: FlowVersionFacts) -> GateCheck:
    """The gate's ``four_eyes`` check alone: who may decide a lint waiver (AN-071)."""
    return _four_eyes(subject, facts)


def lint_check(subject: Subject, facts: FlowVersionFacts) -> GateCheck:
    """AN-071: the one gate rule of :mod:`vibesoar_policy.lint` over the notebook's lint;
    the author, the contributors and the deployer never approve a waiver of it."""
    excluded = frozenset({facts.author_id, *facts.contributor_ids}) | (
        frozenset({facts.deployed_by}) if facts.deployed_by is not None else frozenset()
    )
    outcome = lint_outcome(facts.lint, excluded=excluded, subject_id=subject.user_id)
    refusal = None if outcome.refusal is None else Reason(outcome.refusal.value)
    return GateCheck(C.LINT, refusal, lint=outcome.evidence())


def promotion_allowed(
    subject: Subject,
    resource: Resource,
    context: Context | None = None,
    *,
    decision_outcomes: frozenset[str] | None = None,
) -> PromotionGateResult:
    """The promotion gate (L8). ``resource`` is the ``FLOW_VERSION`` with its
    ``flow_version`` facts and their ``content_tests``. Deny by default: missing facts
    fail every check that needs them.

    For the preview (``getFlowPromotionGate``) pass the version's own hashes as the
    confirmed ones and ``reviewed_shadow_run_ids=None``; for the promotion itself, the
    hashes and shadow run IDs of the ``FlowPromote`` body. For a decision flow pass the
    outcomes its scenarios expect (``decision_outcomes``, see :func:`scenario_check`).

    Never wider than the engine's own promote rule: when every other check passes and
    ``can`` refuses ``FLOW_PROMOTE``, the four-eyes check fails with ``no_rule``."""
    ctx = context if context is not None else Context()
    facts = resource.flow_version
    if resource.kind is not ResourceKind.FLOW_VERSION or facts is None:
        refused = tuple(GateCheck(name, Reason.WRONG_RESOURCE) for name in PromotionCheckName)
        return PromotionGateResult(refused)
    content = facts.content_tests
    checks = (
        _unit_test(facts),
        _test_run(facts, ctx),
        scenario_check(content, facts.commit_sha, decision_outcomes),
        shadow_check(content, ctx.reviewed_shadow_run_ids),
        lint_check(subject, facts),
        _four_eyes(subject, facts),
    )
    required = content.required_shadow_batches if content else DEFAULT_SHADOW_BATCHES
    result = PromotionGateResult(checks, required_shadow_batches=required)
    others = all(c.passed for c in checks if c.name is not C.LINT)
    if others and not can(subject, Action.FLOW_PROMOTE, resource, ctx):
        return PromotionGateResult(
            (*checks[:-1], GateCheck(C.FOUR_EYES, Reason.NO_RULE)),
            result.required_shadow_batches,
        )
    return result


def rollback_resource(flow_id: str, facts: RollbackFacts) -> Resource:
    return Resource(kind=ResourceKind.FLOW, id=flow_id, rollback=facts)


def rollback_allowed(
    subject: Subject, flow_id: str, facts: RollbackFacts, *, from_version: int, to_version: int
) -> Decision:
    """Any platform admin, without a second person, from a degraded PROD version to the
    previous good one exactly as confirmed (``FlowRollback``). Audited as
    ``AUDITED[Action.FLOW_ROLLBACK]``."""
    ctx = Context(confirmed_from_version=from_version, confirmed_to_version=to_version)
    return can(subject, Action.FLOW_ROLLBACK, rollback_resource(flow_id, facts), ctx)
