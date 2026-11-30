"""Validation of one version: schema, compile, guardrail suite, access suite.

Every domain the same way, through its ``ConfigDomainSpec``
(``vibesoar_policy.config.domains``): RBAC exactly as before the registry, ``sla`` with its
own parts (FT-040). Pure functions over the domain's files (``content.DomainFiles``); the
service stores the results (``config_checks``, ``access_test_runs``) and the status they
give: ``validated`` when all four pass, ``invalid`` otherwise. Failures carry schema
paths, case ids, reason codes and guardrail ids, never a value of a document.

- **schema**: the strict schema and the safe YAML reader (no anchors, aliases, tags,
  duplicate keys, at most 256 KiB, unknown keys refused), as the domain's compiler
  applies them;
- **compile**: the documents compile into the domain's value and pass the guardrails the
  compiler applies (RBAC: G1 to G17; SLA: SLA1 to SLA6);
- **guardrails**: the guardrail suite on exactly the compiled hash (RBAC: the sweep over
  every reachable role set, action and synthetic resource);
- **access_suite**: the bank's cases (``config/<domain>/tests/*.yaml``) on the compiled
  value; a case of the PROD suite that is missing is refused (``access_case_removed``,
  CF-T4), a changed expectation is listed (the gate then needs the owner approval).
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime

from vibesoar_contracts.config import (
    MAX_FAILURES,
    AccessTestRunStatus,
    ConfigCheck,
    ConfigCheckKind,
    ConfigDomainId,
    ConfigFailure,
    ConfigVersionStatus,
)
from vibesoar_policy.config.domains import (
    CompiledValue,
    ConfigDomainSpec,
    GuardrailRun,
    RbacSpec,
    SuiteSet,
    rbac_value,
    spec_for,
)
from vibesoar_policy.config.domains import sweep_failures as _sweep_failures
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, RefusalReason
from vibesoar_policy.config.sweep import SweepResult, guardrail_sweep
from vibesoar_policy.policy_set import PolicySet

ACCESS_CASE_REMOVED = "access_case_removed"
_SWEEPS: dict[str, SweepResult] = {}
_SWEEP_CACHE = 32
RBAC = ConfigDomainId.RBAC


def sweep(policy: PolicySet) -> SweepResult:
    """The guardrail sweep of ``policy``. A pure function of the rule tables, so the
    result is kept per canonical hash for the last few values (a sync of several commits
    with the same rules, the baseline at every start)."""
    key = policy.sha256()
    found = _SWEEPS.get(key)
    if found is None:
        found = guardrail_sweep(policy)
        if len(_SWEEPS) >= _SWEEP_CACHE:
            _SWEEPS.pop(next(iter(_SWEEPS)))
        _SWEEPS[key] = found
    return found


def guardrail_run(spec: ConfigDomainSpec, compiled: CompiledValue) -> GuardrailRun:
    """The domain's guardrail suite; RBAC's sweep through the cache of :func:`sweep`."""
    if isinstance(spec, RbacSpec):
        result = sweep(rbac_value(compiled).policy)
        return GuardrailRun(result.decisions, result.failure_count, _sweep_failures(result))
    return spec.guardrails(compiled)


def sweep_failures(result: SweepResult) -> list[ConfigFailure]:
    """The sweep names invariants, never values: ``sweep.<invariant>``."""
    return list(_sweep_failures(result))


@dataclass(frozen=True)
class SuiteOutcome:
    """What ``access_test_runs`` records of one run of both suites."""

    status: AccessTestRunStatus
    guardrail_decisions: int = 0
    guardrail_failures: int = 0
    cases_total: int = 0
    cases_passed: int = 0
    cases_failed: int = 0
    failed_case_ids: tuple[str, ...] = ()
    removed_case_ids: tuple[str, ...] = ()
    changed_case_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class Validation:
    compiled: CompiledValue | None
    checks: tuple[ConfigCheck, ...]
    suite: SuiteOutcome | None = None
    """``None`` when nothing compiled (no suite ran)."""
    suites: SuiteSet | None = None

    @property
    def passed(self) -> bool:
        return len(self.checks) == len(ConfigCheckKind) and all(c.passed for c in self.checks)

    @property
    def status(self) -> ConfigVersionStatus:
        return ConfigVersionStatus.VALIDATED if self.passed else ConfigVersionStatus.INVALID

    def failures(self) -> list[ConfigFailure]:
        return [f for c in self.checks for f in c.failures][:MAX_FAILURES]


def _check(
    kind: ConfigCheckKind,
    failures: Sequence[ConfigFailure],
    now: datetime,
    *,
    total: int | None = None,
    compiled_sha256: str | None = None,
) -> ConfigCheck:
    count = len(failures) if total is None else total
    return ConfigCheck(
        kind=kind,
        passed=count == 0,
        compiled_sha256=compiled_sha256,
        failures=list(failures[:MAX_FAILURES]),
        failure_count=count,
        checked_at=now,
    )


def run_both(
    compiled: CompiledValue,
    suite_files: Mapping[str, bytes],
    prod_suites: SuiteSet | None,
    now: datetime,
    domain: ConfigDomainId = RBAC,
) -> tuple[ConfigCheck, ConfigCheck, SuiteOutcome, SuiteSet]:
    """The guardrail suite and the access suite on ``compiled`` (RBAC's sweep is the slow
    part: about two seconds; callers run it in a thread)."""
    spec = spec_for(domain)
    digest = compiled.sha256()
    result_sweep = guardrail_run(spec, compiled)
    guardrails = _check(
        ConfigCheckKind.GUARDRAILS,
        result_sweep.failures,
        now,
        total=result_sweep.failure_count,
        compiled_sha256=digest,
    )
    try:
        suites = spec.load_suites(suite_files)
    except ConfigRefusedError as error:
        failures = error.failures()
        access = _check(
            ConfigCheckKind.ACCESS_SUITE,
            failures,
            now,
            total=len(error.refusals),
            compiled_sha256=digest,
        )
        outcome = SuiteOutcome(
            status=AccessTestRunStatus.ERROR,
            guardrail_decisions=result_sweep.decisions,
            guardrail_failures=result_sweep.failure_count,
        )
        return guardrails, access, outcome, SuiteSet(domain)
    result = spec.run_suites(compiled, suites)
    comparison = spec.compare_suites(prod_suites or SuiteSet(domain), suites)
    failures = [ConfigFailure(case_id=f.case_id, reason=f.reason) for f in result.failures] + [
        ConfigFailure(case_id=c, reason=ACCESS_CASE_REMOVED) for c in comparison.removed_case_ids
    ]
    access = _check(ConfigCheckKind.ACCESS_SUITE, failures, now, compiled_sha256=digest)
    clean = result_sweep.passed and result.passed and not comparison.removed_case_ids
    outcome = SuiteOutcome(
        status=AccessTestRunStatus.PASSED if clean else AccessTestRunStatus.FAILED,
        guardrail_decisions=result_sweep.decisions,
        guardrail_failures=result_sweep.failure_count,
        cases_total=result.cases_total,
        cases_passed=len(result.passed_case_ids),
        cases_failed=len(result.failures),
        failed_case_ids=result.failed_case_ids,
        removed_case_ids=comparison.removed_case_ids,
        changed_case_ids=comparison.changed_case_ids,
    )
    return guardrails, access, outcome, suites


def validate(
    documents: Mapping[str, bytes],
    suite_files: Mapping[str, bytes],
    prod_suites: SuiteSet | None,
    now: datetime,
    domain: ConfigDomainId = RBAC,
) -> Validation:
    """Every check of a version, in order; stops after the first that leaves nothing to
    check (a schema or compile refusal).

    A structure too deep to walk is a schema failure of this version, so the sync records
    it and goes on (CF-T3); the reader caps the nesting, so this is defensive. A refusal is
    the schema's as RBAC decided before the registry: only one without a guardrail. A later
    domain's G1 ("unknown is an error") is the schema's too, its own guardrails are not."""
    try:
        compiled = spec_for(domain).compile(documents)
    except RecursionError:
        too_deep = ConfigFailure(path=domain.value, reason=RefusalReason.TOO_LARGE.value)
        return Validation(None, (_check(ConfigCheckKind.SCHEMA, [too_deep], now),))
    except ConfigRefusedError as error:
        failures = error.failures()
        total = len(error.refusals)
        schema_guardrails = (None,) if domain is RBAC else (None, Guardrail.G1)
        if all(
            r.guardrail in schema_guardrails and r.domain_guardrail is None for r in error.refusals
        ):
            return Validation(None, (_check(ConfigCheckKind.SCHEMA, failures, now, total=total),))
        return Validation(
            None,
            (
                _check(ConfigCheckKind.SCHEMA, (), now),
                _check(ConfigCheckKind.COMPILE, failures, now, total=total),
            ),
        )
    digest = compiled.sha256()
    guardrails, access, outcome, suites = run_both(compiled, suite_files, prod_suites, now, domain)
    return Validation(
        compiled,
        (
            _check(ConfigCheckKind.SCHEMA, (), now),
            _check(ConfigCheckKind.COMPILE, (), now, compiled_sha256=digest),
            guardrails,
            access,
        ),
        outcome,
        suites,
    )


def suites_or_empty(suite_files: Mapping[str, bytes], domain: ConfigDomainId = RBAC) -> SuiteSet:
    """The suites of a version that passed validation; an unreadable set is empty."""
    try:
        return spec_for(domain).load_suites(suite_files)
    except ConfigRefusedError:
        return SuiteSet(domain)


@dataclass(frozen=True)
class TodayCheck:
    """An earlier version checked against today's code: the guardrails (compile-time and
    the guardrail suite) and the pinned cases of the current suite (rollback,
    ``vs-config``)."""

    guardrails_passed: bool
    pinned_failed: tuple[str, ...] = ()
    refusal_paths: tuple[str, ...] = ()


def check_today(
    compiled_json: str, current_suites: SuiteSet | None, domain: ConfigDomainId = RBAC
) -> TodayCheck:
    spec = spec_for(domain)
    try:
        compiled = spec.load(compiled_json)
    except ConfigRefusedError as error:
        return TodayCheck(False, refusal_paths=tuple(r.path for r in error.refusals[:20]))
    if not guardrail_run(spec, compiled).passed:
        return TodayCheck(False)
    if current_suites is None or current_suites.empty:
        return TodayCheck(True)
    pinned = spec.run_suites(compiled, current_suites, pinned_only=True)
    return TodayCheck(True, pinned.failed_case_ids)
