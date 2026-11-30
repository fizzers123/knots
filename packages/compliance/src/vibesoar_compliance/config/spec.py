"""``ComplianceSpec``: the ``compliance`` domain's parts of the ADR 0017 life cycle.

The pipeline (sync, validation, deploy to TEST with a justification, impact, owner
approval bound to the hashes, four-eyes promotion, degraded, rollback, break-glass, the
loaders of every process, evidence) is written once in the API and the worker against
``vibesoar_policy.config.domains.ConfigDomainSpec``; the registry there lists this spec.

- no people in the impact report and no shadow evaluation: a compliance version decides
  no access;
- every change needs the owner approval (``owner_approves_every_change``), in either
  direction: the documents are the bank's reading of the law, owned by compliance.
"""

from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager

from vibesoar_compliance.config import compiler, impact, suite
from vibesoar_compliance.config.active import use_compliance
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.guardrails import GUARDRAILS, check_compiled
from vibesoar_contracts.config import ConfigDomainId, ImpactDiffLine
from vibesoar_policy.config.domains import (
    CaseOutcome,
    CompiledValue,
    ConfigDomainSpec,
    DomainMismatchError,
    GuardrailRun,
    NotApplicable,
    SuiteDiff,
    SuiteRun,
    SuiteSet,
)

COMPLIANCE_NO_SHADOW = (
    "a compliance version decides no access: the impact report lists every deadline, "
    "regime and control that changes, and running reporting clocks never get a later due time"
)
COMPLIANCE_OWNER_EVERY_CHANGE = (
    "regimes and frameworks are the bank's reading of the law: compliance approves every "
    "change, a shorter deadline as much as a longer one"
)


def compliance_value(compiled: CompiledValue) -> CompiledCompliance:
    if not isinstance(compiled, CompiledCompliance):
        raise DomainMismatchError(ConfigDomainId.COMPLIANCE.value)
    return compiled


def _suites(suites: SuiteSet) -> tuple[suite.ComplianceSuite, ...]:
    if suites.domain is not ConfigDomainId.COMPLIANCE:
        raise DomainMismatchError(ConfigDomainId.COMPLIANCE.value)
    return tuple(s for s in suites.suites if isinstance(s, suite.ComplianceSuite))


class ComplianceSpec(ConfigDomainSpec):
    """Reporting regimes and control frameworks (FT-050, CF-052). Owner: the compliance
    officer's team."""

    domain = ConfigDomainId.COMPLIANCE
    documents = ()
    """Open: one ``regime-<id>`` or ``framework-<id>`` per regime and framework (NFR-13:
    a new regime is data, not a release)."""
    people_impact = False
    shadow = NotApplicable(COMPLIANCE_NO_SHADOW)
    owner_approves_every_change = COMPLIANCE_OWNER_EVERY_CHANGE

    def compile(self, documents: Mapping[str, bytes]) -> CompiledValue:
        return compiler.compile_compliance(documents)

    def load(self, text: str | bytes) -> CompiledValue:
        return compiler.load_compiled(text)

    def baseline(self) -> CompiledValue:
        return compiler.compile_baseline()

    def baseline_documents(self) -> dict[str, bytes]:
        return compiler.baseline_documents()

    def guardrails(self, compiled: CompiledValue) -> GuardrailRun:
        """CMP1 to CMP5 run on every compile and load; counted as one decision each."""
        refusals = check_compiled(compliance_value(compiled))
        return GuardrailRun(
            decisions=len(GUARDRAILS),
            failure_count=len(refusals),
            failures=tuple(r.to_failure() for r in refusals[:200]),
        )

    def load_suites(self, files: Mapping[str, bytes]) -> SuiteSet:
        return SuiteSet(self.domain, suite.load_suites(files))

    def run_suites(
        self, compiled: CompiledValue, suites: SuiteSet, *, pinned_only: bool = False
    ) -> SuiteRun:
        result = suite.run_suites(
            compliance_value(compiled), _suites(suites), pinned_only=pinned_only
        )
        return SuiteRun(
            result.cases_total,
            result.passed_case_ids,
            tuple(CaseOutcome(f.case_id, f.reason) for f in result.failures),
        )

    def compare_suites(self, prod: SuiteSet, candidate: SuiteSet) -> SuiteDiff:
        found = suite.compare_suites(_suites(prod), _suites(candidate))
        return SuiteDiff(found.removed_case_ids, found.changed_case_ids)

    def structural_diff(self, before: CompiledValue, after: CompiledValue) -> list[ImpactDiffLine]:
        return impact.structural_diff(compliance_value(before), compliance_value(after))

    def bind(self, compiled: CompiledValue) -> AbstractContextManager[None]:
        return _bind(compliance_value(compiled))


@contextmanager
def _bind(compiled: CompiledCompliance) -> Iterator[None]:
    with use_compliance(compiled):
        yield
