"""``InsiderSpec``: the ``insider`` domain's parts of the ADR 0017 life cycle (AN-021).

The pipeline (sync, validation, deploy to TEST with a justification, impact, owner approval
bound to the hashes, four-eyes promotion, degraded, rollback, break-glass, the loaders of
every process, evidence) is written once in the API and the worker against
``vibesoar_policy.config.domains.ConfigDomainSpec``; the registry there lists this spec.

- no people in the impact report and no shadow evaluation: an insider version decides no
  access (who reads or works a case is ``rbac``'s, ADR 0029 IR3);
- the owner approves a **wider** version (ADR 0029 IR8: a new trigger kind, a new legal
  entity, a longer period, more readers; and every change of a reference, a legal
  entity's law or warning, which the diff marks ``both``); a narrowing needs only the two
  platform admins. The owner is ``VIBESOAR_CONFIG_INSIDER_OWNER_GROUP`` (``dpo-ch``, role
  ``approver``) through ``owner_for`` (ADR 0029 Q4).
"""

from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager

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
from vibesoar_policy.config.insider import compiler, impact, suite
from vibesoar_policy.config.insider.active import use_insider
from vibesoar_policy.config.insider.compiled import CompiledInsider
from vibesoar_policy.config.insider.guardrails import GUARDRAILS, check_compiled
from vibesoar_policy.config.insider.vocabulary import DOCUMENTS

INSIDER_NO_SHADOW = (
    "an insider version decides no access: the impact report lists every trigger kind, "
    "legal entity, time limit, reveal limit and reference that changes, and no case is "
    "opened in TEST"
)


def insider_value(compiled: CompiledValue) -> CompiledInsider:
    if not isinstance(compiled, CompiledInsider):
        raise DomainMismatchError(ConfigDomainId.INSIDER.value)
    return compiled


def _suites(suites: SuiteSet) -> tuple[suite.InsiderSuite, ...]:
    if suites.domain is not ConfigDomainId.INSIDER:
        raise DomainMismatchError(ConfigDomainId.INSIDER.value)
    return tuple(s for s in suites.suites if isinstance(s, suite.InsiderSuite))


class InsiderSpec(ConfigDomainSpec):
    """The guardrails of insider risk cases (ADR 0029 IR8). Owner: the DPO team ``dpo-ch``
    (``VIBESOAR_CONFIG_INSIDER_OWNER_GROUP``)."""

    domain = ConfigDomainId.INSIDER
    documents = DOCUMENTS
    people_impact = False
    shadow = NotApplicable(INSIDER_NO_SHADOW)

    def compile(self, documents: Mapping[str, bytes]) -> CompiledValue:
        return compiler.compile_insider(documents)

    def load(self, text: str | bytes) -> CompiledValue:
        return compiler.load_compiled(text)

    def baseline(self) -> CompiledValue:
        return compiler.compile_baseline()

    def baseline_documents(self) -> dict[str, bytes]:
        return compiler.baseline_documents()

    def guardrails(self, compiled: CompiledValue) -> GuardrailRun:
        """IRG1, IRG6, IRG8 and INS1 to INS3 run on every compile and load; one decision each."""
        refusals = check_compiled(insider_value(compiled))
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
        result = suite.run_suites(insider_value(compiled), _suites(suites), pinned_only=pinned_only)
        return SuiteRun(
            result.cases_total,
            result.passed_case_ids,
            tuple(CaseOutcome(f.case_id, f.reason) for f in result.failures),
        )

    def compare_suites(self, prod: SuiteSet, candidate: SuiteSet) -> SuiteDiff:
        found = suite.compare_suites(_suites(prod), _suites(candidate))
        return SuiteDiff(found.removed_case_ids, found.changed_case_ids)

    def structural_diff(self, before: CompiledValue, after: CompiledValue) -> list[ImpactDiffLine]:
        return impact.structural_diff(insider_value(before), insider_value(after))

    def bind(self, compiled: CompiledValue) -> AbstractContextManager[None]:
        return _bind(insider_value(compiled))


@contextmanager
def _bind(compiled: CompiledInsider) -> Iterator[None]:
    with use_insider(compiled):
        yield
