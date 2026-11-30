"""The ``connectors`` domain's parts of the life cycle (``ConfigDomainSpec``, FT-061).

Registered in ``vibesoar_policy.config.domains`` next to RBAC and SLA. Owner approval: the
owner team of ``VIBESOAR_CONFIG_OWNER_GROUP`` (demo ``ciso-office``), as for connector
definitions (ADR 0018 K5) and every other domain; the pipeline has one owner team (G17).
"""

from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager

from vibesoar_contracts.config import ConfigDomainId, ImpactDiffLine
from vibesoar_policy.config.connectors import compiler, impact, suite
from vibesoar_policy.config.connectors.active import use_connectors
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.connectors.guardrails import GUARDRAILS, check_compiled
from vibesoar_policy.config.connectors.vocabulary import DOCUMENTS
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

CONNECTORS_NO_SHADOW = (
    "a connectors version decides no access: the impact report lists every instance, "
    "endpoint, secret reference (as a hash) and step provider that changes"
)


def connectors_value(compiled: CompiledValue) -> CompiledConnectors:
    if not isinstance(compiled, CompiledConnectors):
        raise DomainMismatchError(ConfigDomainId.CONNECTORS.value)
    return compiled


def _suites(suites: SuiteSet) -> tuple[suite.ConnectorsSuite, ...]:
    if suites.domain is not ConfigDomainId.CONNECTORS:
        raise DomainMismatchError(ConfigDomainId.CONNECTORS.value)
    return tuple(s for s in suites.suites if isinstance(s, suite.ConnectorsSuite))


class ConnectorsSpec(ConfigDomainSpec):
    """Connector instances and step providers (FT-061, CF-053, ADR 0018 K9)."""

    domain = ConfigDomainId.CONNECTORS
    documents = DOCUMENTS
    people_impact = False
    shadow = NotApplicable(CONNECTORS_NO_SHADOW)

    def compile(self, documents: Mapping[str, bytes]) -> CompiledValue:
        return compiler.compile_connectors(documents)

    def load(self, text: str | bytes) -> CompiledValue:
        return compiler.load_compiled(text)

    def baseline(self) -> CompiledValue:
        return compiler.compile_baseline()

    def baseline_documents(self) -> dict[str, bytes]:
        return compiler.baseline_documents()

    def guardrails(self, compiled: CompiledValue) -> GuardrailRun:
        """CON1 to CON4 run on every compile and load; one decision per guardrail."""
        refusals = check_compiled(connectors_value(compiled))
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
            connectors_value(compiled), _suites(suites), pinned_only=pinned_only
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
        return impact.structural_diff(connectors_value(before), connectors_value(after))

    def bind(self, compiled: CompiledValue) -> AbstractContextManager[None]:
        return _bind(connectors_value(compiled))


@contextmanager
def _bind(compiled: CompiledConnectors) -> Iterator[None]:
    with use_connectors(compiled):
        yield
