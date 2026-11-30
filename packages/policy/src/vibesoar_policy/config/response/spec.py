"""The ``response`` domain's parts of the life cycle (``ConfigDomainSpec``, FT-031).

Registered in ``vibesoar_policy.config.domains`` next to RBAC, SLA and connectors. Owner
approval of a wider version: the team ``soc-leads``, approving role ``soc_lead`` (ADR 0025,
the user's Q1), a deployment setting of the API (``VIBESOAR_CONFIG_RESPONSE_OWNER_GROUP``),
never content. No shadow evaluation: no playbook runs in TEST against PROD data; the
suite's previews are the evidence (ADR 0025 S6).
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
from vibesoar_policy.config.response import compiler, impact, suite
from vibesoar_policy.config.response.active import use_response
from vibesoar_policy.config.response.compiled import CompiledResponse
from vibesoar_policy.config.response.guardrails import GUARDRAILS, check_compiled

RESPONSE_NO_SHADOW = (
    "no playbook runs in TEST against PROD data: the suite's previews under PROD and the "
    "candidate are the evidence, and every run checks its values before a step starts"
)


def response_value(compiled: CompiledValue) -> CompiledResponse:
    if not isinstance(compiled, CompiledResponse):
        raise DomainMismatchError(ConfigDomainId.RESPONSE.value)
    return compiled


def _suites(suites: SuiteSet) -> tuple[suite.ResponseSuite, ...]:
    if suites.domain is not ConfigDomainId.RESPONSE:
        raise DomainMismatchError(ConfigDomainId.RESPONSE.value)
    return tuple(s for s in suites.suites if isinstance(s, suite.ResponseSuite))


class ResponseSpec(ConfigDomainSpec):
    """The configured values of every playbook (FT-031, CF-055, ADR 0025 S6)."""

    domain = ConfigDomainId.RESPONSE
    documents = ()
    """One document per playbook, named by its id: no fixed list."""
    people_impact = False
    shadow = NotApplicable(RESPONSE_NO_SHADOW)

    def compile(self, documents: Mapping[str, bytes]) -> CompiledValue:
        return compiler.compile_response(documents)

    def load(self, text: str | bytes) -> CompiledValue:
        return compiler.load_compiled(text)

    def baseline(self) -> CompiledValue:
        return compiler.compile_baseline()

    def baseline_documents(self) -> dict[str, bytes]:
        return compiler.baseline_documents()

    def guardrails(self, compiled: CompiledValue) -> GuardrailRun:
        """RSP1 to RSP3 run on every compile and load; one decision per guardrail."""
        refusals = check_compiled(response_value(compiled))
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
            response_value(compiled), _suites(suites), pinned_only=pinned_only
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
        return impact.structural_diff(response_value(before), response_value(after))

    def bind(self, compiled: CompiledValue) -> AbstractContextManager[None]:
        return _bind(response_value(compiled))


@contextmanager
def _bind(compiled: CompiledResponse) -> Iterator[None]:
    with use_response(compiled):
        yield
