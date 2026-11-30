"""The ``detection`` domain's parts of the life cycle (``ConfigDomainSpec``, FT-030).

Registered in ``vibesoar_policy.config.domains`` next to the others. The owner who approves
a wider version is the team ``soc-leads`` with the approving role ``soc_lead`` (ADR 0025
Q1), a deployment setting of the API's pipeline (``VIBESOAR_CONFIG_DETECTION_OWNER_GROUP``),
never content (G17).

**The shadow evaluation** (ADR 0025 S1, FT-030 step 2b): while a version is in TEST, the
worker's suppressions sweep (``vibesoar_worker.suppressions.shadow``) decides every stored
PROD signal with the candidate's standing rules next to PROD's and adds the counts to the
running window: ``same``, ``newly_visible`` (as ``newlyAllowed``) and ``newly_suppressed``
(as ``newlyDenied``). The gate's ADR 0017 minimum applies (24 h and 1000 decisions); an
emergency narrowing skips it. The loaders of requests and tasks record nothing for this
domain (``shadow_in_requests``).
"""

from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager

from vibesoar_contracts.config import ConfigDomainId, ImpactDiffLine
from vibesoar_policy.config.detection import compiler, impact, suite
from vibesoar_policy.config.detection.active import use_detection
from vibesoar_policy.config.detection.compiled import CompiledDetection
from vibesoar_policy.config.detection.guardrails import GUARDRAILS, check_compiled
from vibesoar_policy.config.detection.vocabulary import DOCUMENTS
from vibesoar_policy.config.domains import (
    CaseOutcome,
    CompiledValue,
    ConfigDomainSpec,
    DomainMismatchError,
    GuardrailRun,
    SuiteDiff,
    SuiteRun,
    SuiteSet,
)


def detection_value(compiled: CompiledValue) -> CompiledDetection:
    if not isinstance(compiled, CompiledDetection):
        raise DomainMismatchError(ConfigDomainId.DETECTION.value)
    return compiled


def _suites(suites: SuiteSet) -> tuple[suite.DetectionSuite, ...]:
    if suites.domain is not ConfigDomainId.DETECTION:
        raise DomainMismatchError(ConfigDomainId.DETECTION.value)
    return tuple(s for s in suites.suites if isinstance(s, suite.DetectionSuite))


class DetectionSpec(ConfigDomainSpec):
    """The guardrails of the SOC's suppressions and the standing rules (FT-030, CF-050)."""

    domain = ConfigDomainId.DETECTION
    documents = DOCUMENTS
    people_impact = False
    shadow = None
    shadow_in_requests = False

    def compile(self, documents: Mapping[str, bytes]) -> CompiledValue:
        return compiler.compile_detection(documents)

    def load(self, text: str | bytes) -> CompiledValue:
        return compiler.load_compiled(text)

    def baseline(self) -> CompiledValue:
        return compiler.compile_baseline()

    def baseline_documents(self) -> dict[str, bytes]:
        return compiler.baseline_documents()

    def guardrails(self, compiled: CompiledValue) -> GuardrailRun:
        """DET1 to DET5 run on every compile and load; one decision per guardrail."""
        refusals = check_compiled(detection_value(compiled))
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
            detection_value(compiled), _suites(suites), pinned_only=pinned_only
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
        return impact.structural_diff(detection_value(before), detection_value(after))

    def bind(self, compiled: CompiledValue) -> AbstractContextManager[None]:
        return _bind(detection_value(compiled))


@contextmanager
def _bind(compiled: CompiledDetection) -> Iterator[None]:
    with use_detection(compiled):
        yield
