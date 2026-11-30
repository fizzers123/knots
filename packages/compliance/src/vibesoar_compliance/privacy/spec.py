"""``PrivacySpec``: the ``privacy`` domain's parts of the ADR 0017 life cycle (AN-012).

The pipeline (sync, validation, deploy to TEST with a justification, impact, owner approval
bound to the hashes, four-eyes promotion, degraded, rollback, break-glass, the loaders of
every process, evidence) is written once in the API and the worker against
``vibesoar_policy.config.domains.ConfigDomainSpec``; the registry there lists this spec.

- no people in the impact report and no shadow evaluation: a privacy version decides no
  access (who may work a breach is ``rbac``'s);
- every change needs the owner approval (``owner_approves_every_change``), in either
  direction. The owner is ``VIBESOAR_CONFIG_OWNER_GROUP`` (``ciso-office``, role
  ``approver``) through ``owner_for``, by the user's decision (ADR 0028 Q6): the DPO teams
  have no veto on the method, and the guardrails PRV1 to PRV6 hold whatever is approved.
"""

from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager

from vibesoar_compliance.privacy import compiler, impact, suite
from vibesoar_compliance.privacy.active import use_privacy
from vibesoar_compliance.privacy.compiled import CompiledPrivacy
from vibesoar_compliance.privacy.guardrails import GUARDRAILS, check_compiled
from vibesoar_compliance.privacy.vocabulary import DOCUMENTS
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

PRIVACY_NO_SHADOW = (
    "a privacy version decides no access: the impact report lists every controller, "
    "vocabulary entry, matrix cell, floor, template and retention that changes"
)
PRIVACY_OWNER_EVERY_CHANGE = (
    "the risk method, the notice templates and the controllers are the bank's reading of "
    "the law: the owner approves every change, a higher floor as much as a lower one"
)


def privacy_value(compiled: CompiledValue) -> CompiledPrivacy:
    if not isinstance(compiled, CompiledPrivacy):
        raise DomainMismatchError(ConfigDomainId.PRIVACY.value)
    return compiled


def _suites(suites: SuiteSet) -> tuple[suite.PrivacySuite, ...]:
    if suites.domain is not ConfigDomainId.PRIVACY:
        raise DomainMismatchError(ConfigDomainId.PRIVACY.value)
    return tuple(s for s in suites.suites if isinstance(s, suite.PrivacySuite))


class PrivacySpec(ConfigDomainSpec):
    """Personal-data breach handling (ADR 0028 PD6). Owner: the configuration's owner team
    (``ciso-office``)."""

    domain = ConfigDomainId.PRIVACY
    documents = DOCUMENTS
    people_impact = False
    shadow = NotApplicable(PRIVACY_NO_SHADOW)
    owner_approves_every_change = PRIVACY_OWNER_EVERY_CHANGE

    def compile(self, documents: Mapping[str, bytes]) -> CompiledValue:
        return compiler.compile_privacy(documents)

    def load(self, text: str | bytes) -> CompiledValue:
        return compiler.load_compiled(text)

    def baseline(self) -> CompiledValue:
        return compiler.compile_baseline()

    def baseline_documents(self) -> dict[str, bytes]:
        return compiler.baseline_documents()

    def guardrails(self, compiled: CompiledValue) -> GuardrailRun:
        """PRV1 to PRV6 run on every compile and load; counted as one decision each."""
        refusals = check_compiled(privacy_value(compiled))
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
        result = suite.run_suites(privacy_value(compiled), _suites(suites), pinned_only=pinned_only)
        return SuiteRun(
            result.cases_total,
            result.passed_case_ids,
            tuple(CaseOutcome(f.case_id, f.reason) for f in result.failures),
        )

    def compare_suites(self, prod: SuiteSet, candidate: SuiteSet) -> SuiteDiff:
        found = suite.compare_suites(_suites(prod), _suites(candidate))
        return SuiteDiff(found.removed_case_ids, found.changed_case_ids)

    def structural_diff(self, before: CompiledValue, after: CompiledValue) -> list[ImpactDiffLine]:
        return impact.structural_diff(privacy_value(before), privacy_value(after))

    def bind(self, compiled: CompiledValue) -> AbstractContextManager[None]:
        return _bind(privacy_value(compiled))


@contextmanager
def _bind(compiled: CompiledPrivacy) -> Iterator[None]:
    with use_privacy(compiled):
        yield
