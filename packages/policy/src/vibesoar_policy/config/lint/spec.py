"""``LintSpec``: the ``lint`` domain's parts of the ADR 0017 life cycle (AN-074).

The pipeline (sync, validation, deploy to TEST with a justification, impact, owner approval
bound to the hashes, four-eyes promotion, degraded, rollback, break-glass, the loaders of
every process, evidence) is written once in the API and the worker against
``vibesoar_policy.config.domains.ConfigDomainSpec``; the registry there lists this spec.
Nothing here is a second promotion path.

- no people in the impact report: a lint version decides no access;
- **no shadow window, a shadow report instead** (``NO_SHADOW_WINDOW``): the gate's
  ``shadow`` check is waived, and the impact report holds, after the structural diff, the
  candidate's rules run over every content item in PROD (``shadow``), per item the bank
  findings it adds or removes. The promoter confirms that report's hash
  (``impact_reviewed``) and the owner approves it, so nothing is promoted before its
  shadow report was read;
- **the owner approves every change** (``EVERY_CHANGE``), a narrowing too: the owner team
  is ``VIBESOAR_CONFIG_OWNER_GROUP`` (the CISO office, approving role ``approver``) through
  ``owner_for``.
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
from vibesoar_policy.config.lint import compiler, impact, suite
from vibesoar_policy.config.lint.active import use_lint
from vibesoar_policy.config.lint.compiled import CompiledLint
from vibesoar_policy.config.lint.guardrails import GUARDRAILS, check_compiled, check_examples
from vibesoar_policy.config.lint.vocabulary import DOCUMENTS, EVERY_CHANGE, NO_SHADOW_WINDOW


def lint_value(compiled: CompiledValue) -> CompiledLint:
    if not isinstance(compiled, CompiledLint):
        raise DomainMismatchError(ConfigDomainId.LINT.value)
    return compiled


def _suites(suites: SuiteSet) -> tuple[suite.LintSuite, ...]:
    if suites.domain is not ConfigDomainId.LINT:
        raise DomainMismatchError(ConfigDomainId.LINT.value)
    return tuple(s for s in suites.suites if isinstance(s, suite.LintSuite))


class LintSpec(ConfigDomainSpec):
    """A bank's own lint rules (AN-074)."""

    domain = ConfigDomainId.LINT
    documents = DOCUMENTS
    people_impact = False
    shadow = NotApplicable(NO_SHADOW_WINDOW)
    owner_approves_every_change = EVERY_CHANGE

    def compile(self, documents: Mapping[str, bytes]) -> CompiledValue:
        return compiler.compile_lint(documents)

    def load(self, text: str | bytes) -> CompiledValue:
        return compiler.load_compiled(text)

    def baseline(self) -> CompiledValue:
        return compiler.compile_baseline()

    def baseline_documents(self) -> dict[str, bytes]:
        return compiler.baseline_documents()

    def guardrails(self, compiled: CompiledValue) -> GuardrailRun:
        """LNT1 to LNT7 on this hash, the examples too; one decision per guardrail."""
        value = lint_value(compiled)
        refusals = check_compiled(value) or check_examples(value)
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
        result = suite.run_suites(lint_value(compiled), _suites(suites), pinned_only=pinned_only)
        return SuiteRun(
            result.cases_total,
            result.passed_case_ids,
            tuple(CaseOutcome(f.case_id, f.reason) for f in result.failures),
        )

    def compare_suites(self, prod: SuiteSet, candidate: SuiteSet) -> SuiteDiff:
        found = suite.compare_suites(_suites(prod), _suites(candidate))
        return SuiteDiff(found.removed_case_ids, found.changed_case_ids)

    def structural_diff(self, before: CompiledValue, after: CompiledValue) -> list[ImpactDiffLine]:
        return impact.structural_diff(lint_value(before), lint_value(after))

    def bind(self, compiled: CompiledValue) -> AbstractContextManager[None]:
        return _bind(lint_value(compiled))


@contextmanager
def _bind(compiled: CompiledLint) -> Iterator[None]:
    with use_lint(compiled):
        yield
