"""The compiled value of a ``lint`` version: the validated ``rules`` document, and the
engine's rule set made from it.

``CompiledLint.to_json()`` is what ``config_versions.compiled`` stores and
``compiled_sha256`` hashes (every default written out, keys sorted).
:meth:`CompiledLint.rule_set` is the ``knots.lint.RuleSet`` the content lint runs after the
KNOTS rules (``knots.lint.lint(content, extra=...)``); it is built once per value and only
from a value the guardrails passed.
"""

import hashlib
import json
from dataclasses import dataclass
from functools import cached_property
from typing import Literal, Self

from knots.lint import ActionFacts, ContentKind, RuleSet, Sample, Severity
from knots.lint.bank import (
    BankRule,
    ForbiddenCall,
    ForbiddenImport,
    ForbiddenLiteral,
    Matcher,
    PlaybookAction,
    RequiredMetadata,
    bank_rule_set,
    bounded_pattern,
)

from vibesoar_contracts.lint_rules import (
    BankRule as BankRuleDocument,
)
from vibesoar_contracts.lint_rules import (
    ForbiddenCallRule,
    ForbiddenImportRule,
    ForbiddenLiteralRule,
    LintDocumentModel,
    LintExample,
    LintRulesDocument,
    PlaybookActionRule,
)
from vibesoar_policy.config.lint.vocabulary import DOMAIN, SCHEMA_VERSION


class CompiledLintSnapshot(LintDocumentModel):
    """The stored form; unknown keys refused (the loader's side, G16)."""

    domain: Literal["lint"] = DOMAIN
    schema_version: Literal[1] = SCHEMA_VERSION
    rules: LintRulesDocument


def sample_of(example: LintExample) -> Sample:
    """A rule's example or a suite case as the content the engine reads."""
    knots = None if example.knots is None else json.dumps(example.knots, sort_keys=True)
    actions = (
        None
        if example.actions is None
        else tuple(
            (action, ActionFacts(facts.risk.value, destructive=facts.supports_dry_run))
            for action, facts in sorted(example.actions.items())
        )
    )
    return Sample(
        ContentKind(example.kind.value),
        tuple(example.cells),
        knots,
        example.stem,
        actions=actions,
    )


def matcher_of(rule: BankRuleDocument) -> Matcher:
    """The rule's matcher; a pattern outside the dialect raises
    ``knots.lint.bank.PatternError`` (the guardrail LNT4 reports it first)."""
    if isinstance(rule, ForbiddenImportRule):
        return ForbiddenImport(tuple(rule.modules))
    if isinstance(rule, ForbiddenCallRule):
        return ForbiddenCall(tuple(rule.calls))
    if isinstance(rule, ForbiddenLiteralRule):
        return ForbiddenLiteral(bounded_pattern(rule.pattern, ignore_case=rule.ignore_case))
    if isinstance(rule, PlaybookActionRule):
        return PlaybookAction(
            tuple(rule.actions), frozenset(requirement.value for requirement in rule.requires)
        )
    return RequiredMetadata(rule.field)


def bank_rule_of(rule: BankRuleDocument) -> BankRule:
    return BankRule(
        id=rule.id,
        severity=Severity(rule.severity.value),
        title=rule.title,
        applies_to=frozenset(ContentKind(kind.value) for kind in rule.applies_to),
        message=rule.message,
        fix=rule.fix,
        example=rule.example,
        why=rule.why,
        origin=rule.origin,
        bad=sample_of(rule.bad),
        good=sample_of(rule.good),
        matcher=matcher_of(rule),
    )


@dataclass(frozen=True)
class CompiledLint:
    """One ``lint`` version. Immutable (the document model is frozen)."""

    rules: LintRulesDocument

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return tuple(rule.id for rule in self.rules.rules)

    @cached_property
    def rule_set(self) -> RuleSet:
        """The bank's rules for ``knots.lint.lint(content, extra=...)``."""
        return bank_rule_set([bank_rule_of(rule) for rule in self.rules.rules])

    def snapshot(self) -> CompiledLintSnapshot:
        return CompiledLintSnapshot(rules=self.rules)

    def to_json(self) -> str:
        """Canonical: keys sorted, two-space indent, ASCII only, one trailing newline."""
        value = json.loads(self.snapshot().model_dump_json(by_alias=True))
        return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"

    def sha256(self) -> str:
        """SHA-256 (hex) of :meth:`to_json`, encoded as UTF-8 (``compiled_sha256``)."""
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    @classmethod
    def from_snapshot(cls, snapshot: CompiledLintSnapshot) -> Self:
        return cls(rules=snapshot.rules)

    def __repr__(self) -> str:
        return f"CompiledLint(rules={len(self.rules.rules)})"

    __str__ = __repr__
