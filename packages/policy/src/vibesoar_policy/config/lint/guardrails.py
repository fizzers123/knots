"""The guardrails of the ``lint`` domain (AN-074), in code.

A bank rule only adds to the KNOTS rules, whatever the owner approved. Each refusal names a
schema path (``rules.rules[2].pattern``) and a reason code, never a value.

Run on every compile and on every load (``load_compiled``, G16):

- **LNT1** every id is ``BL-<n>`` (``rule_id_not_bank``), and used once
  (``duplicate_value``): a bank rule never takes, and so never shadows, a KNOTS id;
- **LNT2** no title, message or fix names a ``KL-<n>`` or ``VL-<n>`` rule
  (``names_knots_rule``). The schema has no key to disable, waive, lower or replace a rule
  at all, so such a key is ``unknown_key``;
- **LNT3** every rule the engine builds is waivable (``bank_rule_not_waivable``): a
  blocking bank finding takes the audited waiver path of a KNOTS blocking rule;
- **LNT4** a literal pattern is in the bounded dialect (``pattern_*``, one reason per
  refusal of ``knots.lint.bank.PatternRefusal``, whose message, fix and example say what
  to write instead);
- **LNT6** the example is a relative path of the content repository: no ``..``, no
  absolute path, no URL (``example_path_invalid``);
- **LNT7** a rule applies only to content its kind reads, each kind and each playbook
  requirement once (``rule_kind_not_readable``, ``duplicate_value``): a detection rule is
  no kind a bank rule reads.

Run on every compile and in the guardrail suite (:func:`check_examples`), not on load: they
depend on the KNOTS rules of the running SDK, which a later KNOTS version adds to, and a
version in PROD must keep loading:

- **LNT2** no title is a KNOTS rule's title (``shadows_knots_rule``);
- **LNT5** the bad example finds its rule (``example_does_not_find``) and the good example,
  the paved road, has no finding at all, KNOTS's or the bank's (``example_not_clean``).
"""

import re
from collections.abc import Callable
from typing import Final

from knots.lint import KNOTS_RULES, LintError, lint_sample
from knots.lint.bank import PatternError, bounded_pattern, kinds_of

from vibesoar_contracts.lint_rules import BankRule, ForbiddenLiteralRule, PlaybookActionRule
from vibesoar_policy.config.lint.compiled import CompiledLint, matcher_of, sample_of
from vibesoar_policy.config.lint.vocabulary import DOCUMENT
from vibesoar_policy.config.refusals import DomainGuardrail, Refusal, RefusalReason, path_of

G = DomainGuardrail
R = RefusalReason

BANK_ID: Final = re.compile(r"^BL-[1-9][0-9]{0,3}$")
KNOTS_ID: Final = re.compile(r"\b[KV]L-[0-9]+\b")
EXAMPLE_SEGMENT: Final = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")

GUARDRAILS: Final = (G.LNT1, G.LNT2, G.LNT3, G.LNT4, G.LNT5, G.LNT6, G.LNT7)


def _at(index: int, *parts: str) -> str:
    return path_of(DOCUMENT, ["rules", index, *parts])


def _refuse(index: int, field: str, reason: RefusalReason, guardrail: DomainGuardrail) -> Refusal:
    return Refusal(_at(index, field), reason, None, guardrail)


def lnt1_ids(compiled: CompiledLint) -> list[Refusal]:
    found: list[Refusal] = []
    seen: set[str] = set()
    for index, rule in enumerate(compiled.rules.rules):
        if not BANK_ID.fullmatch(rule.id):
            found.append(_refuse(index, "id", R.RULE_ID_NOT_BANK, G.LNT1))
        elif rule.id in seen:
            found.append(_refuse(index, "id", R.DUPLICATE_VALUE, G.LNT1))
        seen.add(rule.id)
    return found


def lnt2_names(compiled: CompiledLint) -> list[Refusal]:
    found: list[Refusal] = []
    for index, rule in enumerate(compiled.rules.rules):
        for field, text in (("title", rule.title), ("message", rule.message), ("fix", rule.fix)):
            if KNOTS_ID.search(text):
                found.append(_refuse(index, field, R.NAMES_KNOTS_RULE, G.LNT2))
    return found


def lnt3_waivable(compiled: CompiledLint) -> list[Refusal]:
    """LNT3 on a rule set that can be built; when LNT1, LNT4 or LNT7 refuses, it cannot
    be, and those guardrails name why."""
    rule_set_unbuildable = lnt1_ids(compiled) or lnt4_patterns(compiled) or lnt7_kinds(compiled)
    if rule_set_unbuildable:
        return []
    try:
        rules = compiled.rule_set.rules
    except LintError:
        return [Refusal(path_of(DOCUMENT, ["rules"]), R.BANK_RULE_NOT_WAIVABLE, None, G.LNT3)]
    return [
        _refuse(index, "severity", R.BANK_RULE_NOT_WAIVABLE, G.LNT3)
        for index, rule in enumerate(rules)
        if not rule.waivable
    ]


def lnt4_patterns(compiled: CompiledLint) -> list[Refusal]:
    found: list[Refusal] = []
    for index, rule in enumerate(compiled.rules.rules):
        if not isinstance(rule, ForbiddenLiteralRule):
            continue
        try:
            bounded_pattern(rule.pattern, ignore_case=rule.ignore_case)
        except PatternError as error:
            found.append(_refuse(index, "pattern", RefusalReason(error.reason.value), G.LNT4))
    return found


def example_path_valid(path: str) -> bool:
    if path.startswith("/") or "\\" in path or ":" in path:
        return False
    segments = path.split("/")
    return all(EXAMPLE_SEGMENT.fullmatch(s) and s not in (".", "..") for s in segments)


def lnt6_example_paths(compiled: CompiledLint) -> list[Refusal]:
    return [
        _refuse(index, "example", R.EXAMPLE_PATH_INVALID, G.LNT6)
        for index, rule in enumerate(compiled.rules.rules)
        if not example_path_valid(rule.example)
    ]


def readable_kinds(rule: BankRule) -> frozenset[str]:
    """The content kinds the rule's kind reads (the engine's ``kinds_of``); a pattern
    outside the dialect reads nothing (LNT4 names it)."""
    try:
        matcher = matcher_of(rule)
    except PatternError:
        return frozenset()
    return frozenset(kind.value for kind in kinds_of(matcher))


def lnt7_kinds(compiled: CompiledLint) -> list[Refusal]:
    found: list[Refusal] = []
    for index, rule in enumerate(compiled.rules.rules):
        kinds = [kind.value for kind in rule.applies_to]
        if len(set(kinds)) != len(kinds):
            found.append(_refuse(index, "appliesTo", R.DUPLICATE_VALUE, G.LNT7))
        readable = readable_kinds(rule)
        if readable and not set(kinds) <= readable:
            found.append(_refuse(index, "appliesTo", R.RULE_KIND_NOT_READABLE, G.LNT7))
        if isinstance(rule, PlaybookActionRule) and len(set(rule.requires)) != len(rule.requires):
            found.append(_refuse(index, "requires", R.DUPLICATE_VALUE, G.LNT7))
        for name, example in (("bad", rule.bad), ("good", rule.good)):
            if example.kind not in rule.applies_to:
                found.append(_refuse(index, name, R.RULE_KIND_NOT_READABLE, G.LNT7))
    return found


CHECKS: Final[tuple[Callable[[CompiledLint], list[Refusal]], ...]] = (
    lnt1_ids,
    lnt2_names,
    lnt4_patterns,
    lnt6_example_paths,
    lnt7_kinds,
    lnt3_waivable,
)


def check_compiled(compiled: CompiledLint) -> list[Refusal]:
    """The guardrails that hold on every load (G16), in a stable order."""
    return [refusal for check in CHECKS for refusal in check(compiled)]


def _knots_titles() -> frozenset[str]:
    return frozenset(rule.title.casefold() for rule in KNOTS_RULES.rules)


def lnt2_titles(compiled: CompiledLint) -> list[Refusal]:
    titles = _knots_titles()
    return [
        _refuse(index, "title", R.SHADOWS_KNOTS_RULE, G.LNT2)
        for index, rule in enumerate(compiled.rules.rules)
        if rule.title.casefold() in titles
    ]


def lnt5_examples(compiled: CompiledLint) -> list[Refusal]:
    """Each example is linted with the KNOTS rules and the whole candidate rule set."""
    rules = compiled.rule_set
    found: list[Refusal] = []
    for index, rule in enumerate(compiled.rules.rules):
        bad = lint_sample(sample_of(rule.bad), rules)
        if rule.id not in [f.rule_id for f in bad]:
            found.append(_refuse(index, "bad", R.EXAMPLE_DOES_NOT_FIND, G.LNT5))
        if lint_sample(sample_of(rule.good), rules):
            found.append(_refuse(index, "good", R.EXAMPLE_NOT_CLEAN, G.LNT5))
    return found


def check_examples(compiled: CompiledLint) -> list[Refusal]:
    """The guardrails of a compile and of the guardrail suite, on a value
    :func:`check_compiled` passed."""
    return [*lnt2_titles(compiled), *lnt5_examples(compiled)]


__all__ = [
    "GUARDRAILS",
    "check_compiled",
    "check_examples",
    "example_path_valid",
    "readable_kinds",
]
