"""What a ``lint`` version changes, as the structural diff of the impact report (AN-074).

One line per changed rule field, area ``lint_rule``, path ``rules.<id>.<field>``. Values are
severities, kinds, counts and short hashes only (``sha256:<16 hex>``), never a module, a
call, a pattern or a text of the rule, so the report quotes nothing a rule names. The
direction is the content's: a rule that can find more is ``narrower`` (less may be
promoted), one that finds less ``wider``:

- a rule added is ``narrower``, removed ``wider``;
- ``warning`` to ``blocking`` is ``narrower``, the other way ``wider``;
- more content kinds ``narrower``, fewer ``wider``, others ``both``;
- the matcher (its kind and fields) or a text (title, message, fix, example, why, origin,
  the examples) changed: ``both``.

The owner approves every change of a ``lint`` version anyway (``EVERY_CHANGE``); the
direction tells the reviewer which way the version moves.
"""

import hashlib
import json
from collections.abc import Iterator

from vibesoar_contracts.config import ImpactArea, ImpactDiffLine, ImpactDirection
from vibesoar_contracts.lint_rules import BankRule, LintSeverity
from vibesoar_policy.config.lint.compiled import CompiledLint
from vibesoar_policy.config.lint.vocabulary import DOCUMENT
from vibesoar_policy.config.refusals import path_of

A = ImpactArea.LINT_RULE
D = ImpactDirection
MATCHER_FIELDS = frozenset(
    {"kind", "modules", "calls", "pattern", "ignore_case", "field", "actions", "requires"}
)
TEXT_FIELDS = ("title", "message", "fix", "example", "why", "origin", "bad", "good")


def _hash(value: object) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=True)
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()[:16]


def _at(rule_id: str, *parts: str) -> str:
    return path_of(DOCUMENT, [rule_id, *parts])


def _line(path: str, before: str | None, after: str | None, direction: D) -> ImpactDiffLine:
    return ImpactDiffLine(area=A, path=path, before=before, after=after, direction=direction)


def _matcher(rule: BankRule) -> str:
    fields = rule.model_dump(mode="json", include=set(MATCHER_FIELDS))
    return _hash(fields)


def _kinds(rule: BankRule) -> frozenset[str]:
    return frozenset(kind.value for kind in rule.applies_to)


def _changed(before: BankRule, after: BankRule) -> Iterator[ImpactDiffLine]:
    rule_id = after.id
    if before.severity != after.severity:
        lowered = after.severity is LintSeverity.WARNING
        yield _line(
            _at(rule_id, "severity"),
            before.severity.value,
            after.severity.value,
            D.WIDER if lowered else D.NARROWER,
        )
    old_kinds, new_kinds = _kinds(before), _kinds(after)
    if old_kinds != new_kinds:
        direction = (
            D.NARROWER if old_kinds < new_kinds else D.WIDER if new_kinds < old_kinds else D.BOTH
        )
        yield _line(
            _at(rule_id, "appliesTo"),
            ",".join(sorted(old_kinds)),
            ",".join(sorted(new_kinds)),
            direction,
        )
    if _matcher(before) != _matcher(after):
        yield _line(_at(rule_id, "matcher"), _matcher(before), _matcher(after), D.BOTH)
    for name in TEXT_FIELDS:
        old = before.model_dump(mode="json", include={name})
        new = after.model_dump(mode="json", include={name})
        if old != new:
            yield _line(_at(rule_id, name), _hash(old), _hash(new), D.BOTH)


def structural_diff(before: CompiledLint, after: CompiledLint) -> list[ImpactDiffLine]:
    """Every change from ``before`` (PROD) to ``after`` (the candidate), by rule id."""
    old = {rule.id: rule for rule in before.rules.rules}
    new = {rule.id: rule for rule in after.rules.rules}
    lines: list[ImpactDiffLine] = []
    for rule_id in sorted(old.keys() | new.keys(), key=_order):
        if rule_id not in old:
            lines.append(_line(_at(rule_id), None, new[rule_id].severity.value, D.NARROWER))
        elif rule_id not in new:
            lines.append(_line(_at(rule_id), old[rule_id].severity.value, None, D.WIDER))
        else:
            lines.extend(_changed(old[rule_id], new[rule_id]))
    return lines


def _order(rule_id: str) -> tuple[int, str]:
    number = rule_id.partition("-")[2]
    return (int(number) if number.isdigit() else 0, rule_id)


__all__ = ["structural_diff"]
