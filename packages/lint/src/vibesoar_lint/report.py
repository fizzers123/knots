"""The block ``make lint`` prints for the repository rules (AN-077).

Findings are grouped by rule. Each group names the rule's id, title and severity once, then
its fix and the path of a good example once, then one ``path:line message`` line per
finding. Below the groups come the suppressions per rule and any notes, and the last line is
the summary: ``<tool>: N findings in M rules`` or ``<tool>: no findings``, with the rules
that ran. The agent's loop reads this one block; the ESLint formatter
(``eslint/report.mjs``) prints the TypeScript findings in the same shape.
"""

from collections.abc import Iterable, Mapping, Sequence
from itertools import groupby
from typing import Final

from vibesoar_lint.findings import SEVERITY, Finding, RuleText

INDENT: Final = "  "


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def rule_order(rule: RuleText) -> tuple[str, int]:
    prefix, _, number = rule.id.partition("-")
    return (prefix, int(number)) if number.isdigit() else (rule.id, 0)


def location(finding: Finding) -> str:
    return f"{finding.path}:{finding.line}" if finding.line > 0 else finding.path


def group_lines(rule: RuleText, found: Sequence[Finding]) -> list[str]:
    return [
        f"{rule.id} {rule.title} ({SEVERITY}): {plural(len(found), 'finding')}",
        f"{INDENT}fix: {rule.fix}",
        f"{INDENT}example: {rule.example}",
        *(f"{INDENT}{location(finding)} {finding.message}" for finding in found),
    ]


def suppression_line(suppressions: Mapping[str, int]) -> str:
    if not suppressions:
        return "suppressions: none"
    ranked = sorted(suppressions.items(), key=lambda item: (-item[1], item[0]))
    listed = ", ".join(f"{rule} {count}" for rule, count in ranked)
    total = sum(suppressions.values())
    return f"suppressions: {listed} ({total} in {plural(len(suppressions), 'rule')})"


def summary_line(tool: str, found: Sequence[Finding], ran: Iterable[RuleText]) -> str:
    rules = ", ".join(rule.id for rule in sorted(set(ran), key=rule_order))
    if not found:
        return f"{tool}: no findings; ran {rules}"
    groups = {finding.rule for finding in found}
    counted = f"{plural(len(found), 'finding')} in {plural(len(groups), 'rule')}"
    return f"{tool}: {counted}; ran {rules}"


def block_lines(
    tool: str,
    found: Iterable[Finding],
    ran: Iterable[RuleText],
    *,
    suppressions: Mapping[str, int] | None = None,
    notes: Sequence[str] = (),
) -> list[str]:
    ordered = sorted(found, key=lambda f: (rule_order(f.rule), f.path, f.line, f.message))
    lines: list[str] = []
    for rule, group in groupby(ordered, key=lambda finding: finding.rule):
        lines += group_lines(rule, list(group))
    if suppressions is not None:
        lines.append(suppression_line(suppressions))
    lines += notes
    lines.append(summary_line(tool, ordered, ran))
    return lines
