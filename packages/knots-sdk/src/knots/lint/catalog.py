"""``docs/lint-rules.md``, rendered from the rules (pure: the CLI writes it). The KNOTS
rules come first; the entries of other rule sets (the repository rules ``VL-<n>`` of
``packages/lint``) follow in the same shape. The CLI finds those through the entry point
group :data:`CATALOG_GROUP`; the engine never does."""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from knots.lint._model import (
    CONTENT_LABELS,
    YAML_KINDS,
    ContentKind,
    DesignedRule,
    LintError,
    Rule,
    RuleSet,
    Sample,
    Severity,
)
from knots.lint._rules import KNOTS_RULES

CATALOG_PATH: Final = "docs/lint-rules.md"
CATALOG_GROUP: Final = "knots.lint.catalog"
"""The entry point group whose providers return the catalog's other entries."""
REQUIRED_PROVIDERS: Final = frozenset({"repository"})
"""The providers the catalog cannot be written without: ``repository`` (``packages/lint``)."""
REVIEW_ID: Final = re.compile(r"(?:AN|AT|CF|CN|FT|GP|KN|LV|LY|NB|OS|RD|SM|VS)-[0-9]{3}[a-z]?")
"""An issue id of the repository's backlogs (AN-077): the review a KNOTS or repository rule
came from. The prefixes are the backlogs' own (``*_BACKLOG.md``), and
``tests/lint/test_catalog.py`` fails when a backlog adds one."""
OWN_RULE_PREFIXES: Final = ("KL-", "VL-")
"""The rule sets whose entries must name their review by :data:`REVIEW_ID`: the content
rules and the repository rules. A bank's rule (``BL-<n>``) may leave its source empty and
names its own review in ``origin``."""


class SourceError(LintError):
    """A catalog entry whose source does not name the review it came from."""


def source_refusal(rule_id: str, source: str | None) -> str | None:
    """Why ``source`` is not a valid source for ``rule_id``, or ``None`` when it is."""
    if rule_id.startswith(OWN_RULE_PREFIXES):
        if source is None or REVIEW_ID.fullmatch(source) is None:
            return f"{rule_id} names the review it came from as an issue id ({REVIEW_ID.pattern})"
        return None
    if source is not None and (not source.strip() or "\n" in source):
        return f"{rule_id} gives its source as one line, or none"
    return None


@dataclass(frozen=True)
class CatalogBlock:
    """One example block of a catalog entry: a caption, a code fence language, the text."""

    caption: str
    language: str
    text: str


@dataclass(frozen=True)
class CatalogEntry:
    """A rule of another rule set, in the catalog's shape: id, severity, title, what it
    applies to, its origin and the review it came from, a good example's path, why it
    exists, what to write instead, and bad and good example blocks."""

    id: str
    severity: Severity
    title: str
    applies_to: str
    origin: str
    source: str
    """The review the rule came from, an issue id (:data:`REVIEW_ID`)."""
    example: str
    why: str
    fix: str
    bad: tuple[CatalogBlock, ...]
    good: tuple[CatalogBlock, ...]


HEADER: Final = """# Lint rules

Generated from `packages/knots-sdk/src/knots/lint/` by `uv run vs-lint catalog`. Do not edit
it by hand: `uv run vs-lint catalog --check` and
`packages/knots-sdk/tests/lint/test_catalog.py` fail when this file and the rules disagree.

Every rule has an id (`KL-<n>` for content rules, `VL-<n>` for repository rules, `BL-<n>`
for a bank's own rules), a severity and a title. Its message says what is wrong, what to
write instead and where a good example is, and never quotes a value of the content.

- **blocking**: refuses promotion to PROD. Only an audited waiver lifts a waivable one (a
  second approver, a reason, an expiry, one rule at one location of one content hash).
  The rules marked *not waivable* are the structural floor: the kernel does not load
  content with such a finding, so no waiver lifts them.
- **warning**: shown in the editor, on the capability page and on the promotion card;
  never blocks.
- **guaranteed by design**: the platform refuses the wrong choice itself, so there is no
  check and no example; the entry names the test that proves the refusal.

A repository rule (`VL-<n>`, `packages/lint/`) checks KNOTS's own code: a blocking one
fails `make lint`.

**A repeated mistake becomes a rule** (AN-077). When a reviewer (a person or the
orchestrator) refuses the same pattern a second time, the fix is a rule, not a note: the
reviewer writes it, with a bad and a good example and their tests, and its entry's
`Source` names the review it came from, an issue id. A finding's message is the
instruction: follow the fix it names, never suppress it. An inline suppression names
exactly the rule it silences and a reason (`# noqa: S603 <reason>`,
`// eslint-disable-next-line <rule> -- <reason>`); one that names no rule is refused, and a
suppression is never added to make an existing finding pass. `make lint` prints the
suppressions per rule, so a growing number shows in review.

Check content with `uv run vs-lint check <notebook.ipynb | flow folder | script.py |
playbook.yaml | rule.yaml> ...` (exit 0 clean, 1 blocking findings, 2 usage error).
"""


def _kinds(rule: Rule | DesignedRule) -> str:
    return ", ".join(CONTENT_LABELS[kind] for kind in ContentKind if kind in rule.applies_to)


def _severity(rule: Rule | DesignedRule) -> str:
    if isinstance(rule, DesignedRule):
        return "guaranteed by design"
    if rule.severity is Severity.BLOCKING and not rule.waivable:
        return "blocking, not waivable"
    return rule.severity.value


def _block(language: str, text: str) -> list[str]:
    return [f"```{language}", text.rstrip("\n"), "```", ""]


def _context(sample: Sample) -> list[str]:
    lines: list[str] = []
    if sample.actions is not None:
        facts = ", ".join(
            f"`{action}` {fact.risk}{' destructive' if fact.destructive else ''}"
            for action, fact in sample.actions
        )
        lines += [f"Actions: {facts}.", ""]
    for label, texts in (("Rule file", sample.rule_files), ("Scenario", sample.scenarios)):
        for text in texts or ():
            lines += [f"{label}:", "", *_block("yaml", text)]
    if sample.scenarios == ():
        lines += ["No scenario.", ""]
    return lines


def _sample(title: str, sample: Sample) -> list[str]:
    lines = [f"{title}:", ""]
    if sample.raw is not None:
        lines += [f"A file whose bytes are `{sample.raw.decode()!r}`.", ""]
        return lines
    if sample.kind in YAML_KINDS:
        return lines + _block("yaml", "".join(sample.cells)) + _context(sample)
    if sample.stem is not None:
        lines += [f"File `{sample.stem}.ipynb`, `metadata.knots`:", ""]
    elif sample.knots is not None:
        lines += ["`metadata.knots`:", ""]
    if sample.knots is not None:
        lines += ["```json", sample.knots, "```", ""]
    if sample.parameters is not None:
        lines += ["Parameters cell:", "", *_block("python", sample.parameters)]
    for index, cell in enumerate(sample.cells):
        if sample.kind is not ContentKind.ACTION_SCRIPT and len(sample.cells) > 1:
            lines += [f"Cell {index}:", ""]
        lines += ["```python", cell.rstrip("\n"), "```", ""]
    return lines + _context(sample)


def _source(source: str | None) -> list[str]:
    return [] if source is None else [f"- Source: {source}"]


def _checked_sources(rules: Sequence[Rule | DesignedRule | CatalogEntry]) -> None:
    refusals = [
        refusal for rule in rules if (refusal := source_refusal(rule.id, rule.source)) is not None
    ]
    if refusals:
        raise SourceError("; ".join(refusals))


def _rule(rule: Rule) -> list[str]:
    lines = [
        f"## {rule.id} {rule.title}",
        "",
        f"- Severity: {_severity(rule)}",
        f"- Applies to: {_kinds(rule)}",
    ]
    if rule.aliases:
        lines.append(f"- Old codes: {', '.join(f'`{alias}`' for alias in rule.aliases)}")
    lines += [f"- Origin: {rule.origin}", *_source(rule.source)]
    lines.append(f"- Example: [`{rule.example}`](../{rule.example})")
    if rule.script_example is not None:
        lines.append(
            f"- Example (action script): [`{rule.script_example}`](../{rule.script_example})"
        )
    lines += [
        "",
        f"**Why.** {rule.why}",
        "",
        f"**What to write instead.** {rule.fix}",
        "",
    ]
    lines += _sample("Bad", rule.bad)
    lines += _sample("Good", rule.good)
    return lines


def _designed(rule: DesignedRule) -> list[str]:
    return [
        f"## {rule.id} {rule.title}",
        "",
        f"- Severity: {_severity(rule)}",
        f"- Applies to: {_kinds(rule)}",
        f"- Origin: {rule.origin}",
        *_source(rule.source),
        f"- Example: [`{rule.example}`](../{rule.example})",
        f"- Proven by: [`{rule.proven_by}`](../{rule.proven_by})",
        "",
        f"**Why.** {rule.why}",
        "",
        f"**What to write instead.** {rule.fix}",
        "",
    ]


def _entry(entry: CatalogEntry) -> list[str]:
    lines = [
        f"## {entry.id} {entry.title}",
        "",
        f"- Severity: {entry.severity.value}",
        f"- Applies to: {entry.applies_to}",
        f"- Origin: {entry.origin}",
        *_source(entry.source),
        f"- Example: [`{entry.example}`](../{entry.example})",
        "",
        f"**Why.** {entry.why}",
        "",
        f"**What to write instead.** {entry.fix}",
        "",
    ]
    for title, blocks in (("Bad", entry.bad), ("Good", entry.good)):
        lines += [f"{title}:", ""]
        for block in blocks:
            lines += [block.caption, "", *_block(block.language, block.text)]
    return lines


def _number(rule: Rule | DesignedRule) -> int:
    return int(rule.id.split("-")[1])


def _entry_order(entry: CatalogEntry) -> tuple[str, int]:
    prefix, number = entry.id.split("-")
    return (prefix, int(number))


def _row(rule_id: str, title: str, severity: str, applies_to: str) -> str:
    link = f"[{rule_id}](#{rule_id.lower()}-{_anchor(title)})"
    return f"| {link} | {severity} | {title} | {applies_to} |"


def render(rules: RuleSet = KNOTS_RULES, entries: Sequence[CatalogEntry] = ()) -> str:
    every: list[Rule | DesignedRule] = sorted((*rules.rules, *rules.designed), key=_number)
    others = sorted(entries, key=_entry_order)
    _checked_sources([*every, *others])
    lines = [HEADER, "| Rule | Severity | Title | Applies to |", "|---|---|---|---|"]
    lines += [_row(r.id, r.title, _severity(r), _kinds(r)) for r in every]
    lines += [_row(e.id, e.title, e.severity.value, e.applies_to) for e in others]
    lines.append("")
    for rule in every:
        lines += _designed(rule) if isinstance(rule, DesignedRule) else _rule(rule)
    for entry in others:
        lines += _entry(entry)
    return "\n".join(lines).rstrip("\n") + "\n"


def _anchor(title: str) -> str:
    kept = "".join(c for c in title.lower() if c.isalnum() or c in " -_")
    return kept.replace(" ", "-")
