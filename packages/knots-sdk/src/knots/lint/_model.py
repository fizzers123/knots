"""The engine's data: severities, content kinds, locations, rules, findings, rule sets."""

import ast
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Final

from knots._json import Json, JsonObject

if TYPE_CHECKING:
    from knots.notebook import LintProblem, Notebook

KNOTS_RULE_ID: Final = re.compile(r"^KL-[1-9][0-9]{0,3}$")
BANK_RULE_ID: Final = re.compile(r"^BL-[1-9][0-9]{0,3}$")


class Severity(StrEnum):
    """A ``blocking`` finding refuses promotion to PROD (only an audited waiver lifts a
    waivable one); a ``warning`` is shown and never blocks."""

    BLOCKING = "blocking"
    WARNING = "warning"


class ContentKind(StrEnum):
    NOTEBOOK = "notebook"
    """A notebook of ADR 0021 (``metadata.knots.kind``)."""
    LEGACY_FLOW = "legacy_flow"
    """A flow notebook of ADR 0011 (``metadata.knots.stage``) or any other notebook."""
    ACTION_SCRIPT = "action_script"
    """A connector action script (``run(ctx)``, ADR 0018 K12)."""
    PLAYBOOK = "playbook"
    """A playbook YAML of VS-022 (``apps/worker/src/vibesoar_worker/playbooks/library``)."""
    DETECTION_RULE = "detection_rule"
    """A Sigma-style detection rule YAML (``flows/simple-detection/rules``)."""


CONTENT_LABELS: Final[Mapping[ContentKind, str]] = {
    ContentKind.NOTEBOOK: "notebook",
    ContentKind.LEGACY_FLOW: "legacy flow",
    ContentKind.ACTION_SCRIPT: "action script",
    ContentKind.PLAYBOOK: "playbook",
    ContentKind.DETECTION_RULE: "detection rule",
}

YAML_KINDS: Final = frozenset({ContentKind.PLAYBOOK, ContentKind.DETECTION_RULE})


class LintError(ValueError):
    """A rule set that breaks the engine's own rules (an id reused, a check that reports a
    rule it does not own). A programming or configuration error, never a finding."""


@dataclass(frozen=True)
class Location:
    """Where a finding is: a cell and line of a notebook, a line of a script, or a
    metadata path. :meth:`key` is stable, so a waiver can name it."""

    cell: int | None = None
    line: int | None = None
    path: str | None = None

    def key(self) -> str:
        parts: list[str] = []
        if self.cell is not None:
            parts.append(f"cell{self.cell}")
        if self.line is not None:
            parts.append(f"line{self.line}")
        if self.path is not None:
            parts.append(self.path)
        return ":".join(parts) or "file"


@dataclass(frozen=True)
class PythonUnit:
    """One piece of Python the rules read: a code cell, or a whole script."""

    cell: int | None
    source: str
    tree: ast.Module | None
    error_line: int | None = None
    """The line of the syntax error when ``tree`` is ``None``."""


@dataclass(frozen=True)
class ActionFacts:
    """What the YAML rules need to know of a catalog action (the connector SDK's action
    kind, which the pure engine cannot import): its risk class and whether it is
    destructive (it supports a dry run)."""

    risk: str
    """``low``, ``medium``, ``high`` or ``critical``."""
    destructive: bool


@dataclass(frozen=True)
class LintContext:
    """What a check of one file may need from beside it. ``None`` means the caller does not
    know it, and the rules that need it are not evaluated (never: evaluated as empty)."""

    actions: Mapping[str, ActionFacts] | None = None
    """Action id to its facts (a playbook's approval rule)."""
    scenarios: tuple[Json, ...] | None = None
    """The parsed scenario files: a detection rule's tests, a playbook's response suite."""
    rule_files: tuple[Json, ...] | None = None
    """A detection flow folder's ``rules/*.yaml``, parsed, in file name order."""


@dataclass(frozen=True)
class YamlComment:
    """One comment of a YAML file, which the parser drops: its line and its text from the
    ``#`` to the end of the line. Only a check reads the text, and no message quotes it."""

    line: int
    text: str


@dataclass(frozen=True)
class Content:
    """What a check reads. ``unreadable`` is set (and nothing else) when the bytes are not
    a notebook, a script or a YAML document; its text names cells, lines and limits, never
    content. ``document`` is the parsed YAML of a playbook or a detection rule."""

    kind: ContentKind
    units: tuple[PythonUnit, ...] = ()
    notebook: "Notebook | None" = None
    stem: str | None = None
    unreadable: str | None = None
    document: Json = None
    context: LintContext = field(default_factory=LintContext)
    yaml_comments: tuple[YamlComment, ...] | None = None
    """The comments of the YAML text (AN-082, KL-33). ``None`` when the caller gave the
    parsed document without its text: the comment rule is then not evaluated."""


@dataclass(frozen=True)
class Hit:
    """What a check reports: the rule, where, the specific message, and for the rules
    that were checks of ``knots.notebook`` before AN-070 the old problem, word for word."""

    rule_id: str
    location: Location
    message: str
    legacy: "LintProblem | None" = None


type Check = Callable[[Content], Iterable[Hit]]


@dataclass(frozen=True)
class Sample:
    """A rule's bad or good example: notebook cells with ``metadata.knots`` (as JSON text)
    and a file stem, or a script's text, or a YAML document's text (``cells`` holds one),
    or raw bytes that are not content at all. ``parameters`` is a notebook's parameters
    cell; ``scenarios``, ``rule_files`` (YAML texts) and ``actions`` are its context."""

    kind: ContentKind
    cells: tuple[str, ...] = ()
    knots: str | None = None
    stem: str | None = None
    raw: bytes | None = None
    parameters: str | None = None
    scenarios: tuple[str, ...] | None = None
    rule_files: tuple[str, ...] | None = None
    actions: tuple[tuple[str, ActionFacts], ...] | None = None

    def data(self) -> bytes:
        if self.raw is not None:
            return self.raw
        if self.kind is ContentKind.ACTION_SCRIPT or self.kind in YAML_KINDS:
            return "".join(self.cells).encode()
        meta: JsonObject = {}
        if self.knots is not None:
            parsed: JsonObject = json.loads(self.knots)
            meta["knots"] = parsed
        cells: list[Json] = [
            {"cell_type": "code", "source": text, "metadata": {}, "outputs": []}
            for text in self.cells
        ]
        if self.parameters is not None:
            tagged: Json = {
                "cell_type": "code",
                "source": self.parameters,
                "metadata": {"tags": ["parameters"]},
                "outputs": [],
            }
            cells.insert(0, tagged)
        notebook: JsonObject = {
            "cells": cells,
            "metadata": meta,
            "nbformat": 4,
            "nbformat_minor": 5,
        }
        return json.dumps(notebook, indent=1).encode()


@dataclass(frozen=True)
class Rule:
    """One rule: its id, severity and title; the content it applies to; the fix and the
    path of a good example in the repository; and for the catalog why it exists, where
    it came from, and a bad and a good example (the good one is the paved road)."""

    id: str
    severity: Severity
    title: str
    applies_to: frozenset[ContentKind]
    fix: str
    example: str
    why: str
    origin: str
    bad: Sample
    good: Sample
    aliases: tuple[str, ...] = ()
    """Codes the check had before it was a rule; stored refusals still name them."""
    source: str | None = None
    """The review the rule came from, an issue id (AN-077). Required for a KNOTS rule
    (:func:`knots.lint.catalog.source_refusal`); a bank's rule names its review in
    :attr:`origin` and leaves this empty."""
    script_example: str | None = None
    """The good example for an action script, where it differs from :attr:`example`."""
    waivable: bool = True
    """``False`` for the structural floor the kernel refuses to load without (the rules of
    :meth:`knots.notebook.Notebook.lint`): no waiver lifts those."""


@dataclass(frozen=True)
class DesignedRule:
    """A rule **guaranteed by design** (AN-073): the platform refuses the wrong choice
    itself, so there is no check, no finding and no example, only the path of the test
    that proves the refusal. It has an id and a catalog entry like every rule."""

    id: str
    title: str
    applies_to: frozenset[ContentKind]
    fix: str
    example: str
    why: str
    origin: str
    proven_by: str
    source: str | None = None
    """The review the rule came from, an issue id (AN-077)."""


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    location: Location
    message: str
    """What is wrong. Never a value of the content."""
    fix: str
    """What to write instead."""
    example: str
    """The path of a good example in the repository."""
    alias: str | None
    waivable: bool
    legacy: "LintProblem | None" = field(default=None, compare=False, repr=False)

    def to_json(self) -> JsonObject:
        return {
            "ruleId": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "location": self.location.key(),
            "cell": self.location.cell,
            "line": self.location.line,
            "path": self.location.path,
            "message": self.message,
            "fix": self.fix,
            "example": self.example,
            "alias": self.alias,
            "waivable": self.waivable,
        }


def finding_of(rule: Rule, hit: Hit, kind: ContentKind) -> Finding:
    example = rule.example
    if kind is ContentKind.ACTION_SCRIPT and rule.script_example is not None:
        example = rule.script_example
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        title=rule.title,
        location=hit.location,
        message=hit.message,
        fix=rule.fix,
        example=example,
        alias=rule.aliases[0] if rule.aliases else None,
        waivable=rule.waivable,
        legacy=hit.legacy,
    )


@dataclass(frozen=True)
class RuleSet:
    """Rules and the checks that report them. A check may report several rules of its
    own set (one AST walk), never a rule of another set."""

    rules: tuple[Rule, ...]
    checks: tuple[Check, ...]
    id_pattern: re.Pattern[str] = KNOTS_RULE_ID
    designed: tuple[DesignedRule, ...] = ()
    """Rules guaranteed by design: catalog entries without a check."""

    def __post_init__(self) -> None:
        ids = [rule.id for rule in self.rules] + [rule.id for rule in self.designed]
        if len(set(ids)) != len(ids):
            msg = "a rule id is used twice"
            raise LintError(msg)
        if not all(self.id_pattern.fullmatch(rule_id) for rule_id in ids):
            msg = f"every rule id of this set matches {self.id_pattern.pattern}"
            raise LintError(msg)

    def rule(self, rule_id: str) -> Rule:
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        msg = f"no rule {rule_id} in this set"
        raise LintError(msg)

    def run(self, content: Content) -> list[Finding]:
        found: list[Finding] = []
        for check in self.checks:
            for hit in check(content):
                rule = self.rule(hit.rule_id)
                if content.kind in rule.applies_to:
                    found.append(finding_of(rule, hit, content.kind))
        return found


def bank_rules(rules: tuple[Rule, ...], checks: tuple[Check, ...]) -> RuleSet:
    """A bank's own rules (AN-074): ids ``BL-<n>``. They only add findings; they cannot
    name, replace or silence a KNOTS rule."""
    return RuleSet(rules, checks, BANK_RULE_ID)
