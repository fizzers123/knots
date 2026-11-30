"""A bank's own lint rules (AN-074): the loader of the configuration domain ``lint``.

The domain's documents (``config/lint/rules.yaml``, compiled by
``vibesoar_policy.config.lint``) arrive here as :class:`BankRule` values, and
:func:`bank_rule_set` turns them into a :class:`~knots.lint.RuleSet` of ids ``BL-<n>`` that
:func:`knots.lint.lint` runs after the KNOTS rules (``extra``). The kinds are a closed
set, each a matcher of its own:

- :class:`ForbiddenImport`: an import of a module or of a module below it;
- :class:`ForbiddenCall`: a call of, or a reference to, a dotted name once the imports of
  the content are resolved (``import subprocess as sp; sp.run()`` is ``subprocess.run``);
  a module name covers everything below it;
- :class:`ForbiddenLiteral`: a string literal that a bounded pattern finds
  (:mod:`knots.lint._pattern`, checked when the rule loads);
- :class:`RequiredMetadata`: ``metadata.knots.<field>`` of a notebook, or the top-level
  ``<field>`` of a playbook, is missing or empty;
- :class:`PlaybookAction`: an action step of a playbook that runs a listed action (an id,
  or a capability prefix) without an approval step before it on every path, or without a
  dry run. The dry run is read from the content's ``LintContext.actions``; without them
  that requirement is not evaluated (``LintContext``: unknown is never evaluated as
  empty), and an action they do not know has no dry run it could show.

A bank rule only adds: it has no way to name, disable, waive or lower a KNOTS rule, its
message is the bank's fixed text (it never quotes the content), and every finding of it is
waivable, so a blocking one takes the same audited waiver path as a KNOTS blocking rule.
"""

import ast
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from knots._json import Json, JsonObject
from knots.lint._model import (
    ActionFacts,
    Check,
    Content,
    ContentKind,
    Hit,
    LintError,
    Location,
    PythonUnit,
    Rule,
    RuleSet,
    Sample,
    Severity,
    bank_rules,
)
from knots.lint._pattern import BoundedPattern, PatternError, PatternRefusal, bounded_pattern

PYTHON_KINDS: Final = frozenset(
    {ContentKind.NOTEBOOK, ContentKind.LEGACY_FLOW, ContentKind.ACTION_SCRIPT}
)
METADATA_KINDS: Final = frozenset(
    {ContentKind.NOTEBOOK, ContentKind.LEGACY_FLOW, ContentKind.PLAYBOOK}
)
PLAYBOOK_KINDS: Final = frozenset({ContentKind.PLAYBOOK})
APPROVAL: Final = "approval"
DRY_RUN: Final = "dry_run"
REQUIREMENTS: Final = frozenset({APPROVAL, DRY_RUN})


@dataclass(frozen=True)
class ForbiddenImport:
    modules: tuple[str, ...]


@dataclass(frozen=True)
class ForbiddenCall:
    calls: tuple[str, ...]


@dataclass(frozen=True)
class ForbiddenLiteral:
    pattern: BoundedPattern


@dataclass(frozen=True)
class RequiredMetadata:
    field: str
    """A key of ``metadata.knots``, dotted for a nested one."""


@dataclass(frozen=True)
class PlaybookAction:
    actions: tuple[str, ...]
    requires: frozenset[str]
    """``approval`` and or ``dry_run``."""


type Matcher = (
    ForbiddenImport | ForbiddenCall | ForbiddenLiteral | RequiredMetadata | PlaybookAction
)


@dataclass(frozen=True)
class BankRule:
    """One rule of the bank: the engine's :class:`~knots.lint.Rule` fields, its fixed
    message and its matcher."""

    id: str
    severity: Severity
    title: str
    applies_to: frozenset[ContentKind]
    message: str
    fix: str
    example: str
    why: str
    origin: str
    bad: Sample
    good: Sample
    matcher: Matcher

    def rule(self) -> Rule:
        return Rule(
            id=self.id,
            severity=self.severity,
            title=self.title,
            applies_to=self.applies_to,
            fix=self.fix,
            example=self.example,
            why=self.why,
            origin=self.origin,
            bad=self.bad,
            good=self.good,
            waivable=True,
        )


def _covers(names: Sequence[str], name: str) -> bool:
    return any(name == entry or name.startswith(entry + ".") for entry in names)


def _trees(content: Content) -> Iterator[tuple[PythonUnit, ast.Module]]:
    for unit in content.units:
        if unit.tree is not None:
            yield unit, unit.tree


def _where(unit: PythonUnit, node: ast.expr | ast.stmt) -> Location:
    return Location(cell=unit.cell, line=node.lineno)


def _imported(node: ast.Import | ast.ImportFrom) -> Iterator[str]:
    if isinstance(node, ast.Import):
        yield from (alias.name for alias in node.names)
        return
    if node.level or node.module is None:
        return
    yield node.module
    yield from (f"{node.module}.{alias.name}" for alias in node.names if alias.name != "*")


def _import_check(rule_id: str, message: str, matcher: ForbiddenImport) -> Check:
    def check(content: Content) -> Iterator[Hit]:
        for unit, tree in _trees(content):
            for node in ast.walk(tree):
                if isinstance(node, ast.Import | ast.ImportFrom) and any(
                    _covers(matcher.modules, name) for name in _imported(node)
                ):
                    yield Hit(rule_id, _where(unit, node), message)

    return check


def _aliases(content: Content) -> Mapping[str, str]:
    """The names the imports of the content bind, to the dotted names they stand for.
    Every cell's imports count for every cell (the stricter reading of a notebook)."""
    found: dict[str, str] = {}
    for _, tree in _trees(content):
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname is not None:
                        found[alias.asname] = alias.name
                    else:
                        head = alias.name.split(".")[0]
                        found[head] = head
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for alias in node.names:
                    if alias.name != "*":
                        found[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return found


def _dotted(node: ast.expr, aliases: Mapping[str, str]) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(aliases.get(node.id, node.id))
    return ".".join(reversed(parts))


def _references(tree: ast.Module) -> Iterator[ast.expr]:
    """Every outermost name or attribute chain that is read (``a.b.c`` once, not ``a``)."""
    inner: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            inner.add(id(node.value))
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Name | ast.Attribute)
            and isinstance(node.ctx, ast.Load)
            and id(node) not in inner
        ):
            yield node


def _call_check(rule_id: str, message: str, matcher: ForbiddenCall) -> Check:
    def check(content: Content) -> Iterator[Hit]:
        aliases = _aliases(content)
        for unit, tree in _trees(content):
            seen: set[Location] = set()
            for node in _references(tree):
                name = _dotted(node, aliases)
                where = _where(unit, node)
                if name is not None and _covers(matcher.calls, name) and where not in seen:
                    seen.add(where)
                    yield Hit(rule_id, where, message)

    return check


def _literal_check(rule_id: str, message: str, matcher: ForbiddenLiteral) -> Check:
    def check(content: Content) -> Iterator[Hit]:
        for unit, tree in _trees(content):
            seen: set[Location] = set()
            for node in ast.walk(tree):
                if not isinstance(node, ast.Constant):
                    continue
                value = node.value
                if isinstance(value, bytes):
                    value = value.decode("latin-1")
                if not isinstance(value, str):
                    continue
                where = _where(unit, node)
                if where not in seen and matcher.pattern.search(value):
                    seen.add(where)
                    yield Hit(rule_id, where, message)

    return check


def _present(value: Json) -> bool:
    return value is not None and value not in ("", [], {})


def _field(value: Json, dotted: str) -> Json:
    for key in dotted.split("."):
        value = value.get(key) if isinstance(value, dict) else None
    return value


def _metadata_check(rule_id: str, message: str, matcher: RequiredMetadata) -> Check:
    def check(content: Content) -> Iterator[Hit]:
        if content.kind is ContentKind.PLAYBOOK:
            if isinstance(content.document, dict) and not _present(
                _field(content.document, matcher.field)
            ):
                yield Hit(rule_id, Location(path=matcher.field), message)
            return
        if content.notebook is None:
            return
        if not _present(_field(content.notebook.metadata.get("knots"), matcher.field)):
            yield Hit(rule_id, Location(path=f"metadata.knots.{matcher.field}"), message)

    return check


def _object(value: Json) -> JsonObject:
    return value if isinstance(value, dict) else {}


def _list(value: Json) -> list[Json]:
    return value if isinstance(value, list) else []


def _action_steps(steps: Json, prefix: str, gated: bool) -> Iterator[tuple[str, str, bool]]:
    """``(path, action id, gated)`` of every action step in run order. An approval step
    gates the steps after it and inside the branches after it; one inside a branch gates
    only that branch, as the engine runs them."""
    for index, raw in enumerate(_list(steps)):
        step = _object(raw)
        path = f"{prefix}[{index}]"
        kind = step.get("type", "action")
        if kind == "approval":
            gated = True
        elif kind == "condition":
            yield from _action_steps(step.get("then"), f"{path}.then", gated)
            yield from _action_steps(step.get("otherwise"), f"{path}.otherwise", gated)
        elif kind == "action":
            action = step.get("actionId")
            if isinstance(action, str):
                yield path, action, gated


def _lacks_dry_run(action: str, facts: Mapping[str, ActionFacts]) -> bool:
    known = facts.get(action)
    return known is None or not known.destructive


def _playbook_check(rule_id: str, message: str, matcher: PlaybookAction) -> Check:
    def check(content: Content) -> Iterator[Hit]:
        if content.kind is not ContentKind.PLAYBOOK or not isinstance(content.document, dict):
            return
        facts = content.context.actions
        for path, action, gated in _action_steps(content.document.get("steps"), "steps", False):
            if not _covers(matcher.actions, action):
                continue
            ungated = APPROVAL in matcher.requires and not gated
            undry = (
                DRY_RUN in matcher.requires and facts is not None and _lacks_dry_run(action, facts)
            )
            if ungated or undry:
                yield Hit(rule_id, Location(path=path), message)

    return check


def _check(rule: BankRule) -> Check:
    matcher = rule.matcher
    if isinstance(matcher, ForbiddenImport):
        return _import_check(rule.id, rule.message, matcher)
    if isinstance(matcher, ForbiddenCall):
        return _call_check(rule.id, rule.message, matcher)
    if isinstance(matcher, ForbiddenLiteral):
        return _literal_check(rule.id, rule.message, matcher)
    if isinstance(matcher, PlaybookAction):
        return _playbook_check(rule.id, rule.message, matcher)
    return _metadata_check(rule.id, rule.message, matcher)


def kinds_of(matcher: Matcher) -> frozenset[ContentKind]:
    """The content kinds a matcher reads."""
    if isinstance(matcher, RequiredMetadata):
        return METADATA_KINDS
    if isinstance(matcher, PlaybookAction):
        return PLAYBOOK_KINDS
    return PYTHON_KINDS


def bank_rule_set(rules: Sequence[BankRule]) -> RuleSet:
    """The bank's rules as a rule set of ids ``BL-<n>`` (:func:`~knots.lint.bank_rules`
    refuses any other id, a KNOTS id above all). A rule whose kinds its matcher cannot read
    (metadata of a script) is a :class:`~knots.lint.LintError`."""
    for rule in rules:
        if not rule.applies_to or not rule.applies_to <= kinds_of(rule.matcher):
            msg = f"bank rule {rule.id} applies to content its kind cannot read"
            raise LintError(msg)
        matcher = rule.matcher
        if isinstance(matcher, PlaybookAction) and not (
            matcher.requires and matcher.requires <= REQUIREMENTS
        ):
            msg = f"bank rule {rule.id} requires what a playbook step cannot have"
            raise LintError(msg)
    return bank_rules(tuple(r.rule() for r in rules), tuple(_check(r) for r in rules))


__all__ = [
    "BankRule",
    "BoundedPattern",
    "ForbiddenCall",
    "ForbiddenImport",
    "ForbiddenLiteral",
    "Matcher",
    "PatternError",
    "PatternRefusal",
    "PlaybookAction",
    "RequiredMetadata",
    "bank_rule_set",
    "bounded_pattern",
    "kinds_of",
]
