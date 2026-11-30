"""Built-in detection provider: a small Sigma-style rule runner over connector events.

A rule names a log source (connector id and event kind), named selections over the event
payload and a condition. Supported, a deliberate subset of Sigma:

- A selection is a map ``field: value`` (all must match) or a list of maps (any must match).
  A list of values matches any of them, or all of them with the ``all`` modifier.
- Fields are payload keys, dotted for nested objects (``status.errorCode``).
- Modifiers: ``contains``, ``startswith``, ``endswith``, ``all``. Strings compare without
  case, as in Sigma. ``null`` matches a missing field. Regular expressions are not
  supported on purpose: a rule can then never cost more than linear time (no ReDoS).
- Conditions: selection names, ``and``, ``or``, ``not``, parentheses, ``1 of <pattern>``,
  ``all of <pattern>`` and ``them``; ``*`` in a pattern matches any characters.

Rules are validated when they are loaded, so a broken rule fails the worker start, not a
poll. The packaged rules live in ``rules/*.yaml``.

Since SM-013 these rules and this runner are the **KNOTS default** of the decision point
``detection_rules`` (``simple.py``): the promoted flow ``flows/simple-detection`` carries
the same rules in its parameters cell and the same subset in its notebook, and decides
instead whenever it is in PROD.
"""

import fnmatch
import hashlib
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from importlib import resources

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.ids import ConnectorId, Slug
from vibesoar_worker.detection.models import BUILTIN, Alert, AlertSeverity
from vibesoar_worker.detection.normalize import known_entities, primary_entity, techniques

Scalar = StrictBool | StrictInt | StrictFloat | StrictStr | None
FieldValue = Scalar | list[Scalar]
SelectionMap = dict[str, FieldValue]
Selection = SelectionMap | list[SelectionMap]

MODIFIERS = frozenset({"contains", "startswith", "endswith", "all"})
MAX_EXTERNAL_ID = 200
_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,127}$")
_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")
_TECHNIQUE_TAG = re.compile(r"^attack\.(t[0-9]{4}(\.[0-9]{3})?)$")


class RuleError(ValueError):
    """A rule or its condition is invalid."""


@dataclass(frozen=True)
class Ref:
    name: str


@dataclass(frozen=True)
class Not:
    operand: "Condition"


@dataclass(frozen=True)
class And:
    operands: tuple["Condition", ...]


@dataclass(frozen=True)
class Or:
    operands: tuple["Condition", ...]


@dataclass(frozen=True)
class OfPattern:
    every: bool
    names: tuple[str, ...]


type Condition = Ref | Not | And | Or | OfPattern


class _Parser:
    def __init__(self, text: str, names: Sequence[str]) -> None:
        self.tokens = self._tokenize(text)
        self.position = 0
        self.names = list(names)

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        tokens: list[str] = []
        position = 0
        text = text.rstrip()
        while position < len(text):
            match = _TOKEN.match(text, position)
            if match is None:
                msg = f"unexpected character at {position} in condition"
                raise RuleError(msg)
            tokens.append(match.group(1))
            position = match.end()
        return tokens

    def _peek(self) -> str | None:
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def _take(self) -> str:
        word = self._peek()
        if word is None:
            msg = "condition ends too early"
            raise RuleError(msg)
        self.position += 1
        return word

    def parse(self) -> Condition:
        if not self.tokens:
            msg = "empty condition"
            raise RuleError(msg)
        result = self._or()
        if self._peek() is not None:
            msg = f"unexpected {self._peek()!r} in condition"
            raise RuleError(msg)
        return result

    def _or(self) -> Condition:
        operands = [self._and()]
        while self._peek() == "or":
            self._take()
            operands.append(self._and())
        return operands[0] if len(operands) == 1 else Or(tuple(operands))

    def _and(self) -> Condition:
        operands = [self._not()]
        while self._peek() == "and":
            self._take()
            operands.append(self._not())
        return operands[0] if len(operands) == 1 else And(tuple(operands))

    def _not(self) -> Condition:
        if self._peek() == "not":
            self._take()
            return Not(self._not())
        return self._atom()

    def _atom(self) -> Condition:
        word = self._take()
        if word == "(":
            inner = self._or()
            if self._take() != ")":
                msg = "missing ')' in condition"
                raise RuleError(msg)
            return inner
        if word in {"1", "all"} and self._peek() == "of":
            self._take()
            pattern = self._take()
            names = self.names if pattern == "them" else fnmatch.filter(self.names, pattern)
            if not names:
                msg = f"pattern {pattern!r} matches no selection"
                raise RuleError(msg)
            return OfPattern(every=word == "all", names=tuple(sorted(names)))
        if word in {"and", "or", "not", "of", ")"} or word not in self.names:
            msg = f"unknown selection {word!r} in condition"
            raise RuleError(msg)
        return Ref(word)


def parse_condition(text: str, names: Sequence[str]) -> Condition:
    return _Parser(text, names).parse()


def evaluate(condition: Condition, value: Callable[[str], bool]) -> bool:
    match condition:
        case Ref(name):
            return value(name)
        case Not(operand):
            return not evaluate(operand, value)
        case And(operands):
            return all(evaluate(o, value) for o in operands)
        case Or(operands):
            return any(evaluate(o, value) for o in operands)
        case OfPattern(every, names):
            results = (value(n) for n in names)
            return all(results) if every else any(results)


@dataclass(frozen=True)
class FieldTest:
    path: tuple[str, ...]
    modifiers: frozenset[str]
    values: tuple[Scalar, ...]


def parse_field(key: str, value: FieldValue) -> FieldTest:
    name, *modifiers = key.split("|")
    if not _FIELD.match(name):
        msg = f"invalid field name {name!r}"
        raise RuleError(msg)
    unknown = set(modifiers) - MODIFIERS
    if unknown:
        msg = f"unsupported modifier {sorted(unknown)[0]!r}"
        raise RuleError(msg)
    values = tuple(value) if isinstance(value, list) else (value,)
    if not values:
        msg = f"field {name!r} has no values"
        raise RuleError(msg)
    text_modifiers = set(modifiers) - {"all"}
    if text_modifiers and not all(isinstance(v, str) for v in values):
        msg = f"modifiers on {name!r} need string values"
        raise RuleError(msg)
    return FieldTest(tuple(name.split(".")), frozenset(modifiers), values)


_MISSING = object()


def _lookup(payload: Mapping[str, JsonValue], path: Sequence[str]) -> JsonValue | object:
    current: JsonValue | object = payload
    for part in path:
        if not isinstance(current, dict) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _scalar_matches(
    expected: Scalar, actual: JsonValue | object, modifiers: frozenset[str]
) -> bool:
    if isinstance(actual, list):
        return any(_scalar_matches(expected, item, modifiers) for item in actual)
    if expected is None:
        return actual is _MISSING or actual is None
    if isinstance(expected, bool):
        return isinstance(actual, bool) and actual is expected
    if isinstance(expected, int | float):
        return (
            isinstance(actual, int | float)
            and not isinstance(actual, bool)
            and (actual == expected)
        )
    if not isinstance(actual, str):
        return False
    wanted, have = expected.casefold(), actual.casefold()
    if "contains" in modifiers:
        return wanted in have
    if "startswith" in modifiers:
        return have.startswith(wanted)
    if "endswith" in modifiers:
        return have.endswith(wanted)
    return have == wanted


def field_matches(test: FieldTest, payload: Mapping[str, JsonValue]) -> bool:
    actual = _lookup(payload, test.path)
    results = (_scalar_matches(v, actual, test.modifiers) for v in test.values)
    return all(results) if "all" in test.modifiers else any(results)


class LogSource(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    product: ConnectorId = Field(description="The connector whose events the rule reads.")
    category: str = Field(min_length=1, max_length=100, description="The event kind.")


class SigmaRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=False)

    id: Slug
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=2000)
    status: str = Field(default="experimental", max_length=40)
    level: AlertSeverity
    logsource: LogSource
    detection: dict[str, Selection | str]
    tags: list[str] = Field(default_factory=list, max_length=50)
    capability: Capability = Capability.DETECTION

    @field_validator("level", mode="before")
    @classmethod
    def _lower(cls, value: object) -> object:
        return value.lower() if isinstance(value, str) else value

    @model_validator(mode="after")
    def _compiles(self) -> "SigmaRule":
        try:
            compile_rule(self)
        except RuleError as error:
            msg = f"rule {self.id}: {error}"
            raise ValueError(msg) from None
        return self

    @property
    def techniques(self) -> list[str]:
        found = [m.group(1) for t in self.tags if (m := _TECHNIQUE_TAG.match(t.lower()))]
        return techniques(found)


@dataclass(frozen=True)
class CompiledRule:
    rule: SigmaRule
    selections: Mapping[str, tuple[tuple[FieldTest, ...], ...]]
    """Per selection: alternatives (OR), each a group of field tests (AND)."""
    condition: Condition

    def matches(self, event: ConnectorEvent, connector_id: str) -> bool:
        source = self.rule.logsource
        if source.product != connector_id or source.category != event.kind:
            return False

        def selected(name: str) -> bool:
            return any(
                all(field_matches(test, event.payload) for test in group)
                for group in self.selections[name]
            )

        return evaluate(self.condition, selected)


def compile_rule(rule: SigmaRule) -> CompiledRule:
    condition_text = rule.detection.get("condition")
    if not isinstance(condition_text, str):
        msg = "detection.condition must be a string"
        raise RuleError(msg)
    selections: dict[str, tuple[tuple[FieldTest, ...], ...]] = {}
    for name, selection in rule.detection.items():
        if name == "condition":
            continue
        if isinstance(selection, str) or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            msg = f"selection {name!r} must be a map or a list of maps"
            raise RuleError(msg)
        maps = selection if isinstance(selection, list) else [selection]
        if not maps or any(not m for m in maps):
            msg = f"selection {name!r} is empty"
            raise RuleError(msg)
        selections[name] = tuple(
            tuple(parse_field(key, value) for key, value in m.items()) for m in maps
        )
    if not selections:
        msg = "a rule needs at least one selection"
        raise RuleError(msg)
    return CompiledRule(rule, selections, parse_condition(condition_text, list(selections)))


def load_rules(texts: Iterable[str]) -> list[SigmaRule]:
    """Parse YAML rule documents. Rule ids must be unique."""
    rules = [SigmaRule.model_validate(yaml.safe_load(text)) for text in texts]
    ids = [r.id for r in rules]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        msg = f"duplicate rule ids: {', '.join(duplicates)}"
        raise RuleError(msg)
    return rules


def packaged_rules() -> list[SigmaRule]:
    folder = resources.files(__package__).joinpath("rules")
    texts = [
        entry.read_text(encoding="utf-8")
        for entry in sorted(folder.iterdir(), key=lambda e: e.name)
        if entry.name.endswith(".yaml")
    ]
    return load_rules(texts)


def alert_external_id(rule_id: str, connector_id: str, event_id: str) -> str:
    """The alert id of a rule match: ``<rule>:<connector>:<event>`` (hashed when long)."""
    raw = f"{rule_id}:{connector_id}:{event_id}"
    if len(raw) <= MAX_EXTERNAL_ID and not any(c.isspace() for c in raw):
        return raw
    return f"{rule_id}:{hashlib.sha256(raw.encode()).hexdigest()[:40]}"


class SigmaRunner:
    """Evaluates every rule against every event and raises one alert per match."""

    def __init__(self, rules: Sequence[SigmaRule]) -> None:
        self.rules = [compile_rule(rule) for rule in rules]

    @property
    def sources(self) -> list[str]:
        """The connectors the rules read, sorted."""
        return sorted({c.rule.logsource.product for c in self.rules})

    def evaluate(self, event: ConnectorEvent, connector_id: str) -> list[Alert]:
        alerts: list[Alert] = []
        for compiled in self.rules:
            if not compiled.matches(event, connector_id):
                continue
            rule = compiled.rule
            entities = known_entities(event.entity_ids)
            alerts.append(
                Alert(
                    provider=BUILTIN,
                    external_id=alert_external_id(rule.id, connector_id, event.id),
                    via=connector_id,
                    capability=rule.capability,
                    title=rule.title,
                    severity=rule.level,
                    occurred_at=event.occurred_at,
                    entity_ids=entities,
                    primary_entity_id=primary_entity(entities),
                    techniques=rule.techniques,
                    rule_id=rule.id,
                )
            )
        return alerts
