"""Playbook inputs, placeholders and conditions. Pure functions, nothing is evaluated.

Placeholders are ``{{ inputs.<name> }}``, ``{{ config.<name> }}`` (the configuration in
force, FT-031) and ``{{ ticket.<field> }}``. A string that is
exactly one placeholder takes the value's JSON type (a list stays a list); inside longer
text the value must be a scalar and is inserted as text.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from pydantic import JsonValue, TypeAdapter, ValidationError

from vibesoar_contracts.ids import EntityId
from vibesoar_contracts.playbooks import (
    TEMPLATE_RE,
    Condition,
    ConditionOperator,
    PlaybookDefinition,
    PlaybookInputType,
    StepStatus,
)

_ADAPTERS: dict[PlaybookInputType, TypeAdapter[object]] = {
    PlaybookInputType.STRING: TypeAdapter(str),
    PlaybookInputType.STRING_LIST: TypeAdapter(list[str]),
    PlaybookInputType.ENTITY_ID: TypeAdapter(EntityId),
    PlaybookInputType.ENTITY_IDS: TypeAdapter(list[EntityId]),
    PlaybookInputType.INTEGER: TypeAdapter(int),
    PlaybookInputType.BOOLEAN: TypeAdapter(bool),
}
_STRICT_JSON: TypeAdapter[JsonValue] = TypeAdapter(JsonValue)


class PlaybookInputError(ValueError):
    """Inputs do not match the playbook. Messages name inputs, never their values."""


class TemplateError(ValueError):
    pass


class Unknown:
    """A value that is not known before the run (the status of a later step)."""


UNKNOWN = Unknown()


@dataclass(frozen=True)
class TicketFacts:
    id: str
    type: str
    priority: str
    classification: str
    state: str

    def get(self, field: str) -> str:
        values = {
            "id": self.id,
            "type": self.type,
            "priority": self.priority,
            "classification": self.classification,
            "state": self.state,
        }
        return values[field]


def validate_inputs(
    definition: PlaybookDefinition, raw: Mapping[str, JsonValue]
) -> dict[str, JsonValue]:
    declared = {i.name: i for i in definition.inputs}
    unknown = sorted(set(raw) - set(declared))
    if unknown:
        msg = f"unknown inputs: {', '.join(unknown)}"
        raise PlaybookInputError(msg)
    values: dict[str, JsonValue] = {}
    for name, spec in declared.items():
        if name not in raw or raw[name] is None:
            if spec.required and spec.default is None:
                msg = f"input {name} is required"
                raise PlaybookInputError(msg)
            values[name] = spec.default
            continue
        try:
            checked = _ADAPTERS[spec.type].validate_python(raw[name], strict=True)
        except ValidationError:
            msg = f"input {name} must be of type {spec.type.value}"
            raise PlaybookInputError(msg) from None
        values[name] = _STRICT_JSON.validate_python(checked)
    return values


@dataclass(frozen=True)
class Scope:
    inputs: Mapping[str, JsonValue]
    ticket: TicketFacts
    steps: Mapping[str, StepStatus]
    config: Mapping[str, JsonValue] = field(default_factory=dict)

    def lookup(self, path: str) -> JsonValue | Unknown:
        head, _, rest = path.partition(".")
        if head == "inputs":
            return self.inputs.get(rest)
        if head == "config":
            return self.config.get(rest)
        if head == "ticket":
            return self.ticket.get(rest)
        if head == "steps":
            step_id = rest.removesuffix(".status")
            status = self.steps.get(step_id)
            return UNKNOWN if status is None else status.value
        msg = "unknown placeholder"
        raise TemplateError(msg)


def render(value: JsonValue, scope: Scope) -> JsonValue:
    """Replace placeholders in strings, recursively through lists and objects."""
    if isinstance(value, str):
        return _render_string(value, scope)
    if isinstance(value, list):
        return [render(item, scope) for item in value]
    if isinstance(value, dict):
        return {key: render(item, scope) for key, item in value.items()}
    return value


def _render_string(text: str, scope: Scope) -> JsonValue:
    whole = TEMPLATE_RE.fullmatch(text.strip())
    if whole is not None:
        found = scope.lookup(whole.group(1))
        if isinstance(found, Unknown):
            msg = "a step status cannot be used as a parameter"
            raise TemplateError(msg)
        return found

    def replace(match: re.Match[str]) -> str:
        found = scope.lookup(match.group(1))
        if isinstance(found, (Unknown, list, dict)):
            msg = f"{match.group(1)} cannot be inserted into text"
            raise TemplateError(msg)
        return "" if found is None else str(found)

    return TEMPLATE_RE.sub(replace, text)


def evaluate(condition: Condition, scope: Scope) -> bool | None:
    """True or false, or None while the value is not known yet (only in previews)."""
    found = scope.lookup(condition.var)
    if isinstance(found, Unknown):
        return None
    op = condition.op
    if op is ConditionOperator.EMPTY:
        return found is None or found in ("", [], {})
    if op is ConditionOperator.NOT_EMPTY:
        return not (found is None or found in ("", [], {}))
    if op is ConditionOperator.EQUALS:
        return found == condition.value
    if op is ConditionOperator.NOT_EQUALS:
        return found != condition.value
    options = condition.value if isinstance(condition.value, list) else []
    return found in options
