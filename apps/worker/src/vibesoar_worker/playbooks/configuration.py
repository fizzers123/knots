"""The configuration a playbook runs with, and why a run does not start (FT-031).

ADR 0025 S6: the playbook declares what may be configured and within which bounds (its
``configuration`` schema, a closed JSON Schema subset); the values are the ``response``
domain's versioned content; code keeps the ceilings::

    code ceilings  ⊇  the playbook's declared bounds  ⊇  the configured values

:func:`resolve` gives the configuration in force for one playbook, or the reason a run is
refused (no step starts):

- ``response_config_unavailable``: the domain has an activation but no loadable version in
  this process (fail closed, G16);
- ``playbook_bounds_above_ceiling``: the playbook declares a ``<name>Limit`` above the
  blast-radius ceiling of an action kind it is used on (also refused at load);
- ``playbook_config_missing``: no values for the playbook in the version in force;
- ``playbook_config_version_mismatch``: the values were written for another version;
- ``playbook_config_invalid``: a value of the wrong type or format, an unknown or a missing
  key (the schema path is named, never the value);
- ``playbook_config_outside_bounds``: a value outside the declared ``enum``, ``minimum``,
  ``maximum`` or ``maxItems``; the declared bounds are within the code ceilings (checked
  first), so such a value is outside a code ceiling too.

**Which version is in force** (:func:`response_in_force`): inside a job, the version the
process loaded (its number and compiled hash, from the configuration snapshot); before the
domain's first activation, or outside the configuration runtime, the shipped baseline
(version 1, today's literals; ``responseVersion`` null), as the rules of the code decide
for RBAC before its first activation. A version bound with ``use_response`` (tests) counts
as loaded without a number.
"""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from pydantic import JsonValue

from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.playbooks import (
    ActionStep,
    ConfigProperty,
    ConfigScalarType,
    ConfigSchema,
    PlaybookConfigInForce,
    PlaybookConfiguration,
    PlaybookDefinition,
    PlaybookRefusalReason,
    walk_steps,
)
from vibesoar_policy.config.response.active import active_response
from vibesoar_policy.config.response.compiled import CompiledResponse
from vibesoar_policy.config.response.compiler import compile_baseline
from vibesoar_worker.config.core.context import current_snapshot

R = PlaybookRefusalReason
EMPTY_SCHEMA = ConfigSchema(type="object", additional_properties=False)
"""The schema of a playbook that declares no configuration: it takes no values."""
_ENTITY_ID = re.compile(r"^[a-z_]+:[^\s/]{1,250}$")


@dataclass(frozen=True)
class ConfigRefusal:
    """Why a playbook does not start: a reason code and a schema path, never a value."""

    reason: PlaybookRefusalReason
    path: str

    def __str__(self) -> str:
        return f"{self.reason.value}: {self.path}"


@dataclass(frozen=True)
class ResponseInForce:
    """The ``response`` version a run uses: its number (``None``: not activated, the
    baseline decides), its compiled hash and the compiled value."""

    version: int | None
    sha256: str
    compiled: CompiledResponse


ResponseSource = Callable[[], ResponseInForce | None]
"""``None``: the domain is unavailable in this process (``response_config_unavailable``)."""


def baseline_in_force() -> ResponseInForce:
    baseline = compile_baseline()
    return ResponseInForce(None, baseline.sha256(), baseline)


def response_in_force() -> ResponseInForce | None:
    """The job's ``response`` version, the bound one, or the shipped baseline."""
    snapshot = current_snapshot()
    if snapshot is not None:
        if ConfigDomainId.RESPONSE in snapshot.unavailable:
            return None
        for loaded in snapshot.others:
            if loaded.domain is ConfigDomainId.RESPONSE and isinstance(
                loaded.compiled, CompiledResponse
            ):
                return ResponseInForce(loaded.version, loaded.compiled_sha256, loaded.compiled)
    bound = active_response()
    if bound is not None:
        return ResponseInForce(None, bound.sha256(), bound)
    return baseline_in_force()


def schema_of(configuration: PlaybookConfiguration | None) -> ConfigSchema:
    return EMPTY_SCHEMA if configuration is None else configuration.json_schema


def kind_ceiling(action_id: str) -> int | None:
    kind = ACTION_KINDS.get(action_id)
    return None if kind is None else kind.blast_radius_ceiling


def limit_steps(definition: PlaybookDefinition) -> list[tuple[ActionStep, str]]:
    """Every action step with a configured ``blastRadius``, with its configuration key."""
    found: list[tuple[ActionStep, str]] = []
    for step, _ in walk_steps(definition.steps):
        if isinstance(step, ActionStep):
            key = definition.blast_radius_key(step)
            if key is not None:
                found.append((step, key))
    return found


def bounds_above_ceiling(definition: PlaybookDefinition) -> ConfigRefusal | None:
    """A ``<name>Limit`` whose declared ``maximum`` is above the blast-radius ceiling of an
    action kind it limits (CG10): ``playbook_bounds_above_ceiling``."""
    properties = schema_of(definition.configuration).properties
    for step, key in limit_steps(definition):
        ceiling = kind_ceiling(step.action_id)
        prop = properties.get(key)
        if ceiling is None or prop is None:
            continue
        if prop.maximum is None or prop.maximum > ceiling:
            return ConfigRefusal(
                R.PLAYBOOK_BOUNDS_ABOVE_CEILING, f"schema.properties.{key}.maximum"
            )
    return None


def _scalar_ok(kind: ConfigScalarType, value: JsonValue) -> bool:
    if kind is ConfigScalarType.BOOLEAN:
        return isinstance(value, bool)
    if kind is ConfigScalarType.INTEGER:
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, str)


def _check_scalar(
    path: str,
    kind: ConfigScalarType,
    enum: list[bool | int | str] | None,
    minimum: int | None,
    maximum: int | None,
    entity_id: bool,
    value: JsonValue,
) -> ConfigRefusal | None:
    if not _scalar_ok(kind, value):
        return ConfigRefusal(R.PLAYBOOK_CONFIG_INVALID, f"{path}.type")
    if entity_id and not (isinstance(value, str) and _ENTITY_ID.match(value)):
        return ConfigRefusal(R.PLAYBOOK_CONFIG_INVALID, f"{path}.format")
    if enum is not None and not any(type(e) is type(value) and e == value for e in enum):
        return ConfigRefusal(R.PLAYBOOK_CONFIG_OUTSIDE_BOUNDS, f"{path}.enum")
    if isinstance(value, int) and not isinstance(value, bool):
        if minimum is not None and value < minimum:
            return ConfigRefusal(R.PLAYBOOK_CONFIG_OUTSIDE_BOUNDS, f"{path}.minimum")
        if maximum is not None and value > maximum:
            return ConfigRefusal(R.PLAYBOOK_CONFIG_OUTSIDE_BOUNDS, f"{path}.maximum")
    return None


def _check_property(path: str, prop: ConfigProperty, value: JsonValue) -> ConfigRefusal | None:
    items = prop.items
    if items is None:
        return _check_scalar(
            path,
            prop.scalar_type(),
            prop.enum,
            prop.minimum,
            prop.maximum,
            prop.format is not None,
            value,
        )
    if not isinstance(value, list):
        return ConfigRefusal(R.PLAYBOOK_CONFIG_INVALID, f"{path}.type")
    if prop.max_items is not None and len(value) > prop.max_items:
        return ConfigRefusal(R.PLAYBOOK_CONFIG_OUTSIDE_BOUNDS, f"{path}.maxItems")
    for item in value:
        found = _check_scalar(
            f"{path}.items",
            items.scalar_type(),
            items.enum,
            items.minimum,
            items.maximum,
            items.format is not None,
            item,
        )
        if found is not None:
            return found
    return None


def check_values(
    configuration: PlaybookConfiguration | None, values: Mapping[str, JsonValue]
) -> ConfigRefusal | None:
    """The first refusal of ``values`` under the playbook's schema, in key order."""
    schema = schema_of(configuration)
    for key in sorted(values):
        if key not in schema.properties:
            return ConfigRefusal(R.PLAYBOOK_CONFIG_INVALID, f"schema.properties.{key}")
    for key in schema.required:
        if key not in values:
            return ConfigRefusal(R.PLAYBOOK_CONFIG_INVALID, f"schema.required.{key}")
    for key in sorted(values):
        found = _check_property(f"schema.properties.{key}", schema.properties[key], values[key])
        if found is not None:
            return found
    return None


def resolve(
    definition: PlaybookDefinition, response: ResponseInForce | None
) -> PlaybookConfigInForce | ConfigRefusal:
    """The configuration in force for ``definition``, or why no step may start."""
    if response is None:
        return ConfigRefusal(R.RESPONSE_CONFIG_UNAVAILABLE, "response")
    ceiling = bounds_above_ceiling(definition)
    if ceiling is not None:
        return ceiling
    entry = response.compiled.values_for(definition.id)
    if entry is None:
        return ConfigRefusal(R.PLAYBOOK_CONFIG_MISSING, definition.id)
    if entry.playbook_version != definition.version:
        return ConfigRefusal(R.PLAYBOOK_CONFIG_VERSION_MISMATCH, f"{definition.id}.playbookVersion")
    values = entry.json_values()
    found = check_values(definition.configuration, values)
    if found is not None:
        return found
    return PlaybookConfigInForce(
        response_version=response.version,
        response_sha256=response.sha256,
        config_sha256=entry.sha256(),
        values=values,
    )
