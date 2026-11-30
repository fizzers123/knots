"""What a playbook may be configured with, and the configuration a run uses (FT-031).

ADR 0025 S6: the playbook declares its configuration next to its steps, as a **closed
subset of JSON Schema** (draft 2020-12), so the schema is reviewed with the playbook. The
values are versioned content (the ``response`` domain, ADR 0017 CF-055); code keeps the
ceilings::

    code ceilings  ⊇  the playbook's declared bounds  ⊇  the configured values

The subset (anything else is refused when the playbook is loaded, nothing in it runs):

- the root is ``type: object`` with ``additionalProperties: false``, ``required`` and
  ``properties``;
- a property is ``type`` ``string``, ``integer``, ``boolean`` or ``array`` (an ``enum``
  alone names its type by its values), with ``enum``, ``minimum`` and ``maximum``
  (integers), ``maxItems`` and ``items`` (arrays of one scalar type), and
  ``format: entity-id`` (strings);
- no ``$ref``, no ``pattern``, no remote schema. The values are checked by a small
  validator in code (``vibesoar_worker.playbooks.configuration``), never by a general
  JSON Schema engine (NFR-10).

Three names have a meaning in code, so a key that touches a limit is never a free
parameter:

- ``<name>Limit``: an integer with a ``minimum`` of at least 1 and a ``maximum``; used as a
  step's ``blastRadius`` (``{{ config.<name>Limit }}``), the step's limit is the smallest
  of the catalog's, the action kind's ceiling and the configured value;
- ``approvalFromRisk``: a risk class; a human gate before every action step at or above it,
  on top of the ``approvals.yaml`` steps, never instead of them;
- ``excludedServiceTiers``: service tiers; targets that are hosts of those inventory tiers
  are refused.
"""

from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import Field, StrictBool, StrictInt, StrictStr, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.ids import FieldName
from vibesoar_contracts.inventory import ServiceCriticality

MAX_PROPERTIES = 50
MAX_ENUM = 50
MAX_ARRAY_ITEMS = 100
LIMIT_SUFFIX = "Limit"
APPROVAL_FROM_RISK = "approvalFromRisk"
EXCLUDED_SERVICE_TIERS = "excludedServiceTiers"
ENTITY_ID_FORMAT = "entity-id"

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]

ConfigScalar = StrictBool | StrictInt | Annotated[StrictStr, StringConstraints(max_length=200)]
"""A value of an ``enum``: a string, an integer or a boolean; never coerced."""


class ConfigValueType(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    BOOLEAN = "boolean"
    ARRAY = "array"


class ConfigScalarType(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    BOOLEAN = "boolean"


class PlaybookRefusalReason(StrEnum):
    """Why a playbook run does not start (no step starts), or a playbook is not loaded."""

    PLAYBOOK_CONFIG_MISSING = "playbook_config_missing"
    """No values for this playbook in the ``response`` version in force."""
    PLAYBOOK_CONFIG_INVALID = "playbook_config_invalid"
    """The values fail the playbook's schema (the schema path is named, never the value)."""
    PLAYBOOK_CONFIG_OUTSIDE_BOUNDS = "playbook_config_outside_bounds"
    """A value outside the playbook's bounds (``enum``, ``minimum``, ``maximum``,
    ``maxItems``) or a code ceiling."""
    PLAYBOOK_CONFIG_VERSION_MISMATCH = "playbook_config_version_mismatch"
    """The values were written for another version of the playbook."""
    RESPONSE_CONFIG_UNAVAILABLE = "response_config_unavailable"
    """The ``response`` domain has an activation but no loadable version (fail closed)."""
    PLAYBOOK_BOUNDS_ABOVE_CEILING = "playbook_bounds_above_ceiling"
    """The playbook declares a bound above a ceiling in code (refused at load)."""


def _type_of(value: bool | int | str) -> ConfigScalarType:
    if isinstance(value, bool):
        return ConfigScalarType.BOOLEAN
    if isinstance(value, int):
        return ConfigScalarType.INTEGER
    return ConfigScalarType.STRING


def _enum_type(values: list[bool | int | str] | None) -> ConfigScalarType | None:
    if not values:
        return None
    types = {_type_of(v) for v in values}
    if len(types) != 1:
        msg = "the values of an enum have one type"
        raise ValueError(msg)
    if len(set(values)) != len(values):
        msg = "the values of an enum are unique"
        raise ValueError(msg)
    return types.pop()


class _Scalar(ContractModel):
    enum: list[ConfigScalar] | None = Field(default=None, min_length=1, max_length=MAX_ENUM)
    minimum: StrictInt | None = None
    maximum: StrictInt | None = None
    format: Literal["entity-id"] | None = None

    def _check_scalar(self, declared: ConfigScalarType | None) -> ConfigScalarType:
        found = _enum_type(self.enum)
        kind = declared or found
        if kind is None:
            msg = "a property names its type, or an enum that names it"
            raise ValueError(msg)
        if found is not None and found is not kind:
            msg = "the values of the enum are of the property's type"
            raise ValueError(msg)
        bounded = self.minimum is not None or self.maximum is not None
        if bounded and kind is not ConfigScalarType.INTEGER:
            msg = "minimum and maximum bound integers only"
            raise ValueError(msg)
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            msg = "minimum is at most maximum"
            raise ValueError(msg)
        if self.format is not None and kind is not ConfigScalarType.STRING:
            msg = "format entity-id is for strings"
            raise ValueError(msg)
        return kind

    def scalar_type(self) -> ConfigScalarType:
        """The type of the values (declared, or named by the enum)."""
        return self._check_scalar(None)


class ConfigItems(_Scalar):
    """The items of an array property: one scalar type."""

    type: ConfigScalarType | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        self._check_scalar(self.type)
        return self

    def scalar_type(self) -> ConfigScalarType:
        return self._check_scalar(self.type)


class ConfigProperty(_Scalar):
    """One configurable value of a playbook."""

    type: ConfigValueType | None = None
    max_items: StrictInt | None = Field(default=None, ge=1, le=MAX_ARRAY_ITEMS)
    items: ConfigItems | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.type is ConfigValueType.ARRAY:
            if self.items is None:
                msg = "an array names its items"
                raise ValueError(msg)
            if self.enum or self.minimum is not None or self.maximum is not None or self.format:
                msg = "an array bounds its items, not itself"
                raise ValueError(msg)
            return self
        if self.items is not None or self.max_items is not None:
            msg = "items and maxItems are for arrays"
            raise ValueError(msg)
        self._check_scalar(None if self.type is None else ConfigScalarType(self.type.value))
        return self

    @property
    def is_array(self) -> bool:
        return self.type is ConfigValueType.ARRAY

    def scalar_type(self) -> ConfigScalarType:
        """The type of the value, or of each item of an array."""
        if self.items is not None:
            return self.items.scalar_type()
        return self._check_scalar(None if self.type is None else ConfigScalarType(self.type.value))


class ConfigSchema(ContractModel):
    """The root of a playbook's configuration schema: a closed object."""

    type: Literal["object"]
    additional_properties: Literal[False]
    required: list[FieldName] = Field(default_factory=list, max_length=MAX_PROPERTIES)
    properties: dict[FieldName, ConfigProperty] = Field(
        default_factory=dict, max_length=MAX_PROPERTIES
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if len(set(self.required)) != len(self.required):
            msg = "required names a property once"
            raise ValueError(msg)
        unknown = sorted(set(self.required) - set(self.properties))
        if unknown:
            msg = f"required names undeclared properties: {', '.join(unknown)}"
            raise ValueError(msg)
        for name, prop in self.properties.items():
            _check_meaning(name, prop)
        return self


def _check_meaning(name: str, prop: ConfigProperty) -> None:
    """The names with a meaning in code have the shape that meaning needs."""
    kind = prop.scalar_type()
    if name.endswith(LIMIT_SUFFIX):
        if prop.is_array or kind is not ConfigScalarType.INTEGER or prop.enum:
            msg = f"{name} is a limit: an integer with a minimum and a maximum"
            raise ValueError(msg)
        if prop.minimum is None or prop.minimum < 1 or prop.maximum is None:
            msg = f"{name} is a limit: minimum at least 1, and a maximum"
            raise ValueError(msg)
    elif name == APPROVAL_FROM_RISK:
        risks = {r.value for r in RiskClass}
        if prop.is_array or not prop.enum or not {str(v) for v in prop.enum} <= risks:
            msg = f"{name} is a risk class: an enum of risk classes"
            raise ValueError(msg)
    elif name == EXCLUDED_SERVICE_TIERS:
        tiers = {t.value for t in ServiceCriticality}
        items = prop.items
        if not prop.is_array or items is None or not items.enum:
            msg = f"{name} is a list of service tiers: an array of an enum of tiers"
            raise ValueError(msg)
        if not {str(v) for v in items.enum} <= tiers or prop.max_items is None:
            msg = f"{name} is a list of service tiers, with maxItems"
            raise ValueError(msg)


class PlaybookConfiguration(ContractModel):
    """``configuration`` of a playbook: its schema (``schema`` in the file)."""

    json_schema: ConfigSchema = Field(alias="schema")

    def names(self) -> set[str]:
        return set(self.json_schema.properties)


class PlaybookConfigInForce(ContractModel):
    """The configuration a preview shows and a run keeps: the ``response`` version, its
    hash, and this playbook's values."""

    response_version: int | None = Field(
        ge=1,
        description="The PROD version of the response domain; null before its first "
        "activation, when the shipped baseline (version 1) decides.",
    )
    response_sha256: Sha256Hex = Field(description="The compiled hash of that version.")
    config_sha256: Sha256Hex = Field(
        description="SHA-256 of this playbook's values (canonical JSON of playbookId, "
        "playbookVersion and values)."
    )
    values: dict[str, JsonValue] = Field(default_factory=dict)
