"""Record datasets of the Silver and Gold layers as data (ADR 0021 section 1, NB-001).

A **record dataset** is a named set of typed records a notebook emits: its record model
(a :class:`~vibesoar_contracts.base.ContractModel`), the classification of every field, the
entity kinds it references and the fields that make a record's key. Silver datasets
(``vibesoar_contracts.silver``) and the Gold datasets of a capability's data contract
(``vibesoar_contracts.capability_data``) are both :class:`RecordDataset`.

The stores (NB-013) validate every record strictly against its model before the write,
upsert by the key, and store it with the dataset's ceiling (:meth:`RecordDataset.ceiling`),
never lower. The capability page shows a dataset as :class:`DatasetSchema`: field names,
type labels and classifications, never a value.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Annotated, Final

from pydantic import Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Classification, EntityKind
from vibesoar_contracts.ids import FieldName

DatasetName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,63}$")]
"""A dataset's name inside its capability or layer, for example ``alerts``."""

NeedToKnow = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
"""A need-to-know topic (``vibesoar_policy.need_to_know``), for example ``hr``."""

TypeLabel = Annotated[
    str, StringConstraints(max_length=120, pattern=r"^[A-Za-z0-9_ .|?\[\]<>=-]+$")
]
"""A field's type as the capability page shows it, for example ``entity id[]`` or
``str <= 300``. Derived from the record model, never authored."""

CLASSIFICATION_RANK: Final[Mapping[Classification, int]] = {
    Classification.INTERNAL: 0,
    Classification.CONFIDENTIAL: 1,
    Classification.CID: 2,
}
"""Order of the classifications: ``internal`` < ``confidential`` < ``cid``."""
MAX_FIELDS: Final = 64


class RecordLayer(StrEnum):
    """The layer a record dataset belongs to (``FlowLayer`` without Bronze: Bronze holds
    sealed items, not records)."""

    SILVER = "silver"
    GOLD = "gold"


class FieldClassification(ContractModel):
    """The classification of one field of a record. ``needToKnow`` names a topic a reader
    also needs (HR data in UEBA: ``confidential`` and ``hr``, ADR 0017 C14)."""

    classification: Classification
    need_to_know: NeedToKnow | None = None


INTERNAL: Final = FieldClassification(classification=Classification.INTERNAL)
CONFIDENTIAL: Final = FieldClassification(classification=Classification.CONFIDENTIAL)
CID: Final = FieldClassification(classification=Classification.CID)
HR_RESTRICTED: Final = FieldClassification(
    classification=Classification.CONFIDENTIAL, need_to_know="hr"
)
"""The classification of the HR fields of UEBA (``vibesoar_worker.ueba.restricted``): employee
data, ``confidential``, readable only with the need-to-know topic ``hr``."""


def record_fields(model: type[ContractModel]) -> tuple[str, ...]:
    """The JSON (camelCase) names of ``model``'s fields, in declaration order."""
    return tuple(info.alias or name for name, info in model.model_fields.items())


def classified(
    model: type[ContractModel], **overrides: FieldClassification
) -> dict[str, FieldClassification]:
    """Every field of ``model`` ``internal``, except the camelCase names in ``overrides``."""
    names = record_fields(model)
    unknown = set(overrides) - set(names)
    if unknown:
        msg = "overrides of unknown fields: " + ", ".join(sorted(unknown))
        raise ValueError(msg)
    return {name: overrides.get(name, INTERNAL) for name in names}


@dataclass(frozen=True)
class RecordDataset:
    """One Silver or Gold dataset. Invalid declarations fail at import, so a contract with
    an unclassified field, an unknown key or an entity kind outside ``EntityKind`` never
    ships (the tests import every dataset)."""

    name: str
    layer: RecordLayer
    record: type[ContractModel]
    key: tuple[str, ...]
    """JSON field names that identify a record: the stores upsert by them (NB-013)."""
    classifications: Mapping[str, FieldClassification]
    """Every JSON field name of ``record``, and nothing else, with its classification."""
    entity_kinds: frozenset[str]
    """The kinds of the entity ids its records reference (``EntityKind`` values)."""
    description: str
    sources: tuple[str, ...] = field(default=())
    """Where today's code takes these fields from: module, class or query kind."""

    def __post_init__(self) -> None:
        problems = dataset_problems(self)
        if problems:
            msg = f"dataset {self.name}: " + "; ".join(problems)
            raise ValueError(msg)

    def ceiling(self) -> Classification:
        """The highest classification of any field: a stored record never has less."""
        return max(
            (c.classification for c in self.classifications.values()),
            key=CLASSIFICATION_RANK.__getitem__,
        )

    def schema(self) -> "DatasetSchema":
        """The dataset as the capability page shows it."""
        return dataset_schema(self)


def dataset_problems(dataset: RecordDataset) -> list[str]:
    """Why ``dataset`` is not a valid declaration (empty when it is)."""
    problems: list[str] = []
    names = record_fields(dataset.record)
    if not 1 <= len(names) <= MAX_FIELDS:
        problems.append(f"a record has 1 to {MAX_FIELDS} fields")
    unclassified = sorted(set(names) - set(dataset.classifications))
    if unclassified:
        problems.append("fields without a classification: " + ", ".join(unclassified))
    unknown = sorted(set(dataset.classifications) - set(names))
    if unknown:
        problems.append("classifications of unknown fields: " + ", ".join(unknown))
    if not dataset.key or any(k not in names for k in dataset.key):
        problems.append("the key names fields of the record")
    kinds = {k.value for k in EntityKind}
    outside = sorted(dataset.entity_kinds - kinds)
    if outside:
        problems.append("entity kinds outside EntityKind: " + ", ".join(outside))
    if not dataset.description.strip():
        problems.append("a dataset says what it holds")
    return problems


class DatasetField(ContractModel):
    """One field of a dataset's record model."""

    name: FieldName
    type: TypeLabel
    required: bool
    classification: FieldClassification


class DatasetSchema(ContractModel):
    """A Silver or Gold dataset as the capability page shows it (``getCapability``): field
    names, type labels and classifications from the code, never a value."""

    name: DatasetName
    layer: RecordLayer
    description: str = Field(min_length=1, max_length=500)
    fields: list[DatasetField] = Field(min_length=1, max_length=MAX_FIELDS)
    key: list[FieldName] = Field(min_length=1, max_length=8)
    entity_kinds: list[EntityKind] = Field(default_factory=list, max_length=len(EntityKind))
    ceiling: Classification
    freshness_target_seconds: int | None = Field(
        default=None, ge=1, description="Gold only: the freshness target of the contract."
    )

    @model_validator(mode="after")
    def _consistent(self) -> "DatasetSchema":
        names = [f.name for f in self.fields]
        if len(set(names)) != len(names):
            msg = "field names are unique"
            raise ValueError(msg)
        if any(k not in names for k in self.key):
            msg = "the key names fields of the record"
            raise ValueError(msg)
        if len(set(self.entity_kinds)) != len(self.entity_kinds):
            msg = "entity kinds are unique"
            raise ValueError(msg)
        highest = max(
            (f.classification.classification for f in self.fields),
            key=CLASSIFICATION_RANK.__getitem__,
        )
        if highest is not self.ceiling:
            msg = "the ceiling is the highest classification of a field"
            raise ValueError(msg)
        if (self.layer is RecordLayer.GOLD) != (self.freshness_target_seconds is not None):
            msg = "a Gold dataset, and only a Gold dataset, has a freshness target"
            raise ValueError(msg)
        return self


_SCALARS: Final = {
    "string": "str",
    "integer": "int",
    "number": "number",
    "boolean": "bool",
    "object": "object",
}
_FORMATS: Final = {"date-time": "datetime", "date": "date"}


def _label(schema: Mapping[str, object]) -> str:
    """A short type label from a JSON schema node (pydantic's output)."""
    ref = schema.get("$ref")
    if isinstance(ref, str):
        return ref.rsplit("/", 1)[-1]
    any_of = schema.get("anyOf")
    if isinstance(any_of, list):
        variants = [v for v in any_of if isinstance(v, dict) and v.get("type") != "null"]
        nullable = len(variants) != len(any_of)
        inner = " | ".join(_label(v) for v in variants) or "null"
        return f"{inner}?" if nullable else inner
    kind = schema.get("type")
    if kind == "array":
        items = schema.get("items")
        return f"{_label(items) if isinstance(items, dict) else 'any'}[]"
    fmt = schema.get("format")
    if isinstance(fmt, str) and fmt in _FORMATS:
        return _FORMATS[fmt]
    pattern = schema.get("pattern")
    if kind == "string" and isinstance(pattern, str) and pattern.startswith("^[a-z_]+:"):
        return "entity id"
    if isinstance(kind, str) and kind in _SCALARS:
        label = _SCALARS[kind]
        maximum = schema.get("maxLength", schema.get("maximum"))
        return f"{label} <= {maximum}" if isinstance(maximum, int) else label
    return "any"


def _type_labels(model: type[ContractModel]) -> dict[str, str]:
    schema = model.model_json_schema(by_alias=True)
    properties = schema.get("properties")
    labels: dict[str, str] = {}
    if isinstance(properties, dict):
        for name, node in properties.items():
            labels[str(name)] = _label(node) if isinstance(node, dict) else "any"
    return labels


def dataset_schema(dataset: RecordDataset, freshness_seconds: int | None = None) -> DatasetSchema:
    """``dataset`` as :class:`DatasetSchema`."""
    labels = _type_labels(dataset.record)
    required = {
        info.alias or name
        for name, info in dataset.record.model_fields.items()
        if info.is_required()
    }
    return DatasetSchema(
        name=dataset.name,
        layer=dataset.layer,
        description=dataset.description,
        fields=[
            DatasetField(
                name=name,
                type=labels.get(name, "any"),
                required=name in required,
                classification=dataset.classifications[name],
            )
            for name in record_fields(dataset.record)
        ],
        key=list(dataset.key),
        entity_kinds=sorted(EntityKind(k) for k in dataset.entity_kinds),
        ceiling=dataset.ceiling(),
        freshness_target_seconds=freshness_seconds,
    )
