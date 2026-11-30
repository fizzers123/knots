"""What a Silver or Gold dataset reference names, and how one record of it is validated,
keyed and classified before the stores write it (NB-013).

A reference is what a notebook declares (``vibesoar_contracts.notebooks.DatasetRef``):
``silver.<dataset>`` (``vibesoar_contracts.silver``) or ``gold.<capability>.<dataset>``
(``vibesoar_contracts.capability_data``). ``bronze.<source>`` is not a record dataset: the
broker serves sealed items, never these stores.

A record is validated **strictly** against its dataset's model before anything is written:
JSON (camelCase) field names only, no unknown field, no coercion beyond JSON's own
(``model_validate_json(strict=True, by_name=False)``). The stored document is the
validated model's JSON, so a stored record always has the contract's shape. Its
classification is the dataset's ceiling (``RecordDataset.ceiling``), never lower; its
need-to-know topic is the topic of a classified field the record actually carries (the HR
fields of ``ueba.user_activity``).

Every refusal names the dataset, a code and field names, never a value (LG13).
"""

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from pydantic import JsonValue, ValidationError

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.datasets import RecordDataset, RecordLayer, record_fields
from vibesoar_contracts.enums import Capability, Classification
from vibesoar_contracts.silver import GENERIC_DATASETS, SILVER_DATASETS, SOURCE_DATASETS
from vibesoar_layers.bronze import canonical

MAX_RECORD_BYTES: Final = 64 * 1024
"""``ck_*_records_record_bounded`` (migration 0027): the record as ``jsonb::text``."""
MAX_KEY_CHARS: Final = 500
"""``ck_*_records_record_key_length``."""
SOURCE_FIELD: Final = "sourceId"
RECORD_LEVEL: Final = "(record)"
"""The field name a refusal shows for a rule over the whole record (a model validator)."""


class RecordRefusal(StrEnum):
    """Why a store refused a write or a read. The first three are
    ``vibesoar_contracts.notebooks.NotebookRefusal`` codes; the others are the stores' own."""

    INPUT_UNDECLARED = "input_undeclared"
    """A read of a dataset outside the caller's declared inputs, or outside what its
    capability may read (its home sources and its contract's Silver inputs)."""
    OUTPUT_UNDECLARED = "output_undeclared"
    """A write to a dataset the notebook did not declare as an output."""
    GOLD_OUTPUT_OUTSIDE_CONTRACT = "gold_output_outside_contract"
    """A Gold output that is not a dataset of the writer's capability's contract."""
    DATASET_UNKNOWN = "dataset_unknown"
    """No Silver or Gold dataset of that name (a Bronze reference included)."""
    DATASET_NOT_OF_SOURCE = "dataset_not_of_source"
    """A Silver dataset another source's notebook emits (``SOURCE_DATASETS``)."""
    RECORD_INVALID = "record_invalid"
    """The record fails its model: a missing, unknown, mistyped or out-of-range field."""
    RECORD_TOO_LARGE = "record_too_large"
    KEY_TOO_LONG = "key_too_long"
    SOURCE_MISMATCH = "source_mismatch"
    """A Silver record whose ``sourceId`` is not the writing notebook's source."""
    TOPIC_CONFLICT = "topic_conflict"
    """A record that carries fields of two need-to-know topics (one column holds one)."""
    OBSERVED_IN_FUTURE = "observed_in_future"
    RECORD_INTEGRITY = "record_integrity"
    """A stored record whose hash or model no longer matches (read side)."""


class DatasetRefusedError(Exception):
    """A refused write or read: the dataset reference, the code and field names only."""

    def __init__(
        self,
        code: RecordRefusal,
        dataset: str,
        *,
        fields: Sequence[str] = (),
        unknown_fields: int = 0,
    ) -> None:
        self.code = code
        self.dataset = dataset
        self.fields = tuple(fields)
        self.unknown_fields = unknown_fields
        detail = ""
        if self.fields:
            detail += " (fields: " + ", ".join(self.fields) + ")"
        if unknown_fields:
            detail += f" ({unknown_fields} unknown field(s))"
        super().__init__(f"{dataset}: {code.value}{detail}")


@dataclass(frozen=True)
class DatasetTarget:
    """A resolved reference: the dataset, its layer and, for Gold, its capability."""

    ref: str
    dataset: RecordDataset
    capability: Capability | None
    """Gold only."""

    @property
    def layer(self) -> RecordLayer:
        return self.dataset.layer

    @property
    def name(self) -> str:
        return self.dataset.name


def resolve(ref: str) -> DatasetTarget:
    """The dataset ``ref`` names; ``dataset_unknown`` for anything else (Bronze included)."""
    parts = ref.split(".")
    if len(parts) == 2 and parts[0] == "silver" and parts[1] in SILVER_DATASETS:
        return DatasetTarget(ref=ref, dataset=SILVER_DATASETS[parts[1]], capability=None)
    if len(parts) == 3 and parts[0] == "gold":
        capability = next((c for c in CAPABILITY_CONTRACTS if c.value == parts[1]), None)
        if capability is not None:
            for dataset in CAPABILITY_CONTRACTS[capability].datasets:
                if dataset.name == parts[2]:
                    return DatasetTarget(ref=ref, dataset=dataset, capability=capability)
    raise DatasetRefusedError(RecordRefusal.DATASET_UNKNOWN, _shown(ref))


def _shown(ref: str) -> str:
    """A reference as an error may show it: a declared name, cut to the pattern's length."""
    return ref[:140] if all(c.isalnum() or c in "._-" for c in ref) else "(invalid reference)"


def source_datasets(source: str) -> frozenset[str]:
    """The Silver datasets a source's notebook emits: the generic ones and its own."""
    own = SOURCE_DATASETS.get(source, ())
    return frozenset(d.name for d in (*GENERIC_DATASETS, *own))


@dataclass(frozen=True)
class ValidRecord:
    """A record that passed its model: the typed value and what the store writes."""

    record: ContractModel
    document: dict[str, JsonValue]
    """The validated model as JSON (camelCase), the stored ``record``."""
    canonical: str
    """``document`` as canonical JSON (sorted keys, no whitespace): what is hashed."""
    sha256: str
    classification: Classification
    need_to_know: str | None


def validate(dataset: RecordDataset, ref: str, record: Mapping[str, JsonValue]) -> ValidRecord:
    """``record`` validated strictly against ``dataset``'s model, or ``DatasetRefusedError``.
    Pydantic ignores a Python field name instead of refusing it, so ``unknown_keys`` refuses
    it here."""
    try:
        raw = json.dumps(dict(record), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError):
        raise DatasetRefusedError(RecordRefusal.RECORD_INVALID, ref) from None
    try:
        model = dataset.record.model_validate_json(raw, strict=True, by_alias=True, by_name=False)
    except ValidationError as error:
        fields, unknown = refused_fields(error, dataset.record)
        raise DatasetRefusedError(
            RecordRefusal.RECORD_INVALID, ref, fields=fields, unknown_fields=unknown
        ) from None
    document: dict[str, JsonValue] = model.model_dump(mode="json", by_alias=True)
    unknown = unknown_keys(record, document)
    if unknown:
        raise DatasetRefusedError(RecordRefusal.RECORD_INVALID, ref, unknown_fields=unknown)
    if jsonb_text_bytes(document) > MAX_RECORD_BYTES:
        raise DatasetRefusedError(RecordRefusal.RECORD_TOO_LARGE, ref)
    topics = sorted(
        {
            c.need_to_know
            for name, c in dataset.classifications.items()
            if c.need_to_know is not None and document.get(name) is not None
        }
    )
    if len(topics) > 1:
        raise DatasetRefusedError(RecordRefusal.TOPIC_CONFLICT, ref)
    text = canonical(document).decode("utf-8")
    return ValidRecord(
        record=model,
        document=document,
        canonical=text,
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        classification=dataset.ceiling(),
        need_to_know=topics[0] if topics else None,
    )


def refused_fields(error: ValidationError, model: type[ContractModel]) -> tuple[list[str], int]:
    """The model's field names a validation error is about, and how many unknown fields it
    found. Never a value, never an unknown field's name (input-controlled)."""
    known = set(record_fields(model))
    named: set[str] = set()
    unknown = 0
    for detail in error.errors(include_url=False, include_context=False, include_input=False):
        location = detail["loc"]
        head = location[0] if location else None
        if detail["type"] == "extra_forbidden" and len(location) == 1:
            unknown += 1
        elif isinstance(head, str) and head in known:
            named.add(head)
        else:
            named.add(RECORD_LEVEL)
    return sorted(named), unknown


def unknown_keys(given: JsonValue | Mapping[str, JsonValue], stored: JsonValue) -> int:
    """How many keys of ``given`` (at any depth) the validated document does not have. The
    document holds every field of the model under its JSON name, and free JSON objects
    (``attributes``, ``payload``) as given, so any other key was not a field."""
    if isinstance(given, Mapping) and isinstance(stored, dict):
        return sum(
            unknown_keys(value, stored[key]) if key in stored else 1 for key, value in given.items()
        )
    if isinstance(given, list) and isinstance(stored, list) and len(given) == len(stored):
        return sum(unknown_keys(g, s) for g, s in zip(given, stored, strict=True))
    return 0


def jsonb_text_bytes(document: Mapping[str, JsonValue]) -> int:
    """The size of ``document`` as PostgreSQL prints a ``jsonb`` (``", "`` and ``": "``
    separators), which is what the column's bound measures."""
    return len(json.dumps(document, ensure_ascii=False, separators=(", ", ": ")).encode("utf-8"))


def key_values(dataset: RecordDataset, document: Mapping[str, JsonValue]) -> list[JsonValue]:
    return [document.get(name) for name in dataset.key]


def record_key(values: Sequence[JsonValue], source: str | None) -> str:
    """The stored key: the key fields' values as a canonical JSON array. A Silver key starts
    with the source (``silver_records`` is unique by dataset and key only, and the generic
    datasets' keys name no source), and leaves out ``sourceId``, which is that source."""
    head: list[JsonValue] = [] if source is None else [source]
    return json.dumps([*head, *values], ensure_ascii=False, separators=(",", ":"))


def silver_key(dataset: RecordDataset, document: Mapping[str, JsonValue], source: str) -> str:
    values = [document.get(name) for name in dataset.key if name != SOURCE_FIELD]
    return record_key(values, source)


def source_prefix(source: str) -> tuple[str, str]:
    """The stored keys of one source's Silver records: exactly ``[source]`` or starting with
    ``[source,``."""
    exact = record_key([], source)
    return exact, exact[:-1] + ","
