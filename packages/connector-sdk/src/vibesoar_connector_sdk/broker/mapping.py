"""The mapping engine: one product record to one SDK model (ADR 0018 CG8).

A mapping is JSON pointers (RFC 6901), constants and ``{ from, drop }`` subtrees; nothing
is evaluated. The result is validated as the SDK model (``ConnectorEvent``,
``InventoryItem``). A record that cannot be mapped or does not validate fails the call
with ``record_invalid`` and the **field name**, never the value: the same visible failure
as today's remote client (``wire.decode_event``), so a wrong mapping cannot drop events
silently. Per-item rejection with counts stays the runner's (``ConnectorRunner``).
"""

import copy
from typing import Final

from pydantic import BaseModel, ValidationError

from vibesoar_connector_sdk.models import ConnectorEvent, InventoryItem
from vibesoar_connector_sdk.plan import (
    ConstMapping,
    FromMapping,
    JsonPointer,
    PointerMapping,
    RecordMapping,
    RecordTarget,
)
from vibesoar_contracts.base import JsonValue

TARGET_MODELS: Final[dict[RecordTarget, type[ConnectorEvent] | type[InventoryItem]]] = {
    RecordTarget.EVENT: ConnectorEvent,
    RecordTarget.INVENTORY_ITEM: InventoryItem,
}


class RecordMappingError(Exception):
    """A record could not be mapped. Carries the JSON field name only."""

    def __init__(self, field: str) -> None:
        super().__init__(field)
        self.field = field


class _Missing:
    pass


MISSING: Final = _Missing()


def _tokens(pointer: JsonPointer) -> list[str]:
    return [t.replace("~1", "/").replace("~0", "~") for t in pointer.split("/")[1:]]


def get_pointer(document: JsonValue, pointer: JsonPointer) -> JsonValue | _Missing:
    """RFC 6901: ``""`` is the whole document; array members by index without a leading
    zero."""
    value = document
    for token in _tokens(pointer):
        if isinstance(value, dict):
            if token not in value:
                return MISSING
            value = value[token]
        elif isinstance(value, list):
            if not token.isdigit() or (len(token) > 1 and token.startswith("0")):
                return MISSING
            index = int(token)
            if index >= len(value):
                return MISSING
            value = value[index]
        else:
            return MISSING
    return value


def _remove(document: JsonValue, pointer: JsonPointer) -> None:
    tokens = _tokens(pointer)
    if not tokens:
        return
    parent = get_pointer(document, "".join(f"/{t}" for t in _escape(tokens[:-1])))
    if isinstance(parent, dict):
        parent.pop(tokens[-1], None)


def _escape(tokens: list[str]) -> list[str]:
    return [t.replace("~", "~0").replace("/", "~1") for t in tokens]


def field_value(
    mapping: PointerMapping | ConstMapping | FromMapping, record: JsonValue
) -> JsonValue | _Missing:
    if isinstance(mapping, ConstMapping):
        return copy.deepcopy(mapping.value)
    found = get_pointer(record, mapping.pointer)
    if isinstance(found, _Missing) or isinstance(mapping, PointerMapping):
        return found
    subtree = copy.deepcopy(found)
    for pointer_in_subtree in mapping.drop:
        _remove(subtree, pointer_in_subtree)
    return subtree


def map_fields(mapping: RecordMapping, record: JsonValue) -> dict[str, JsonValue]:
    """The record's fields by JSON name. A missing pointer is ``RecordMappingError``."""
    fields: dict[str, JsonValue] = {}
    for name, field_mapping in mapping.fields.items():
        value = field_value(field_mapping, record)
        if isinstance(value, _Missing):
            raise RecordMappingError(name)
        fields[name] = value
    return fields


def _first_field(error: ValidationError) -> str:
    for item in error.errors(include_input=False, include_url=False):
        if item["loc"]:
            return str(item["loc"][0])
    return "<record>"


def validate_as[M: BaseModel](model: type[M], fields: dict[str, JsonValue]) -> M:
    try:
        return model.model_validate(fields)
    except ValidationError as error:
        raise RecordMappingError(_first_field(error)) from None


def map_event(mapping: RecordMapping, record: JsonValue) -> ConnectorEvent:
    if mapping.target is not RecordTarget.EVENT:
        raise RecordMappingError("<target>")
    return validate_as(ConnectorEvent, map_fields(mapping, record))


def map_inventory_item(mapping: RecordMapping, record: JsonValue) -> InventoryItem:
    if mapping.target is not RecordTarget.INVENTORY_ITEM:
        raise RecordMappingError("<target>")
    return validate_as(InventoryItem, map_fields(mapping, record))


__all__ = [
    "MISSING",
    "TARGET_MODELS",
    "RecordMappingError",
    "field_value",
    "get_pointer",
    "map_event",
    "map_fields",
    "map_inventory_item",
    "validate_as",
]
