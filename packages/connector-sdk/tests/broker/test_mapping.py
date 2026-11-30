"""The mapping engine (CG8): JSON pointers, constants, subtrees; a record that does not
map fails with its field name, never its value."""

from datetime import UTC, datetime

import pytest

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connector_sdk.broker.mapping import (
    MISSING,
    RecordMappingError,
    get_pointer,
    map_event,
    map_inventory_item,
)
from vibesoar_connector_sdk.plan import ConstMapping, FromMapping, RecordMapping, RecordTarget
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import EntityKind

from .conftest import ENTITY_FIELDS, ENTITY_KEY, EVENT_RECORD, PAYLOAD_VALUE, pointer

AT = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)


def annotated() -> dict[str, JsonValue]:
    return {
        "title": PAYLOAD_VALUE,
        "nested": {"a/b": [1, {"c~d": True}]},
        "@knots.event": {
            "id": "e-1",
            "kind": "alert",
            "occurredAt": AT.isoformat(),
            "entityIds": [f"device:{ENTITY_KEY}"],
        },
    }


def test_json_pointers() -> None:
    record = annotated()
    assert get_pointer(record, "") == record
    assert get_pointer(record, "/nested/a~1b/1/c~0d") is True
    assert get_pointer(record, "/nested/a~1b/0") == 1
    assert get_pointer(record, "/nested/a~1b/01") is MISSING
    assert get_pointer(record, "/nested/a~1b/5") is MISSING
    assert get_pointer(record, "/title/x") is MISSING


def test_an_event_maps_like_todays_decoder() -> None:
    event = map_event(EVENT_RECORD, annotated())
    assert event == ConnectorEvent(
        id="e-1",
        kind="alert",
        occurred_at=AT,
        entity_ids=[f"device:{ENTITY_KEY}"],
        payload={"title": PAYLOAD_VALUE, "nested": {"a/b": [1, {"c~d": True}]}},
    )


def test_constants_and_native_records() -> None:
    native = RecordMapping(
        target=RecordTarget.EVENT,
        fields={
            "id": pointer("/id"),
            "kind": ConstMapping(value="alert"),
            "occurredAt": pointer("/createdDateTime"),
            "entityIds": ConstMapping(value=[]),
            "payload": FromMapping(pointer=""),
        },
    )
    record: dict[str, JsonValue] = {"id": "g-1", "createdDateTime": AT.isoformat(), "x": 1}
    event = map_event(native, record)
    assert (event.id, event.kind, event.entity_ids, event.payload) == ("g-1", "alert", [], record)


def test_inventory_items_map() -> None:
    mapping = RecordMapping(target=RecordTarget.INVENTORY_ITEM, fields=ENTITY_FIELDS)
    record: dict[str, JsonValue] = {
        "os": "Windows 11",
        "@knots.entity": {
            "entityId": f"device:{ENTITY_KEY}",
            "kind": "device",
            "displayName": "LAPTOP",
        },
    }
    item = map_inventory_item(mapping, record)
    assert item.kind is EntityKind.DEVICE
    assert item.attributes == {"os": "Windows 11"}


@pytest.mark.parametrize(
    ("record", "field"),
    [
        ({"no": "annotation"}, "id"),
        ({"@knots.event": {"id": "x"}}, "kind"),
        (
            {"@knots.event": {"id": "x", "kind": "a", "occurredAt": "not a time", "entityIds": []}},
            "occurredAt",
        ),
        (
            {
                "@knots.event": {
                    "id": "x",
                    "kind": "a",
                    "occurredAt": "2026-10-28T09:00:00",
                    "entityIds": [],
                }
            },
            "occurredAt",
        ),
    ],
)
def test_a_record_that_does_not_map_names_its_field_only(
    record: dict[str, JsonValue], field: str
) -> None:
    with pytest.raises(RecordMappingError) as caught:
        map_event(EVENT_RECORD, record)
    assert caught.value.field == field
    assert "not a time" not in str(caught.value)
