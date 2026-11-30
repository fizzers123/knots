"""The test of `bronze-servicenow-cmdb.ipynb` (NB-020): an `events` tick sends
`table_sys_audit` once from the caller's cursor, an `inventory` tick sends `table_cmdb_ci`
once, and the items are the broker's sealed items with the declared record mapping. The
answers come from the synthetic page `EVENTS` and the synthetic page `INVENTORY`: synthetic
data only."""

from pathlib import Path
from typing import Final

from knots import JsonObject, thaw
from knots.testing import BronzeReplay, TickResult

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "bronze-servicenow-cmdb.ipynb"
SINCE: Final = "2026-10-28T07:00:00+00:00"
EVENTS: Final[JsonObject] = {
    "result": [
        {
            "title": "Synthetic NB-020 item",
            "@knots.event": {
                "id": "servicenow-cmdb-nb020-0001",
                "kind": "alert",
                "occurredAt": "2026-10-28T07:42:00Z",
                "entityIds": ["device:laptop-zh-0412"],
            },
        }
    ]
}
INVENTORY: Final[JsonObject] = {
    "result": [
        {
            "title": "Synthetic NB-020 item",
            "@knots.entity": {
                "entityId": "device:laptop-zh-0412",
                "kind": "device",
                "displayName": "LAPTOP-ZH-0412",
            },
        }
    ]
}


def record_field(done: TickResult, name: str) -> list[object]:
    """One field of every sealed item's record (the declared mapping's result)."""
    found: list[object] = []
    for item in done.items:
        record = thaw(item.record)
        assert isinstance(record, dict)
        found.append(record[name])
    return found


def test_an_events_tick_sends_its_read_once_from_the_cursor() -> None:
    done = (
        BronzeReplay.load(NOTEBOOK)
        .answer("table_sys_audit", EVENTS)
        .tick(operation="events", since=SINCE)
    )
    assert [(call.name, dict(call.params)) for call in done.calls] == [
        ("table_sys_audit", {"since": SINCE})
    ]
    assert record_field(done, "id") == ["servicenow-cmdb-nb020-0001"]
    assert {item.request for item in done.items} == {"table_sys_audit"}
    assert done.advanced is None


def test_an_inventory_tick_sends_its_read_once() -> None:
    replay = BronzeReplay.load(NOTEBOOK).answer("table_cmdb_ci", INVENTORY)
    done = replay.tick(operation="inventory")
    calls = [(call.name, dict(call.params)) for call in done.calls]
    assert calls == [("table_cmdb_ci", {})]
    assert record_field(done, "entityId") == ["device:laptop-zh-0412"]
    assert record_field(done, "kind") == ["device"]
    assert done.advanced is None
