"""The test of `bronze-fortigate.ipynb` (NB-020): an `events` tick sends `log_traffic` once
from the caller's cursor, an `inventory` tick sends `cmdb_firewall_policy` once, and the
items are the broker's sealed items with the declared record mapping. The answers come from
the synthetic page `EVENTS` and the synthetic page `INVENTORY`: synthetic data only."""

from pathlib import Path
from typing import Final

from knots import JsonObject, thaw
from knots.testing import BronzeReplay, TickResult

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "bronze-fortigate.ipynb"
SINCE: Final = "2026-10-28T07:00:00+00:00"
EVENTS: Final[JsonObject] = {
    "results": [
        {
            "title": "Synthetic NB-020 item",
            "@knots.event": {
                "id": "fortigate-nb020-0001",
                "kind": "alert",
                "occurredAt": "2026-10-28T07:42:00Z",
                "entityIds": ["device:laptop-zh-0412"],
            },
        }
    ]
}
INVENTORY: Final[JsonObject] = {
    "results": [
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
        .answer("log_traffic", EVENTS)
        .tick(operation="events", since=SINCE)
    )
    assert [(call.name, dict(call.params)) for call in done.calls] == [
        ("log_traffic", {"since": SINCE})
    ]
    assert record_field(done, "id") == ["fortigate-nb020-0001"]
    assert {item.request for item in done.items} == {"log_traffic"}
    assert done.advanced is None


def test_an_inventory_tick_sends_its_read_once() -> None:
    replay = BronzeReplay.load(NOTEBOOK).answer("cmdb_firewall_policy", INVENTORY)
    done = replay.tick(operation="inventory")
    calls = [(call.name, dict(call.params)) for call in done.calls]
    assert calls == [("cmdb_firewall_policy", {})]
    assert record_field(done, "entityId") == ["device:laptop-zh-0412"]
    assert record_field(done, "kind") == ["device"]
    assert done.advanced is None
