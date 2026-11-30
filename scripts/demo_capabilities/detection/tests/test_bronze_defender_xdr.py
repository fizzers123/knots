"""The test of `bronze-defender-xdr.ipynb` version 2 (NB-051, K16): an `events` tick sends the
Graph read `alerts_v2` once from the caller's cursor, an `inventory` tick sends `inventory`
once, and the items are the broker's sealed items mapped from Graph's own fields (the
alert's `id` and `createdDateTime`, kind `alert`, no entity ids). The answers come from the
fixture `fixtures/defender-xdr/alerts_v2.json` (a Graph page without any KNOTS annotation)
and the synthetic page `INVENTORY`: synthetic data only."""

from pathlib import Path
from typing import Final

from knots import JsonObject, thaw
from knots.testing import BronzeReplay, TickResult

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "bronze-defender-xdr.ipynb"
SINCE: Final = "2026-10-28T07:00:00+00:00"
INVENTORY: Final[JsonObject] = {
    "value": [
        {
            "title": "Synthetic NB-051 item",
            "@knots.entity": {
                "entityId": "device:laptop-zh-0412",
                "kind": "device",
                "displayName": "LAPTOP-ZH-0412",
            },
        }
    ]
}
ALERTS: Final = ["da-fx-48213-credential-theft", "da-fx-48214-c2-connection"]


def record_field(done: TickResult, name: str) -> list[object]:
    """One field of every sealed item's record (the declared mapping's result)."""
    found: list[object] = []
    for item in done.items:
        record = thaw(item.record)
        assert isinstance(record, dict)
        found.append(record[name])
    return found


def test_an_events_tick_sends_the_graph_read_once_from_the_cursor() -> None:
    done = BronzeReplay.load(NOTEBOOK).tick(operation="events", since=SINCE)
    assert [(call.name, dict(call.params)) for call in done.calls] == [
        ("alerts_v2", {"since": SINCE})
    ]
    assert {item.request for item in done.items} == {"alerts_v2"}
    assert done.advanced is None


def test_each_alert_is_mapped_from_graph_s_own_fields() -> None:
    done = BronzeReplay.load(NOTEBOOK).tick(operation="events", since=SINCE)
    assert record_field(done, "id") == ALERTS
    assert record_field(done, "kind") == ["alert", "alert"]
    assert record_field(done, "occurredAt") == ["2026-10-28T07:42:00Z", "2026-10-28T07:44:00Z"]
    assert record_field(done, "entityIds") == [[], []]
    payloads = record_field(done, "payload")
    assert all(isinstance(p, dict) and "@knots.event" not in p for p in payloads)
    assert [p["id"] for p in payloads if isinstance(p, dict)] == ALERTS


def test_an_inventory_tick_sends_its_read_once() -> None:
    replay = BronzeReplay.load(NOTEBOOK).answer("inventory", INVENTORY)
    done = replay.tick(operation="inventory")
    calls = [(call.name, dict(call.params)) for call in done.calls]
    assert calls == [("inventory", {})]
    assert record_field(done, "entityId") == ["device:laptop-zh-0412"]
    assert record_field(done, "kind") == ["device"]
    assert done.advanced is None
