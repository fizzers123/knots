"""The test of `bronze-fortianalyzer.ipynb` (NB-020): an `events` tick sends `logview_alerts`
once from the caller's cursor, an `inventory` tick sends `inventory` once, and the items are
the broker's sealed items with the declared record mapping. The answers come from the
fixture `fixtures/fortianalyzer/logview_alerts.json` and the synthetic page `INVENTORY`:
synthetic data only."""

from pathlib import Path
from typing import Final

from knots import JsonObject, thaw
from knots.testing import BronzeReplay, TickResult

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "bronze-fortianalyzer.ipynb"
SINCE: Final = "2026-10-28T07:00:00+00:00"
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
    done = BronzeReplay.load(NOTEBOOK).tick(operation="events", since=SINCE)
    assert [(call.name, dict(call.params)) for call in done.calls] == [
        ("logview_alerts", {"since": SINCE})
    ]
    assert record_field(done, "id") == ["faz-fx-0001"]
    assert {item.request for item in done.items} == {"logview_alerts"}
    assert done.advanced is None


def test_an_inventory_tick_sends_its_read_once() -> None:
    replay = BronzeReplay.load(NOTEBOOK).answer("inventory", INVENTORY)
    done = replay.tick(operation="inventory")
    calls = [(call.name, dict(call.params)) for call in done.calls]
    assert calls == [("inventory", {})]
    assert record_field(done, "entityId") == ["device:laptop-zh-0412"]
    assert record_field(done, "kind") == ["device"]
    assert done.advanced is None
