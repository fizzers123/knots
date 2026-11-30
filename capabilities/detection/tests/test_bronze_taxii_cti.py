"""The test of `bronze-taxii-cti.ipynb` (AN-032, ADR 0030 CT1): an `events` tick sends `feed`
once from the caller's cursor and the items are the broker's sealed items with the declared
record mapping (the object's id, type and `modified`, the object as served). A TAXII
collection has no inventory: Detection's Silver schedule sends no `inventory` tick for its
datasets. The answer comes from the fixture
`fixtures/taxii-cti/feed.json`: synthetic data only."""

from pathlib import Path
from typing import Final

from knots import thaw
from knots.testing import BronzeReplay, TickResult

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "bronze-taxii-cti.ipynb"
SINCE: Final = "2026-10-28T07:00:00+00:00"
INDICATOR: Final = "indicator--627a5ee1-7fc1-50f5-831c-256a269ef95a"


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
    assert [(call.name, dict(call.params)) for call in done.calls] == [("feed", {"since": SINCE})]
    assert record_field(done, "id") == ["identity--2f69fe09-5158-5275-8f19-417b650c9008", INDICATOR]
    assert record_field(done, "kind") == ["identity", "indicator"]
    assert record_field(done, "entityIds") == [[], []]
    payload = thaw(done.items[1].data)
    assert isinstance(payload, dict)
    assert payload["pattern"] == "[ipv4-addr:value = '203.0.113.47']"
    assert {item.request for item in done.items} == {"feed"}
    assert done.advanced is None
