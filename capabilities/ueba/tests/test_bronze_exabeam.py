"""The test of `bronze-exabeam.ipynb` (FT-021): every tick sends `search_alerts` once from the
caller's cursor, and the items are the broker's sealed items with the declared record
mapping. The answer comes from the fixture `fixtures/exabeam/search_alerts.json`: synthetic
data only."""

from pathlib import Path
from typing import Final

from knots import thaw
from knots.testing import BronzeReplay, TickResult

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "bronze-exabeam.ipynb"
SINCE: Final = "2026-10-28T07:00:00+00:00"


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
        ("search_alerts", {"since": SINCE})
    ]
    assert record_field(done, "id") == ["2d354c7f-e6e3-5f02-8c7d-e39611811861"]
    assert {item.request for item in done.items} == {"search_alerts"}
    assert done.advanced is None
