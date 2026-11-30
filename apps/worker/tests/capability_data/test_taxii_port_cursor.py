"""AN-062: an ``events`` read of ``taxii-cti`` reports the server's own cursor.

The worker's port (``connectors.notebooks.SealingPort``) on the shipped Bronze notebook's
``feed`` request, the broker and the mock world's TAXII 2.1 server in process, whose clock
runs ten minutes behind the worker's. The cursor the read reports is the newest
``X-TAXII-Date-Added-Last`` (the server's clock), only when a header moved it past the
read's ``since``; ``capability_data.runtime.next_cursor`` decides what is stored. No kernel,
no database: the port is called as the kernel host calls it."""

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from vibesoar_connector_sdk.plan import taxii_time
from vibesoar_db import models as db
from vibesoar_worker.capability_data.runtime import next_cursor
from vibesoar_worker.connectors.notebooks import SOURCE_CURSOR, LoadedNotebook, moved_cursor
from vibesoar_worker.kernels.tick import JsonObject, PortRefusedError

from .taxii_server import (
    AHEAD,
    MemorySink,
    TaxiiWorld,
    events_request,
    loaded_taxii,
    taxii_broker,
    taxii_port,
)

FIRST_SINCE = datetime.fromisoformat("2026-10-17T12:00:00+00:00")
OVERLAP = timedelta(seconds=300)


@pytest.fixture(scope="module")
def loaded(tmp_path_factory: pytest.TempPathFactory) -> LoadedNotebook:
    return loaded_taxii(tmp_path_factory.mktemp("an062"))


async def read(
    world: TaxiiWorld, loaded: LoadedNotebook, tmp_path: Path, since: datetime
) -> tuple[list[str], JsonObject]:
    """One ``events`` tick's fetch from ``since``: the STIX ids delivered and the summary."""
    port = taxii_port(
        loaded, taxii_broker(world, loaded, tmp_path), events_request(since), MemorySink()
    )
    fetched = await port.fetch("feed", {"since": since.isoformat()})
    ids: list[str] = []
    for item in fetched.items:
        data = item["data"]
        assert isinstance(data, dict)
        ids.append(str(data["id"]))
    return ids, port.summary()


def cursor_of(summary: JsonObject) -> datetime | None:
    raw = summary[SOURCE_CURSOR]
    return datetime.fromisoformat(raw) if isinstance(raw, str) else None


async def test_a_read_reports_the_server_s_cursor_not_the_worker_s_clock(
    loaded: LoadedNotebook, tmp_path: Path
) -> None:
    world = TaxiiWorld()
    demo_content_ids, summary = await read(world, loaded, tmp_path, FIRST_SINCE)
    assert demo_content_ids
    assert cursor_of(summary) == world.last_added()
    workers_clock = world.now + AHEAD
    assert world.last_added() < workers_clock
    assert world.added_after == [taxii_time(FIRST_SINCE)]


async def test_an_object_added_in_the_old_gap_is_read_from_the_server_s_cursor(
    loaded: LoadedNotebook, tmp_path: Path
) -> None:
    """Before AN-062 the next read started at the worker's start less 300 s: with the
    server ten minutes behind, an object it added a minute after the read was never read.
    From the server's cursor less the same overlap it is."""
    world = TaxiiWorld()
    workers_clock_at_the_first_read = world.now + AHEAD
    _, summary = await read(world, loaded, tmp_path, FIRST_SINCE)
    cursor = cursor_of(summary)
    assert cursor is not None
    late, added = world.add_indicator(world.now + timedelta(minutes=1), "198.51.100.23")
    world.now += timedelta(minutes=2)
    since_by_the_rule_before = workers_clock_at_the_first_read - OVERLAP
    old, _ = await read(world, loaded, tmp_path, since_by_the_rule_before)
    assert late not in old
    new, summary = await read(world, loaded, tmp_path, cursor - OVERLAP)
    assert late in new
    assert cursor_of(summary) == added


async def test_an_empty_read_reports_no_cursor(loaded: LoadedNotebook, tmp_path: Path) -> None:
    world = TaxiiWorld()
    ids, summary = await read(world, loaded, tmp_path, world.last_added())
    assert ids == []
    assert SOURCE_CURSOR in summary
    assert summary[SOURCE_CURSOR] is None


async def test_without_the_header_the_read_delivers_and_reports_no_cursor(
    loaded: LoadedNotebook, tmp_path: Path
) -> None:
    """Nothing is skipped: the items are delivered, and the stored cursor does not move."""
    world = TaxiiWorld(header="missing")
    ids, summary = await read(world, loaded, tmp_path, FIRST_SINCE)
    assert ids
    assert summary[SOURCE_CURSOR] is None


@pytest.mark.parametrize(
    ("world", "code"),
    [
        pytest.param(TaxiiWorld(header="garbled"), "envelope_invalid", id="unparsable-header"),
        pytest.param(TaxiiWorld(endless=True), "too_many_pages", id="too-many-pages"),
    ],
)
async def test_a_read_that_fails_seals_nothing_and_reports_no_cursor(
    loaded: LoadedNotebook, tmp_path: Path, world: TaxiiWorld, code: str
) -> None:
    sink = MemorySink()
    since = FIRST_SINCE
    port = taxii_port(loaded, taxii_broker(world, loaded, tmp_path), events_request(since), sink)
    with pytest.raises(PortRefusedError) as caught:
        await port.fetch("feed", {"since": since.isoformat()})
    assert caught.value.code == code
    assert sink.sealed == []
    assert SOURCE_CURSOR not in port.summary()


def test_the_cursor_is_reported_only_when_a_header_moved_it() -> None:
    """The pager's start is no move; a read without ``added_after`` takes the header."""
    since = FIRST_SINCE
    assert moved_cursor(since, None) is None
    assert moved_cursor(since, since) is None
    assert moved_cursor(since, since - timedelta(seconds=1)) is None
    assert moved_cursor(since, since + timedelta(seconds=1)) == since + timedelta(seconds=1)
    assert moved_cursor(None, since) == since


def _row(cursor: datetime | None, succeeded: datetime | None) -> db.ScheduledRead:
    return db.ScheduledRead(
        source_id="taxii-cti",
        every_seconds=300,
        started_at=succeeded,
        status="succeeded",
        succeeded_at=succeeded,
        cursor_at=cursor,
    )


def test_where_a_successful_read_moves_the_cursor() -> None:
    """Every other source: the read's start, as before. A first read takes the server's
    cursor; then it only moves forward, also when the server's clock stepped back. No
    header, an empty read or a value that is not a time: the cursor stays. Once, a cursor
    the worker's clock wrote (before AN-062) goes back to a first read."""
    started = FIRST_SINCE + timedelta(days=30)
    restart = started - timedelta(days=30)
    server = started - AHEAD
    after = server + timedelta(seconds=1)
    taxii_row = _row(server, started - timedelta(minutes=5))

    def moved(
        port: JsonObject, previous: db.ScheduledRead | None, kept: datetime | None
    ) -> datetime | None:
        return next_cursor(previous, kept, started, port, restart=restart)

    assert moved({}, taxii_row, server) == started
    assert moved({SOURCE_CURSOR: after.isoformat()}, None, None) == after
    assert moved({SOURCE_CURSOR: after.isoformat()}, taxii_row, server) == after
    assert moved({SOURCE_CURSOR: server.isoformat()}, taxii_row, server) is None
    stepped_back = server - timedelta(minutes=2)
    assert moved({SOURCE_CURSOR: stepped_back.isoformat()}, taxii_row, server) is None
    for raw in (None, "yesterday", "2026-11-16T12:00:00", 7):
        assert moved({SOURCE_CURSOR: raw}, taxii_row, server) is None
    worker = _row(started - timedelta(minutes=5), started - timedelta(minutes=5))
    assert moved({SOURCE_CURSOR: after.isoformat()}, worker, worker.cursor_at) == restart
    assert moved({SOURCE_CURSOR: None}, worker, worker.cursor_at) == restart
