"""The Bronze writer and the read back, as ``app_rw`` under row level security."""

import asyncio
import hashlib
import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import AUDIT_BRONZE_BUDGET_EXCEEDED, BronzeOutcome, PayloadDropped
from vibesoar_layers.backend import BronzeBatch, Window
from vibesoar_layers.bronze import (
    BronzeIntegrityError,
    BronzeItem,
    BronzeWriter,
    IntegrityCheck,
    Skip,
    WriteReport,
    canonical,
    hour_of,
    read_batches,
)
from vibesoar_layers.seals import seal_hour
from vibesoar_layers.settings import BronzeSettings

from .conftest import MARKERS, Sessions, hours_ago, item, payload

MIB = 1024**2


async def write(
    sessions: Sessions, items: Sequence[BronzeItem], writer: BronzeWriter | None = None
) -> WriteReport:
    async with sessions() as session, session.begin():
        return await (writer or BronzeWriter(BronzeSettings())).write(session, items)


async def read(
    sessions: Sessions, source: str, window: Window, limit: int = 50, *, testing: bool = False
) -> list[BronzeBatch]:
    async with sessions() as session, session.begin():
        return [
            b async for b in read_batches(session, source, window, limit, include_testing=testing)
        ]


def around(*moments: datetime) -> Window:
    return Window(min(moments) - timedelta(minutes=1), max(moments) + timedelta(minutes=1))


async def tamper(owner: Sessions, statement: str, params: dict[str, object]) -> None:
    """Change a Bronze row behind the triggers, as the bootstrap superuser would."""
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        await session.execute(text(statement), params)


async def events(
    owner: Sessions, event_type: str, aggregate_prefix: str
) -> list[dict[str, object]]:
    async with owner() as session:
        rows = await session.execute(
            text(
                "SELECT payload FROM outbox WHERE event_type = :t AND aggregate_id LIKE :p "
                "ORDER BY id"
            ),
            {"t": event_type, "p": f"{aggregate_prefix}%"},
        )
        return [dict(r[0]) for r in rows]


def no_markers(text_: str) -> None:
    assert not [m for m in MARKERS if m in text_]


async def test_write_and_read_back_with_equal_hashes(sessions: Sessions, source: str) -> None:
    """An undeclared source gets the highest ceiling."""
    at = datetime.now(UTC)
    items = [item(source, received_at=at), item("defender-xdr", received_at=at)]
    report = await write(sessions, items)
    assert (report.stored, report.duplicates, report.skipped) == (2, 0, {})
    assert report.bytes == 2 * len(canonical(payload()))

    (batch,) = await read(sessions, source, around(at))
    (row,) = batch.rows
    assert batch.received_at == at
    assert row.id == items[0].id
    assert row.payload is not None
    assert row.payload.encode() == canonical(items[0].payload)
    assert json.loads(row.payload) == items[0].payload
    assert row.payload_sha256 == hashlib.sha256(row.payload.encode()).hexdigest()
    assert row.classification is Classification.CID
    assert row.entity_ids == tuple(items[0].entity_ids)
    assert row.transport_id == items[0].transport_id
    assert (row.connector_version, row.request_name) == (2, "alerts")
    (xdr,) = [
        r
        for b in await read(sessions, "defender-xdr", around(at))
        for r in b.rows
        if r.id == items[1].id
    ]
    assert xdr.classification is Classification.CONFIDENTIAL


async def test_rows_are_invisible_outside_system_scope(sessions: Sessions, source: str) -> None:
    at = datetime.now(UTC)
    await write(sessions, [item(source, received_at=at)])
    async with sessions() as session, session.begin():
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
        count = await session.scalar(
            text("SELECT count(*) FROM bronze_events WHERE source_id = :s"), {"s": source}
        )
    assert count == 0


async def test_an_id_is_stored_once_per_batch_and_per_day(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """The first copy is the one kept."""
    at = datetime.now(UTC)
    first = item(source, received_at=at)
    again = item(source, received_at=at, item_id=first.id, body=payload(score=1))
    report = await write(sessions, [first, again, item(source, received_at=at)])
    assert (report.stored, report.duplicates) == (2, 1)
    later = at + timedelta(seconds=5)
    report = await write(sessions, [item(source, received_at=later, item_id=first.id)])
    assert (report.stored, report.duplicates) == (0, 1)

    async with owner() as session:
        stored = await session.scalar(
            text("SELECT count(*) FROM bronze_events WHERE id = :i"), {"i": first.id}
        )
        counters = (
            await session.execute(
                text("SELECT sum(stored), sum(bytes) FROM bronze_counters WHERE source_id = :s"),
                {"s": source},
            )
        ).one()
    assert stored == 1
    assert counters == (2, 2 * len(canonical(payload())))
    (batch,) = await read(sessions, source, around(at))
    kept = {r.id: r for r in batch.rows}[first.id]
    assert (kept.payload or "").encode() == canonical(first.payload)


async def test_a_re_read_on_a_later_day_is_returned_once(sessions: Sessions, source: str) -> None:
    """The same id in another partition is stored: the primary key is (received_at, id)."""
    yesterday = datetime.now(UTC) - timedelta(days=1)
    today = datetime.now(UTC)
    first = item(source, received_at=yesterday)
    await write(sessions, [first])
    report = await write(sessions, [item(source, received_at=today, item_id=first.id)])
    assert report.stored == 1
    batches = await read(sessions, source, around(yesterday, today))
    assert [(b.received_at, len(b.rows)) for b in batches] == [(yesterday, 1)]


async def test_skipped_items_are_counted_and_never_fail_the_batch(
    sessions: Sessions, source: str
) -> None:
    at = datetime.now(UTC)
    items = [
        item("portal", received_at=at),
        item(source, received_at=at, body=payload(size=70 * 1024)),
        item(source, received_at=at, transport_id="MARKER-TRANSPORT-" + "x" * 200),
        item(source, received_at=at, body={"bad": float("nan")}),
        item(source, received_at=at - timedelta(days=120)),
        item(source, received_at=at),
    ]
    report = await write(sessions, items)
    assert report.stored == 1
    assert report.skipped == {
        Skip.EXCLUDED_SOURCE.value: 1,
        Skip.PAYLOAD_TOO_LARGE.value: 1,
        Skip.UNRECORDABLE.value: 2,
        Skip.OUTSIDE_PARTITIONS.value: 1,
    }


async def test_the_budget_drops_payloads_and_keeps_metadata(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """Later batches of the day: dropped too, but the day is audited once."""
    writer = BronzeWriter(BronzeSettings(max_bytes_per_source_day=MIB))
    at = datetime.now(UTC)
    items = [item(source, received_at=at, body=payload(size=60 * 1024, n=i)) for i in range(20)]
    sizes = [len(canonical(i.payload)) for i in items]
    fit = next(n for n in range(len(sizes) + 1) if sum(sizes[: n + 1]) > MIB)
    report = await write(sessions, items, writer)
    assert report.stored == 20
    assert report.dropped_budget == 20 - fit
    assert report.bytes == sum(sizes[:fit])
    assert report.budget_exceeded == (source,)

    (batch,) = await read(sessions, source, around(at))
    by_id = {r.id: r for r in batch.rows}
    for index, value in enumerate(items):
        row = by_id[value.id]
        assert row.payload_sha256 == hashlib.sha256(canonical(value.payload)).hexdigest()
        assert row.payload_bytes == sizes[index]
        if index < fit:
            assert row.payload is not None
            assert row.payload_dropped is None
        else:
            assert row.payload is None
            assert row.payload_dropped is PayloadDropped.BUDGET

    report = await write(sessions, [item(source, body=payload(size=60 * 1024))], writer)
    assert (report.stored, report.dropped_budget, report.budget_exceeded) == (1, 1, ())
    assert len(await events(owner, AUDIT_BRONZE_BUDGET_EXCEEDED, source)) == 1
    (event,) = await events(owner, AUDIT_BRONZE_BUDGET_EXCEEDED, source)
    assert event == {
        "sourceId": source,
        "day": at.date().isoformat(),
        "budgetBytes": MIB,
        "dropped": 20 - fit,
    }
    async with owner() as session:
        dropped = await session.scalar(
            text("SELECT sum(dropped_budget) FROM bronze_counters WHERE source_id = :s"),
            {"s": source},
        )
    assert dropped == 21 - fit


async def test_batches_follow_the_commits_and_the_limit(sessions: Sessions, source: str) -> None:
    start = datetime.now(UTC) - timedelta(minutes=30)
    moments = [start + timedelta(seconds=10 * n) for n in range(4)]
    for moment in moments:
        await write(sessions, [item(source, received_at=moment) for _ in range(3)])
    await write(sessions, [item(source, received_at=moments[1], testing=True)])
    batches = await read(sessions, source, around(*moments), limit=3)
    assert [b.received_at for b in batches] == moments[:3]
    assert [len(b.rows) for b in batches] == [3, 3, 3]
    assert all(b.source_id == source for b in batches)
    with_canary = await read(sessions, source, around(*moments), limit=3, testing=True)
    assert [len(b.rows) for b in with_canary] == [3, 4, 3]
    assert (
        await read(sessions, source, Window(start - timedelta(hours=2), start - timedelta(hours=1)))
        == []
    )
    with pytest.raises(ValueError, match="limit"):
        await read(sessions, source, around(start), limit=0)


async def test_a_tampered_payload_fails_the_read(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    at = datetime.now(UTC)
    victim = item(source, received_at=at)
    await write(sessions, [victim, item(source, received_at=at)])
    original = canonical(victim.payload).decode()
    forged = original.replace("87", "12")
    assert len(forged.encode()) == len(original.encode())
    await tamper(
        owner, "UPDATE bronze_events SET payload = :p WHERE id = :i", {"p": forged, "i": victim.id}
    )
    with pytest.raises(BronzeIntegrityError) as error:
        await read(sessions, source, around(at))
    assert error.value.check is IntegrityCheck.PAYLOAD_HASH
    assert error.value.code == "bronze_integrity"
    assert error.value.hour == hour_of(at)
    no_markers(str(error.value))


async def test_a_consistent_forgery_fails_against_the_seal(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    at = hours_ago(3)
    victim = item(source, received_at=at)
    other = item(source, received_at=at)
    await write(sessions, [victim, other])
    async with sessions() as session, session.begin():
        await seal_hour(session, source, hour_of(at))
    assert len((await read(sessions, source, around(at)))[0].rows) == 2

    forged = canonical(payload(score=12)).decode()
    sha = hashlib.sha256(forged.encode()).hexdigest()
    await tamper(
        owner,
        "UPDATE bronze_events SET payload = :p, payload_bytes = :b, payload_sha256 = :h "
        "WHERE id = :i",
        {"p": forged, "b": len(forged.encode()), "h": sha, "i": victim.id},
    )
    with pytest.raises(BronzeIntegrityError) as error:
        await read(sessions, source, around(at))
    assert error.value.check is IntegrityCheck.SEAL_ROOT

    await tamper(owner, "DELETE FROM bronze_events WHERE id = :i", {"i": other.id})
    with pytest.raises(BronzeIntegrityError) as error:
        await read(sessions, source, around(at))
    assert error.value.check is IntegrityCheck.SEAL_COUNT
    no_markers(str(error.value))


async def test_a_late_write_into_a_sealed_hour_is_skipped(sessions: Sessions, source: str) -> None:
    at = hours_ago(4)
    await write(sessions, [item(source, received_at=at)])
    async with sessions() as session, session.begin():
        await seal_hour(session, source, hour_of(at))
    report = await write(sessions, [item(source, received_at=at + timedelta(minutes=5))])
    assert (report.stored, report.skipped) == (0, {Skip.HOUR_SEALED.value: 1})
    (batch,) = await read(sessions, source, around(at))
    assert len(batch.rows) == 1


async def test_a_missing_partition_is_created_by_the_writer(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    at = datetime.now(UTC) - timedelta(days=30, hours=2)
    writer = BronzeWriter(BronzeSettings())
    assert (await write(sessions, [item(source, received_at=at)], writer)).stored == 1
    assert (await write(sessions, [item(source, received_at=at)], writer)).stored == 1
    async with owner() as session:
        exists = await session.scalar(
            text("SELECT to_regclass(:n) IS NOT NULL"), {"n": f"bronze_events_p{at:%Y%m%d}"}
        )
    assert exists is True


async def test_a_rolled_back_batch_leaves_nothing(sessions: Sessions, source: str) -> None:
    at = datetime.now(UTC)
    writer = BronzeWriter(BronzeSettings())
    async with sessions() as session:
        await session.begin()
        await writer.write(session, [item(source, received_at=at)])
        await session.rollback()
    assert await read(sessions, source, around(at)) == []
    assert (
        await write(sessions, [item(source, received_at=at, item_id=uuid.uuid4())], writer)
    ).stored == 1


async def test_the_report_counts_the_rows_per_outcome(sessions: Sessions, source: str) -> None:
    at = datetime.now(UTC)
    items = [
        item(source, received_at=at),
        item(source, received_at=at),
        item(source, received_at=at, outcome=BronzeOutcome.REJECTED, reason="schema"),
        item(source, received_at=at, outcome=BronzeOutcome.DUPLICATE),
    ]
    report = await write(sessions, [*items, items[0]])
    assert report.outcomes == {"emitted": 2, "rejected": 1, "duplicate": 1}
    again = await write(sessions, items)
    assert (again.stored, again.outcomes) == (0, {})


async def test_separator_characters_in_a_payload_are_stored_exactly(
    sessions: Sessions, source: str
) -> None:
    """The writer sends the payloads as one text separated by RS (US for a dropped one);
    canonical JSON escapes both, so a payload holding them is stored byte for byte."""
    at = datetime.now(UTC)
    body = payload(note="split\x1ehere\x1fand\x1ethere")
    first, second = item(source, received_at=at, body=body), item(source, received_at=at)
    report = await write(sessions, [first, second])
    assert report.stored == 2
    (batch,) = await read(sessions, source, around(at))
    stored = {r.id: r.payload for r in batch.rows}
    kept = stored[first.id]
    assert kept is not None
    assert kept.encode() == canonical(body)
    assert json.loads(kept)["note"] == "split\x1ehere\x1fand\x1ethere"
    assert stored[second.id] is not None


async def test_concurrent_batches_into_a_missing_day_are_all_stored(
    sessions: Sessions, owner: Sessions, source: str
) -> None:
    """Every source of a poll writes at once; a day without its partition is created by
    one of them, and the others wait instead of failing on "already exists". No other test writes
    this day."""
    day = datetime.now(UTC) - timedelta(days=40)
    async with owner() as session:
        name = f"bronze_events_p{day:%Y%m%d}"
        assert await session.scalar(text("SELECT to_regclass(:n)"), {"n": name}) is None
    writers = [BronzeWriter(BronzeSettings()) for _ in range(4)]

    async def one(index: int) -> int:
        async with sessions() as session, session.begin():
            report = await writers[index].write(
                session, [item(f"{source}-{index}", received_at=day)]
            )
            return report.stored

    assert await asyncio.gather(*(one(i) for i in range(4))) == [1, 1, 1, 1]
