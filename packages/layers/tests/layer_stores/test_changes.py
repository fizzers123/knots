"""Silver changes in commit order (ND11a, NB-035): a reader that reads the changes above
its watermark and moves the watermark to the highest number it read never misses a
record, also one whose transaction was still in flight while it read, and reads none twice;
the settled read pages at or below a watermark in key order. As ``app_rw`` in system
scope."""

import secrets
from datetime import UTC, datetime, timedelta
from typing import Final

import pytest
from pydantic import JsonValue

from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import DatasetInput
from vibesoar_layers.datasets import (
    DatasetReader,
    DatasetRefusedError,
    RecordRefusal,
    RecordWrite,
    RecordWriter,
)

from .conftest import Sessions

SIGNALS: Final = "silver.signals"
T0: Final = datetime(2026, 11, 6, 9, tzinfo=UTC)


def writer(source: str) -> RecordWriter:
    return RecordWriter.silver(
        source=source,
        notebook_id=f"detection/silver-{source}",
        notebook_version=1,
        outputs=[SIGNALS],
    )


def signal(external_id: str, n: int = 0) -> dict[str, JsonValue]:
    return {
        "externalId": external_id,
        "kind": "alert",
        "severity": "high",
        "title": "Suspicious sign-in",
        "observedAt": (T0 + timedelta(seconds=n)).isoformat(),
    }


READER: Final = DatasetReader(Capability.DETECTION, [DatasetInput(dataset=SIGNALS)])


async def write(system: Sessions, source: str, ids: list[str], n: int = 0) -> None:
    found = writer(source)
    prepared, _ = found.prepare_all(
        [RecordWrite(SIGNALS, signal(i, n), observed_at=T0 + timedelta(seconds=n)) for i in ids]
    )
    async with system() as session, session.begin():
        await found.write(session, prepared)


async def changed(system: Sessions, source: str, since: int) -> tuple[list[str], int]:
    """The external ids changed above ``since`` and the next watermark."""
    ids: list[str] = []
    mark = since
    async with system() as session, session.begin():
        while True:
            page = await READER.changes(session, SIGNALS, source=source, since=mark, limit=2)
            for change in page.changes:
                ids.append(str(change.stored.record.model_dump(by_alias=True)["externalId"]))
                mark = max(mark, change.seq)
            if page.next is None:
                return ids, mark


async def watermark(system: Sessions) -> int:
    async with system() as session, session.begin():
        return await READER.watermark(session, SIGNALS, source="sentinel")


def tag() -> str:
    return secrets.token_hex(3)


async def test_changes_follow_the_commit_order_and_none_is_read_twice(
    system: Sessions,
) -> None:
    """Changes are read in pages of two. A newer observation of ``b`` is a change; an
    identical one is kept and is no change."""
    source = "sentinel"
    prefix = tag()
    start = await watermark(system)
    await write(system, source, [f"{prefix}-a", f"{prefix}-b", f"{prefix}-c"])
    ids, mark = await changed(system, source, start)
    assert [i for i in ids if i.startswith(prefix)] == [f"{prefix}-a", f"{prefix}-b", f"{prefix}-c"]
    assert mark > start
    await write(system, source, [f"{prefix}-b"], n=5)
    ids, mark = await changed(system, source, mark)
    assert [i for i in ids if i.startswith(prefix)] == [f"{prefix}-b"]
    await write(system, source, [f"{prefix}-b"], n=5)
    ids, _ = await changed(system, source, mark)
    assert [i for i in ids if i.startswith(prefix)] == []


async def test_a_record_committing_while_a_reader_reads_is_never_missed(system: Sessions) -> None:
    """The late transaction is in flight while the reader reads. It commits after the read, so
    its number is above the watermark."""
    source = "defender-xdr"
    prefix = tag()
    start = await watermark(system)
    await write(system, source, [f"{prefix}-before"])
    found = writer(source)
    prepared, _ = found.prepare_all(
        [RecordWrite(SIGNALS, signal(f"{prefix}-late"), observed_at=T0)]
    )
    async with system() as late, late.begin():
        await found.write(late, prepared)
        ids, mark = await changed(system, source, start)
        assert [i for i in ids if i.startswith(prefix)] == [f"{prefix}-before"]
    ids, _ = await changed(system, source, mark)
    assert [i for i in ids if i.startswith(prefix)] == [f"{prefix}-late"]


async def test_a_settled_read_pages_below_a_horizon_in_key_order(system: Sessions) -> None:
    """Record ``03`` changes again after the horizon."""
    source = "fortianalyzer"
    prefix = tag()
    await write(system, source, [f"{prefix}-{n:02d}" for n in range(7)])
    below = await watermark(system)
    await write(system, source, [f"{prefix}-03"], n=9)
    seen: list[str] = []
    after = None
    async with system() as session, session.begin():
        while True:
            page = await READER.settled(
                session, SIGNALS, source=source, below=below, after=after, limit=2
            )
            seen.extend(
                str(c.stored.record.model_dump(by_alias=True)["externalId"]) for c in page.changes
            )
            if page.next is None:
                break
            after = page.next
    mine = [s for s in seen if s.startswith(prefix)]
    assert mine == [f"{prefix}-{n:02d}" for n in range(7) if n != 3], "03 is a change now"
    ids, _ = await changed(system, source, below)
    assert f"{prefix}-03" in ids


async def test_a_gold_lookup_names_exactly_the_key_fields(system: Sessions) -> None:
    reader = DatasetReader(Capability.DETECTION, [DatasetInput(dataset="gold.detection.alerts")])
    async with system() as session, session.begin():
        with pytest.raises(ValueError, match="key fields"):
            await reader.get_gold(session, "gold.detection.alerts", [{"externalId": "x"}])
        assert await reader.get_gold(session, "gold.detection.alerts", []) == []


async def test_a_changes_read_of_a_source_it_may_not_read_is_refused(system: Sessions) -> None:
    async with system() as session, session.begin():
        with pytest.raises(DatasetRefusedError) as refused:
            await READER.changes(session, SIGNALS, source="entra-id-unknown", since=0)
    assert refused.value.code is RecordRefusal.INPUT_UNDECLARED


GOLD_ALERTS: Final = "gold.detection.alerts"


def gold_writer() -> RecordWriter:
    return RecordWriter.gold(
        capability=Capability.DETECTION,
        notebook_id="detection/gold",
        notebook_version=1,
        outputs=[GOLD_ALERTS],
    )


def alert(external_id: str, title: str) -> dict[str, JsonValue]:
    return {
        "provider": "sentinel",
        "externalId": external_id,
        "via": "sentinel",
        "title": title,
        "severity": "high",
        "occurredAt": T0.isoformat(),
    }


async def test_latest_wins_replaces_changed_content_and_keeps_the_later_observation(
    system: Sessions,
) -> None:
    found = gold_writer()
    key = tag()
    newer, older = T0 + timedelta(minutes=5), T0

    async def write(title: str, at: datetime) -> tuple[int, int, int]:
        prepared = [found.prepare(GOLD_ALERTS, alert(key, title), observed_at=at)]
        async with system() as session, session.begin():
            report = await found.write(session, prepared, latest_wins=True)
        return report.inserted, report.updated, report.kept

    assert await write("First", newer) == (1, 0, 0)
    assert await write("Second", older) == (0, 1, 0), "the later write wins on content"
    assert await write("Second", older) == (0, 0, 1), "identical content is kept"
    reader = DatasetReader(Capability.DETECTION, [DatasetInput(dataset=GOLD_ALERTS)])
    async with system() as session, session.begin():
        [stored, missing] = await reader.get_gold(
            session,
            GOLD_ALERTS,
            [
                {"provider": "sentinel", "externalId": key},
                {"provider": "sentinel", "externalId": "x"},
            ],
        )
    assert missing is None
    assert stored is not None
    assert stored.record.model_dump(by_alias=True)["title"] == "Second"
    assert stored.observed_at == newer, "the observation time never goes back"
    assert stored.version == 2


async def test_only_a_gold_writer_writes_the_latest_state(system: Sessions) -> None:
    found = writer("sentinel")
    prepared = [found.prepare(SIGNALS, signal(tag()), observed_at=T0)]
    async with system() as session, session.begin():
        with pytest.raises(ValueError, match="only a Gold writer"):
            await found.write(session, prepared, latest_wins=True)
