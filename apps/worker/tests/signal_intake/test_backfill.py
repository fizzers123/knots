"""The 30-day history: realistic rhythm, idempotent, and the statistics of the database
function match the stored signals and counters exactly."""

from collections import Counter
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select, text

from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.sources.rhythm import local
from vibesoar_contracts.signals import SignalDisposition
from vibesoar_db.models import Signal, SignalIntakeCounter, Ticket
from vibesoar_worker.signals.__main__ import main
from vibesoar_worker.signals.backfill import backfill

from .conftest import Sessions, stored, system_scope

NOW = datetime(2026, 10, 30, 9, 17, tzinfo=UTC)
"""A Friday morning; the history covers Tuesday 09:00 to Friday 09:00."""
REJECTED = 5
"""The column of rejected items in a row of ``_stats``."""
DUPLICATES = 6
"""The column of duplicates in a row of ``_stats``."""


async def _stats(owner: Sessions, start: datetime, end: datetime) -> dict[str, tuple[int, ...]]:
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        rows = await session.execute(
            text(
                "SELECT source_id, sum(received), sum(new), sum(correlated), sum(suppressed), "
                "sum(false_positive), sum(rejected), sum(duplicates) "
                "FROM signal_stats(:f, :t, 'day') GROUP BY source_id"
            ),
            {"f": start, "t": end},
        )
        return {str(r[0]): tuple(int(v) for v in r[1:]) for r in rows}


async def _counted(owner: Sessions, start: datetime, end: datetime) -> dict[str, tuple[int, ...]]:
    """The same figures counted from the rows themselves."""
    signals = [s for s in await stored(owner) if start <= s.received_at < end]
    async with owner() as session:
        counters = list(
            await session.execute(
                select(
                    SignalIntakeCounter.source_id,
                    func.sum(SignalIntakeCounter.rejected),
                    func.sum(SignalIntakeCounter.duplicates),
                )
                .where(
                    SignalIntakeCounter.bucket_start >= start,
                    SignalIntakeCounter.bucket_start < end,
                )
                .group_by(SignalIntakeCounter.source_id)
            )
        )
    extra = {str(r[0]): (int(r[1]), int(r[2])) for r in counters}
    result: dict[str, tuple[int, ...]] = {}
    for source in sorted({s.source_id for s in signals} | set(extra)):
        mine = [s for s in signals if s.source_id == source]
        by = Counter(s.disposition for s in mine)
        result[source] = (
            len(mine),
            by[SignalDisposition.NEW],
            by[SignalDisposition.CORRELATED],
            by[SignalDisposition.SUPPRESSED],
            by[SignalDisposition.FALSE_POSITIVE],
            *extra.get(source, (0, 0)),
        )
    return result


async def test_backfill_is_idempotent_and_the_stats_match_the_signals(
    sessions: Sessions, owner: Sessions
) -> None:
    first = await backfill(sessions, days=3, now=NOW)
    start, end = first.start, first.end
    assert (start, end) == (
        datetime(2026, 10, 27, 9, tzinfo=UTC),
        datetime(2026, 10, 30, 9, tzinfo=UTC),
    )
    assert 3500 < first.stored < 7000
    stats = await _stats(owner, start - timedelta(days=1), end + timedelta(days=1))
    assert stats == await _counted(owner, start - timedelta(days=1), end + timedelta(days=1))
    assert set(stats) == {s.connector_id for s in build_sources().all() if s.generate}
    malformed_items_rejected = sum(v[REJECTED] for v in stats.values())
    assert malformed_items_rejected > 0
    sentinel_resent_alerts = stats["sentinel"][DUPLICATES]
    assert sentinel_resent_alerts > 0

    second = await backfill(sessions, days=3, now=NOW)
    assert second.stored == 0
    assert await _stats(owner, start - timedelta(days=1), end + timedelta(days=1)) == stats
    async with owner() as session:
        work_items_of_the_history = await session.scalar(select(func.count()).select_from(Ticket))
        assert work_items_of_the_history == 0


async def test_the_history_has_quiet_nights_and_busy_mornings(
    sessions: Sessions, owner: Sessions
) -> None:
    await backfill(sessions, days=3, now=NOW)
    hours = Counter(local(s.received_at).hour for s in await stored(owner, "defender-xdr"))
    night = sum(hours[h] for h in range(0, 5)) / 5
    morning = sum(hours[h] for h in range(8, 11)) / 3
    assert morning > 4 * night


async def test_old_alerts_are_triaged_and_suppressions_apply(
    sessions: Sessions, owner: Sessions
) -> None:
    await backfill(sessions, days=3, now=NOW)
    rows = await stored(owner)
    by = Counter(s.disposition for s in rows)
    assert by[SignalDisposition.CORRELATED] == 0
    assert by[SignalDisposition.SUPPRESSED] > by[SignalDisposition.FALSE_POSITIVE] > 0
    assert by[SignalDisposition.NEW] > 0
    assert all(s.ticket_id is None for s in rows)
    assert {s.classification.value for s in rows if s.source_id == "dlp-gateway"} == {
        "confidential",
        "cid",
    }


def test_the_command_refuses_bad_ranges(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["backfill", "--days", "45"])
    assert "between 1 and 31" in capsys.readouterr().err


async def test_backfilled_rows_are_visible_to_system_scope_only(
    sessions: Sessions, owner: Sessions
) -> None:
    await backfill(sessions, days=1, now=NOW)
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        assert await session.scalar(select(func.count()).select_from(Signal)) == 0
        await system_scope(session)
        assert (await session.scalar(select(func.count()).select_from(Signal)) or 0) > 500
