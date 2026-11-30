"""Retention: unlinked signals older than the limit are purged, linked ones are kept."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy.dialects.postgresql import insert

from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.models import AssignmentGroup, Signal, SignalIntakeCounter, Ticket
from vibesoar_worker.signals.retention import RetentionSettings, purge_unlinked

from .conftest import Sessions, stored, system_scope

NOW = datetime(2026, 10, 30, 9, 17, tzinfo=UTC)


def _signal(external_id: str, received_at: datetime, ticket_id: str | None = None) -> Signal:
    return Signal(
        id=uuid.uuid4(),
        source_id="sentinel",
        external_id=external_id,
        kind=SignalKind.ALERT,
        severity=SignalSeverity.LOW,
        title="Fixture signal",
        observed_at=received_at,
        received_at=received_at,
        entity_refs=[],
        ticket_id=ticket_id,
        disposition=SignalDisposition.CORRELATED if ticket_id else SignalDisposition.NEW,
    )


async def test_purge_deletes_old_unlinked_signals_only(sessions: Sessions, owner: Sessions) -> None:
    """The 250 old unlinked signals go in three batches of 100."""
    old = NOW - timedelta(days=120)
    recent = NOW - timedelta(days=10)
    async with owner() as session, session.begin():
        await session.execute(
            insert(AssignmentGroup)
            .values(id="soc-l1", name="SOC L1", capability="detection")
            .on_conflict_do_nothing()
        )
        session.add(
            Ticket(
                id="SEC-INC-0001",
                type="incident",
                title="Linked case",
                state="in_progress",
                priority="medium",
                classification="internal",
                assignment_group_id="soc-l1",
            )
        )
        await session.flush()
        await system_scope(session)
        session.add_all(
            [_signal(f"old-{i}", old + timedelta(minutes=i)) for i in range(250)]
            + [
                _signal("old-linked", old, ticket_id="SEC-INC-0001"),
                _signal("recent", recent),
            ]
        )
        session.add_all(
            [
                SignalIntakeCounter(source_id="sentinel", bucket_start=old, rejected=3),
                SignalIntakeCounter(source_id="sentinel", bucket_start=recent, duplicates=2),
            ]
        )

    report = await purge_unlinked(
        sessions, now=NOW, settings=RetentionSettings(retention_days=90, purge_batch=100)
    )

    assert report.signals == 250
    assert report.counter_hours == 1
    assert sorted(s.external_id for s in await stored(owner)) == ["old-linked", "recent"]
    again = await purge_unlinked(sessions, now=NOW, settings=RetentionSettings())
    assert (again.signals, again.counter_hours) == (0, 0)


def test_retention_keeps_the_dashboard_history() -> None:
    assert RetentionSettings().retention_days == 90
    with pytest.raises(ValidationError):
        RetentionSettings(retention_days=7)
