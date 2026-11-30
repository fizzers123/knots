"""A late signal never joins or reopens a resolved incident (LY-T13, LG10, LY-040).

Reprocessing sends Bronze items through the intake again, long after they happened; the
intake correlates them with the normal rules (``SignalCorrelator``), which never join an
incident in a closed state (``store.CLOSED_STATES``). Here the late items come through
``SignalIntake.ingest`` as a reprocess hands them over: received now, observed earlier,
inside the correlation window of the resolved incident and on its device."""

import json
from datetime import timedelta

from sqlalchemy import func, select, text

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.signals import SignalDisposition
from vibesoar_db.models import ActivityEntry, OutboxEvent
from vibesoar_worker.detection.store import CLOSED_STATES

from .conftest import Clock, Sessions, make_intake, quiet_sources, stored, tickets
from .test_intake import publish, xdr_alert

XDR = "defender-xdr"


async def trail(owner: Sessions, ticket_id: str) -> tuple[int, int]:
    """(outbox events, activity entries) of one work item."""
    async with owner() as session:
        events = await session.scalar(
            select(func.count())
            .select_from(OutboxEvent)
            .where(OutboxEvent.aggregate_id == ticket_id)
        )
        entries = await session.scalar(
            select(func.count())
            .select_from(ActivityEntry)
            .where(ActivityEntry.ticket_id == ticket_id)
        )
    return int(events or 0), int(entries or 0)


def late(alert_id: str, transport_id: str, clock: Clock, minutes_ago: float) -> ConnectorEvent:
    at = clock.at - timedelta(minutes=minutes_ago)
    payload = json.loads(json.dumps(xdr_alert(alert_id, at)))
    return ConnectorEvent(id=transport_id, kind="alert", occurred_at=at, payload=payload)


async def test_a_late_signal_never_joins_or_reopens_a_resolved_incident(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    """The late alert is observed a minute after the first one, same device and user:
    inside the window. The same alert again under another transport id (a re-sent item)
    is a duplicate of the stored signal, so the resolved case is still not reopened or
    noted."""
    assert CLOSED_STATES == ("resolved",)
    suite = quiet_sources(clock)
    at = clock.advance(seconds=-60)
    publish(suite.defender_xdr, xdr_alert("da-closed-1", at), at, "x-closed-1")
    clock.advance(seconds=60)
    intake = await make_intake(sessions, suite, clock, sources=[XDR])
    await intake.poll_once()
    [case] = await tickets(owner)
    async with owner() as session, session.begin():
        await session.execute(
            text("UPDATE tickets SET state = 'resolved' WHERE id = :id"), {"id": case.id}
        )
    before = await trail(owner, case.id)

    clock.advance(minutes=30)
    report = await intake.ingest(
        XDR, [late("da-late-1", "x-late-1", clock, minutes_ago=29)], received_at=lambda _e: clock.at
    )
    assert report.stored == 1
    by_external = {s.external_id: s for s in await stored(owner, XDR)}
    signal = by_external["da-late-1"]
    assert signal.disposition is SignalDisposition.CORRELATED
    assert signal.ticket_id is not None
    assert signal.ticket_id != case.id, "a new case, never the resolved one"

    clock.advance(seconds=10)
    again = await intake.ingest(
        XDR,
        [late("da-closed-1", "x-closed-1-resent", clock, minutes_ago=31)],
        received_at=lambda _e: clock.at,
    )
    assert (again.stored, again.duplicates) == (0, 1)

    cases = {t.id: t for t in await tickets(owner)}
    assert cases[case.id].state == "resolved"
    assert await trail(owner, case.id) == before, "no alert attached, no note, no reopening"
    assert len(cases) == 2
