"""The Bronze tap of the detection poll (LY-023, LAYERS L17): what it records, under which
id, with which outcome, and that the lineage finds an alert's item by the alert key.

Every test runs on a fresh database of its own (Bronze is append-only), as ``app_rw``
under row level security, with the clock near real time (Bronze's partition range).
"""

import asyncio
import gc
import logging
import time
import uuid
from collections.abc import AsyncIterator, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
import structlog
from prometheus_client import REGISTRY
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk import ConnectorEvent, ConnectorRegistry
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.scenario import DEFENDER_ALERT_ID, StepRecord, run_scenario
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.decisions import DecisionStatus, FallbackReason
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_db import models as db
from vibesoar_layers.bronze import BronzeItem, BronzeWriter, WriteReport, payload_sha256
from vibesoar_layers.ceilings import ceiling
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.detection import DetectionService, DetectionSettings, IngestAction, simple
from vibesoar_worker.detection.normalize import normalize
from vibesoar_worker.detection.service import (
    REJECTED_DECISION,
    REJECTED_SCHEMA,
    alert_item_id,
    event_item_id,
)

from .support import decision_runner
from .tap_support import (
    LINEAGE,
    OFF,
    ON,
    Database,
    bronze_rows,
    fresh_database,
    ids,
    open_database,
    registry_of,
    system_scope,
    use_builtin,
)

SEC_INC_48213: Final = "SEC-INC-48213"
DEFENDER: Final = "defender-endpoint"
ENTRA: Final = "entra-id"
MARKER: Final = "MARKER-TAP-PAYLOAD-91c2"
"""A payload value that must never reach a log line (NFR-15, LG13)."""


@pytest.fixture
async def database() -> AsyncIterator[Database]:
    with fresh_database() as url:
        async for opened in open_database(url):
            async with opened.owner() as session, session.begin():
                await session.execute(text("SELECT setval('ticket_number_seq', 48213, false)"))
            yield opened


@pytest.fixture
def no_values_in_logs(caplog: pytest.LogCaptureFixture) -> Iterator[None]:
    caplog.set_level(logging.INFO)
    with structlog.testing.capture_logs() as entries:
        yield
    lines = [repr(e) for e in entries] + [r.getMessage() for r in caplog.records]
    assert not [line for line in lines if MARKER in line]


def detection(
    database: Database, registry: ConnectorRegistry, bronze: BronzeSettings = ON
) -> DetectionService:
    return DetectionService(
        database.sessions, registry, settings=DetectionSettings(), bronze=bronze
    )


async def fetched(suite: MockSuite, connector_id: str) -> list[ConnectorEvent]:
    """What the poll reads of ``connector_id`` (the default lookback)."""
    mock = suite.defender_endpoint if connector_id == DEFENDER else suite.entra_id
    return await mock.fetch_events(datetime.now(UTC) - DetectionSettings().lookback)


async def alert_signal(database: Database, ticket_id: str) -> db.Signal:
    """The alert signal detection stored for the work item (the lineage's match)."""
    async with database.owner() as session, session.begin():
        await system_scope(session)
        signal = await session.scalar(
            select(db.Signal).where(db.Signal.ticket_id == ticket_id).order_by(db.Signal.id)
        )
    assert signal is not None
    return signal


async def lineage_rows(session: AsyncSession, item_ids: list[uuid.UUID]) -> list[dict[str, object]]:
    rows = await session.execute(LINEAGE, {"ids": item_ids})
    return [dict(r) for r in rows.mappings()]


def second_alert(suite: MockSuite, at: datetime, alert_id: str, **payload: str) -> None:
    suite.defender_endpoint.raise_alert(
        f"evt-{alert_id}",
        demo.LAPTOP,
        at,
        ["user:jmeier"],
        {
            "id": alert_id,
            "title": f"Suspicious PowerShell command line {MARKER}",
            "severity": "Medium",
            "category": "Execution",
            "mitreTechniques": ["T1059.001"],
            **payload,
        },
    )


async def test_the_defender_alert_is_recorded_under_its_alert_signal(
    database: Database, no_values_in_logs: None
) -> None:
    """VS-020's provider alert: its item has the id of the alert's signal. Re-polls, and a
    restarted worker, store nothing twice (in memory, then per day)."""
    suite, registry = await registry_of()
    result = await run_scenario("sec-inc-48213", suite=suite)
    assert result.alert is not None
    service = detection(database, registry)

    report = await service.poll_once()
    assert [(o.action, o.ticket_id) for o in report.outcomes] == [
        (IngestAction.CREATED, SEC_INC_48213)
    ]
    rows = await bronze_rows(database.owner)
    events = await fetched(suite, DEFENDER)
    assert len(rows) == len(events), "every fetched item once, nothing else"
    signal = await alert_signal(database, SEC_INC_48213)
    by_id = {r.id: r for r in rows}
    item = by_id[signal.id]
    alert = normalize(result.alert, DEFENDER)
    assert alert is not None
    assert alert.key == f"{DEFENDER}:{DEFENDER_ALERT_ID}"
    assert item.id == alert_item_id(alert)
    assert item.outcome is BronzeOutcome.EMITTED
    assert item.step is BronzeStep.BUILTIN_DETECTION
    assert item.source_id == DEFENDER
    assert item.transport_id == result.alert.id
    assert item.event_kind == "alert"
    assert item.payload_sha256 == payload_sha256(result.alert.payload)
    assert item.classification == ceiling(DEFENDER)
    assert (item.flow_id, item.flow_version, item.reason, item.testing) == (None, None, None, False)
    others = [e for e in events if e.id != result.alert.id]
    assert others, "the story has device events and machine actions too"
    for event in others:
        row = by_id[event_item_id(DEFENDER, event.id)]
        assert (row.outcome, row.transport_id) == (BronzeOutcome.IGNORED, event.id)

    for _ in range(2):
        again = await service.poll_once()
        assert [o.action for o in again.outcomes] == [IngestAction.DUPLICATE]
    restarted = detection(database, registry)
    assert [o.action for o in (await restarted.poll_once()).outcomes] == [IngestAction.DUPLICATE]
    assert ids(await bronze_rows(database.owner)) == ids(rows)


async def test_the_lineage_finds_the_alerts_item_by_its_key(database: Database) -> None:
    """As ``getTicketLineage`` does (LY-012): the alert keys of the work item's outbox
    events, their alert signal by source and external id, its Bronze item through
    ``bronze_lineage``: the state is ``recorded`` (not sealed, not held as evidence)."""
    suite, registry = await registry_of()
    await run_scenario("sec-inc-48213", suite=suite)
    await detection(database, registry).poll_once()

    async with database.owner() as session, session.begin():
        await system_scope(session)
        (created,) = list(
            await session.scalars(
                select(db.OutboxEvent).where(
                    db.OutboxEvent.aggregate_id == SEC_INC_48213,
                    db.OutboxEvent.event_type == "ticket.created",
                )
            )
        )
        payload = created.payload
        assert payload["alertKey"] == f"{DEFENDER}:{DEFENDER_ALERT_ID}"
        signal = await session.scalar(
            select(db.Signal).where(
                db.Signal.ticket_id == SEC_INC_48213,
                db.Signal.source_id == payload["connectorId"],
                db.Signal.external_id == payload["alertId"],
            )
        )
        assert signal is not None
        (row,) = await lineage_rows(session, [signal.id])
    assert row["id"] == signal.id
    assert (row["source_id"], row["outcome"], row["step"]) == (
        DEFENDER,
        "emitted",
        "builtin:detection",
    )
    lineage_state_recorded = (False, None)
    assert (row["sealed"], row["held_at"]) == lineage_state_recorded


async def test_an_attached_alert_and_a_rejected_payload(
    database: Database, no_values_in_logs: None
) -> None:
    suite, registry = await registry_of()
    result = await run_scenario("sec-inc-48213", suite=suite)
    assert result.alert is not None
    service = detection(database, registry)
    await service.poll_once()
    at = result.alert.occurred_at + timedelta(minutes=10)
    second_alert(suite, at, "da-tap-second")
    second_alert(suite, at, "da-tap-broken", severity="Bogus")

    report = await service.poll_once()
    assert report.rejected == 1
    by_key = {o.alert_key: o.action for o in report.outcomes}
    assert by_key[f"{DEFENDER}:da-tap-second"] is IngestAction.ATTACHED
    by_transport = {r.transport_id: r for r in await bronze_rows(database.owner)}
    attached = by_transport["evt-da-tap-second"]
    assert attached.outcome is BronzeOutcome.EMITTED
    async with database.owner() as session, session.begin():
        await system_scope(session)
        stored = await session.scalar(
            select(db.Signal.id).where(db.Signal.external_id == "da-tap-second")
        )
    assert attached.id == stored
    broken = by_transport["evt-da-tap-broken"]
    assert (broken.outcome, broken.reason) == (BronzeOutcome.REJECTED, REJECTED_SCHEMA)
    assert broken.id == event_item_id(DEFENDER, "evt-da-tap-broken")


async def test_an_alert_a_work_item_already_holds_is_recorded_as_a_duplicate(
    database: Database,
) -> None:
    """The tap switched on after the incident was opened (or the seeded alert): the
    alert's item is recorded once, ``duplicate``, under the alert signal's id."""
    suite, registry = await registry_of()
    await run_scenario("sec-inc-48213", suite=suite)
    await detection(database, registry, OFF).poll_once()
    assert await bronze_rows(database.owner) == []

    report = await detection(database, registry).poll_once()
    assert [o.action for o in report.outcomes] == [IngestAction.DUPLICATE]
    signal = await alert_signal(database, SEC_INC_48213)
    item = {r.id: r for r in await bronze_rows(database.owner)}[signal.id]
    assert item.outcome is BronzeOutcome.DUPLICATE


async def test_with_bronze_off_the_tap_writes_nothing(database: Database) -> None:
    suite, registry = await registry_of()
    await run_scenario("sec-inc-48213", suite=suite)
    service = detection(database, registry, OFF)
    assert service.bronze is None
    report = await service.poll_once()
    assert [o.action for o in report.outcomes] == [IngestAction.CREATED]
    assert await bronze_rows(database.owner) == []
    async with database.owner() as session:
        counters = await session.scalar(select(db.BronzeCounter.source_id))
    assert counters is None


class Broken(BronzeWriter):
    """A writer whose statement fails in the database, inside the tap's savepoint."""

    async def write(
        self, session: AsyncSession, items: Sequence[BronzeItem], *, now: datetime | None = None
    ) -> WriteReport:
        del items, now
        await session.execute(text("SELECT 1 / 0"))
        return WriteReport()


def dropped(source: str) -> float:
    value = REGISTRY.get_sample_value(
        "knots_bronze_tap_dropped_total", {"source": source, "reason": "write_failed"}
    )
    return value or 0.0


async def test_a_failing_write_never_changes_the_poll(database: Database) -> None:
    """Nothing of a failed write is remembered: the next poll records every item."""
    suite, registry = await registry_of()
    await run_scenario("sec-inc-48213", suite=suite)
    service = detection(database, registry)
    service.bronze = Broken()
    before = dropped(DEFENDER)

    report = await service.poll_once()
    assert [(o.action, o.ticket_id) for o in report.outcomes] == [
        (IngestAction.CREATED, SEC_INC_48213)
    ]
    async with database.owner() as session:
        assert await session.get(db.Ticket, SEC_INC_48213) is not None
    assert await bronze_rows(database.owner) == []
    assert dropped(DEFENDER) > before, "counted, by source"

    service.bronze = BronzeWriter(ON)
    await service.poll_once()
    rows = await bronze_rows(database.owner)
    assert len(rows) == len(await fetched(suite, DEFENDER))
    signal = await alert_signal(database, SEC_INC_48213)
    assert {r.id: r for r in rows}[signal.id].outcome is BronzeOutcome.DUPLICATE


async def test_simple_detection_records_each_alerts_event_once_decided(
    database: Database, tmp_path: Path, no_values_in_logs: None
) -> None:
    """The other kinds are ignored at once; the rules' events wait for their decision,
    except the one whose decision failed. Once decided, each alert's item is recorded under
    its signal's id with its event's payload, and every other rules' event as ignored."""
    await use_builtin(database.owner)
    suite, registry = await registry_of()
    await run_scenario("sec-inc-48213", suite=suite)
    failing_at = datetime.now(UTC) - timedelta(minutes=3)
    suite.defender_endpoint.emit(
        "evt-tap-failed", "device_event", failing_at, [demo.LAPTOP], {"actionType": MARKER}
    )
    async with database.owner() as session, session.begin():
        session.add(
            db.Decision(
                id=uuid.uuid4(),
                point=DecisionPoint.DETECTION_RULES,
                subject=simple.subject_of(DEFENDER, "evt-tap-failed"),
                status=DecisionStatus.FAILED,
                requested_at=failing_at,
                decided_at=failing_at,
                fallback_reason=FallbackReason.NO_FLOW,
                attempts=1,
                testing=False,
            )
        )
    service = detection(database, registry)
    events = [(DEFENDER, e) for e in await fetched(suite, DEFENDER)]
    events += [(ENTRA, e) for e in await fetched(suite, ENTRA)]
    rules = {(c, e.id) for c, e in events if service.simple.reads(c, e.kind)}

    first = await service.poll_once()
    assert first.outcomes == []
    rows = {r.transport_id: r for r in await bronze_rows(database.owner)}
    assert set(rows) == {e.id for c, e in events if (c, e.id) not in rules} | {"evt-tap-failed"}
    failed = rows["evt-tap-failed"]
    assert (failed.outcome, failed.reason) == (BronzeOutcome.REJECTED, REJECTED_DECISION)
    assert failed.id == event_item_id(DEFENDER, "evt-tap-failed")
    assert all(
        r.outcome is BronzeOutcome.IGNORED for k, r in rows.items() if k != failed.transport_id
    )

    assert (
        await decision_runner(database.sessions, tmp_path).decide_pending(
            DecisionPoint.DETECTION_RULES
        )
        == 5
    )
    report = await service.poll_once()
    assert [(o.alert_key.split(":")[1], o.action) for o in report.outcomes] == [
        ("vs-builtin-0001", IngestAction.CREATED),
        ("vs-builtin-0002", IngestAction.ATTACHED),
        ("vs-builtin-0003", IngestAction.ATTACHED),
    ]
    stored = await bronze_rows(database.owner)
    async with database.owner() as session, session.begin():
        await system_scope(session)
        signals = list(
            await session.scalars(select(db.Signal).where(db.Signal.ticket_id == SEC_INC_48213))
        )
        found = await lineage_rows(session, [s.id for s in signals])
    assert len(signals) == 3
    by_id = {r.id: r for r in stored}
    for signal in signals:
        item = by_id[signal.id]
        assert item.outcome is BronzeOutcome.EMITTED
        assert item.source_id == signal.source_id
        assert signal.external_id.endswith(f":{item.source_id}:{item.transport_id}")
    assert {r["id"] for r in found} == {s.id for s in signals}
    alerting = {(by_id[s.id].source_id, by_id[s.id].transport_id) for s in signals}
    for connector_id, event_id in rules - alerting - {(DEFENDER, failed.transport_id)}:
        quiet = by_id[event_item_id(connector_id, event_id)]
        assert quiet.outcome is BronzeOutcome.IGNORED
    assert len(stored) == len(events) - len(alerting) + len(signals)

    again = await service.poll_once()
    assert {o.action for o in again.outcomes} == {IngestAction.DUPLICATE}
    assert ids(await bronze_rows(database.owner)) == ids(stored)


async def story_latency(database: Database, bronze: BronzeSettings) -> float:
    """Seconds from the simulator's Defender alert to the committed SEC-INC-48213, with
    the poller at the worker's 2 s cadence (as VS-020's acceptance test).

    Late in the full suite the process holds millions of objects, and one full garbage
    collection pauses it for about 2 s: as long as the tolerance of the test. Collect and
    freeze what exists before timing, so the measurement is of detection, not of the
    collector."""
    suite, registry = await registry_of()
    service = detection(database, registry, bronze)
    raised: list[float] = []

    def on_step(record: StepRecord) -> None:
        if record.title == "Defender alert raised":
            raised.append(time.monotonic())

    gc.collect()
    gc.freeze()
    stop = asyncio.Event()
    poller = asyncio.create_task(service.run(stop))
    found: float | None = None
    try:
        await run_scenario("sec-inc-48213", speed=600, suite=suite, on_step=on_step)
        for _ in range(200):
            async with database.owner() as session:
                if await session.get(db.Ticket, SEC_INC_48213) is not None:
                    found = time.monotonic()
                    break
            await asyncio.sleep(0.05)
    finally:
        stop.set()
        await poller
        gc.unfreeze()
    assert raised
    assert found is not None
    return found - raised[0]


async def test_the_story_is_detected_as_fast_with_the_tap() -> None:
    """The detection latency of the simulator story is unchanged: within one poll (2 s)
    of the latency without the tap, and under VS-020's 5 s either way."""
    latencies: dict[bool, float] = {}
    for enabled, bronze in ((False, OFF), (True, ON)):
        with fresh_database() as url:
            async for database in open_database(url):
                async with database.owner() as session, session.begin():
                    await session.execute(text("SELECT setval('ticket_number_seq', 48213, false)"))
                latencies[enabled] = await story_latency(database, bronze)
                if enabled:
                    assert await bronze_rows(database.owner)
    poll = DetectionSettings().poll_seconds
    assert latencies[True] < 5.0
    assert latencies[False] < 5.0
    assert abs(latencies[True] - latencies[False]) < poll
