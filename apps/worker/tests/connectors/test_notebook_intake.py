"""The signal intake on Bronze notebooks (NB-021, ND3, ND5): the same batches through
``content`` (today's declarative connector) and ``notebooks`` (a real intake kernel, every
item sealed first) store the same signals, counters, cursors, origins, work items, outbox
events and entities, row for row; the intake delivers the sealed set, never the
notebook's list; a cursor beyond the sealed items is refused; each processed item's
outcome goes to ``bronze_outcomes`` and no second Bronze row is written."""

import json
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from vibesoar_connector_sdk import Connector, ConnectorEvent
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.sources import SourceSuite
from vibesoar_db.rls import system_sessions
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker import connectors
from vibesoar_worker.connectors.notebooks import NotebookConnector, NotebookRuntime
from vibesoar_worker.detection.signals import SignalCorrelator
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.intake import BatchHeld, IntakeSettings, SignalIntake
from vibesoar_worker.signals.normalisers import Normaliser, Outcome
from vibesoar_worker.signals.runtime import FLOORS, LABELS

from .notebook_support import (
    app_rw,
    content_loader,
    fed_world,
    fresh_database,
    needs_sandbox,
    notebook_loader,
    rows,
    write_capabilities,
)
from .support import NOW

pytestmark = needs_sandbox

XDR: Final = "defender-xdr"
TABLES: Final[Mapping[str, str]] = {
    "signals": "SELECT * FROM signals ORDER BY id",
    "signal_intake_counters": (
        "SELECT * FROM signal_intake_counters ORDER BY source_id, bucket_start"
    ),
    "signal_source_cursors": (
        "SELECT source_id, cursor_at, boundary_ids FROM signal_source_cursors ORDER BY source_id"
    ),
    "signal_flow_origins": (
        "SELECT signal_id, flow_id, version, run_id, reprocessed FROM signal_flow_origins "
        "ORDER BY signal_id"
    ),
    "tickets": "SELECT * FROM tickets ORDER BY id",
    "ticket_tags": "SELECT ticket_id, tag_id FROM ticket_tags ORDER BY ticket_id, tag_id",
    "outbox": (
        "SELECT event_type, aggregate_type, aggregate_id, actor_id, payload "
        "FROM outbox ORDER BY aggregate_type, aggregate_id, event_type, payload::text"
    ),
    "entities": "SELECT id, kind, display_name, attributes, sources FROM entities ORDER BY id",
}
"""The tables compared; the columns the database fills itself (``now()``, random ids)
are left out."""


@pytest.fixture(autouse=True)
def builtin_normalisers() -> Iterator[None]:
    normalisers.reset()
    yield
    normalisers.reset()


def deep(levels: int) -> dict[str, JsonValue]:
    value: dict[str, JsonValue] = {"leaf": "x"}
    for _ in range(levels):
        value = {"n": value}
    return value


def xdr_alert(alert_id: str, at: datetime, **extra: JsonValue) -> dict[str, JsonValue]:
    payload: dict[str, JsonValue] = {
        "id": alert_id,
        "title": "Credential stealer activity detected",
        "severity": "high",
        "category": "CredentialAccess",
        "firstActivityDateTime": at.isoformat(),
        "createdDateTime": at.isoformat(),
        "mitreTechniques": ["T1555.003"],
        "evidence": [
            {
                "@odata.type": "#microsoft.graph.security.deviceEvidence",
                "deviceDnsName": demo.LAPTOP_FQDN,
            },
            {
                "@odata.type": "#microsoft.graph.security.userEvidence",
                "userAccount": {"accountName": "jmeier", "domainName": "PRIVATBANK"},
            },
        ],
    }
    payload.update(extra)
    return payload


def publish(
    sources: SourceSuite, payload: dict[str, JsonValue], at: datetime, event_id: str
) -> None:
    sources.get(XDR).publish("alert", json.loads(json.dumps(payload)), at=at, event_id=event_id)


def first_batch(sources: SourceSuite) -> None:
    at = NOW - timedelta(minutes=40)
    broken = xdr_alert("da-nb-broken", at)
    del broken["severity"]
    publish(sources, xdr_alert("da-nb-good", at), at, "nb-good")
    publish(sources, xdr_alert("da-nb-good", at), at + timedelta(seconds=2), "nb-dup")
    publish(sources, broken, at, "nb-broken")
    publish(sources, xdr_alert("da-nb-future", at + timedelta(hours=3)), at, "nb-future")
    publish(sources, xdr_alert("da-nb-huge", at, pad="x" * 70_000), at, "nb-huge")
    publish(sources, xdr_alert("da-nb-deep", at, nested=deep(25)), at, "nb-deep")
    for n in range(3):
        moment = at + timedelta(minutes=5 + n)
        publish(sources, xdr_alert(f"da-nb-{n}", moment), moment, f"nb-{n}")


def second_batch(sources: SourceSuite) -> None:
    for n in range(3, 6):
        moment = NOW - timedelta(minutes=20 - n)
        publish(sources, xdr_alert(f"da-nb-{n}", moment), moment, f"nb-{n}")


@dataclass
class Clock:
    at: datetime

    def __call__(self) -> datetime:
        return self.at


def make_intake(engine: AsyncEngine, source: Connector, clock: Clock) -> SignalIntake:
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    return SignalIntake(
        sessions,
        {XDR: source},
        correlator=SignalCorrelator(sessions, labels=LABELS, now=clock),
        settings=IntakeSettings(breaker_failures=1000, read_timeout_seconds=20),
        floors=FLOORS,
        now=clock,
        bronze=BronzeSettings(enabled=True),
    )


async def snapshot(engine: AsyncEngine) -> dict[str, list[dict[str, JsonValue]]]:
    return {name: await rows(engine, query) for name, query in TABLES.items()}


def xdr_of(loader: connectors.ConnectorLoader) -> Connector:
    return loader.sources()[connectors.SOURCE_ORDER.index(XDR)]


async def run(source: Connector, engine: AsyncEngine, sources: SourceSuite) -> None:
    """Two batches, then a poll that reads the boundary items again and stores nothing new."""
    clock = Clock(NOW)
    intake = make_intake(engine, source, clock)
    first_batch(sources)
    [report] = await intake.poll_once()
    assert report.error is None, report.error
    second_batch(sources)
    clock.at = NOW + timedelta(seconds=5)
    [report] = await intake.poll_once()
    assert report.error is None, report.error
    clock.at = NOW + timedelta(seconds=10)
    [again] = await intake.poll_once()
    assert again.stored == 0


async def test_content_and_notebooks_store_the_same_rows(
    tmp_path: Path, secrets_file: Path
) -> None:
    """Bronze on notebooks: the broker's seals, one outcome per processed item, no row of
    the intake's own; the transport rejects are sealed without outcome."""
    root = write_capabilities(tmp_path / "capabilities", [XDR])
    with fresh_database() as content_url, fresh_database() as notebooks_url:
        content_engine, notebooks_engine = app_rw(content_url), app_rw(notebooks_url)
        runtime: NotebookRuntime | None = None
        try:
            today = fed_world(secrets_file, tmp_path)
            await run(
                xdr_of(content_loader(secrets_file, today.transport)), content_engine, today.sources
            )
            world = fed_world(secrets_file, tmp_path)
            loader, runtime = notebook_loader(secrets_file, world.transport, root, notebooks_engine)
            source = xdr_of(loader)
            assert isinstance(source, NotebookConnector)
            await run(source, notebooks_engine, world.sources)

            expected, got = await snapshot(content_engine), await snapshot(notebooks_engine)
            assert expected["signals"], "the scenario stores signals"
            assert expected["signal_intake_counters"]
            for table in TABLES:
                assert got[table] == expected[table], table

            sealed = await rows(
                notebooks_engine,
                "SELECT e.transport_id, e.step, e.reason, o.outcome, o.reason AS why, o.step "
                "AS decider FROM bronze_events e LEFT JOIN bronze_outcomes o ON "
                "o.received_at = e.received_at AND o.item_id = e.id ORDER BY e.transport_id",
            )
            assert {r["step"] for r in sealed} == {"intake"}
            by_id = {str(r["transport_id"]): r for r in sealed}
            assert by_id["nb-huge"]["reason"] == "oversize"
            assert by_id["nb-deep"]["reason"] == "too_deep"
            assert by_id["nb-huge"]["outcome"] is None
            assert by_id["nb-deep"]["outcome"] is None
            assert by_id["nb-good"]["outcome"] == "emitted"
            assert by_id["nb-good"]["decider"] == "builtin"
            assert by_id["nb-broken"]["outcome"] == "rejected"
            assert by_id["nb-future"]["outcome"] == "rejected"
            assert by_id["nb-future"]["why"] == "future"
            for n in range(6):
                assert by_id[f"nb-{n}"]["outcome"] == "emitted", n
            outcomes = await rows(notebooks_engine, "SELECT count(*) AS n FROM bronze_outcomes")
            processed = [r for r in sealed if r["reason"] is None]
            assert outcomes[0]["n"] == len({r["transport_id"] for r in processed})
        finally:
            if runtime is not None:
                await runtime.aclose()
            await content_engine.dispose()
            await notebooks_engine.dispose()


HALF: Final = """import knots

items = knots.fetch("alerts_v2", since=knots.cursor())
half = list(items)[: len(items) // 2]
if half:
    knots.advance(half[-1]["record"]["occurredAt"])
"""

A_DAY_AHEAD: Final = """import knots
from datetime import datetime, timedelta

items = knots.fetch("alerts_v2", since=knots.cursor())
times = [i["record"]["occurredAt"] for i in items if i["record"] is not None]
if times:
    newest = datetime.fromisoformat(max(times).replace("Z", "+00:00"))
    try:
        knots.advance((newest + timedelta(days=1)).isoformat())
    except Exception:
        pass
"""


async def _one_source(
    tmp_path: Path, secrets_file: Path, url: str, code: str
) -> tuple[SignalIntake, NotebookRuntime, SourceSuite, AsyncEngine, Clock]:
    root = write_capabilities(tmp_path / "capabilities", [XDR], code={f"bronze-{XDR}": code})
    engine = app_rw(url)
    world = fed_world(secrets_file, tmp_path)
    loader, runtime = notebook_loader(secrets_file, world.transport, root, engine)
    clock = Clock(NOW)
    return make_intake(engine, xdr_of(loader), clock), runtime, world.sources, engine, clock


async def test_a_notebook_that_keeps_half_still_delivers_every_sealed_item(
    tmp_path: Path, secrets_file: Path
) -> None:
    """All of them are stored, not the notebook's half, and the cursor is the newest item."""
    with fresh_database() as url:
        intake, runtime, sources, engine, _clock = await _one_source(
            tmp_path, secrets_file, url, HALF
        )
        try:
            for n in range(6):
                moment = NOW - timedelta(minutes=30 - n)
                publish(sources, xdr_alert(f"da-half-{n}", moment), moment, f"half-{n}")
            [report] = await intake.poll_once()
            assert report.error is None, report.error
            assert report.stored == 6
            [cursor] = await rows(engine, "SELECT cursor_at FROM signal_source_cursors")
            assert cursor["cursor_at"] == NOW - timedelta(minutes=25)
            decided = await rows(engine, "SELECT count(*) AS n FROM bronze_outcomes")
            assert decided[0]["n"] == 6
        finally:
            await runtime.aclose()
            await engine.dispose()


async def test_a_cursor_a_day_ahead_is_refused_and_the_cursor_stays(
    tmp_path: Path, secrets_file: Path
) -> None:
    """The item is sealed, not delivered."""
    with fresh_database() as url:
        intake, runtime, sources, engine, _clock = await _one_source(
            tmp_path, secrets_file, url, A_DAY_AHEAD
        )
        try:
            moment = NOW - timedelta(minutes=30)
            publish(sources, xdr_alert("da-ahead", moment), moment, "ahead")
            [report] = await intake.poll_once()
            assert report.error is not None
            assert report.stored == 0
            assert await rows(engine, "SELECT * FROM signal_source_cursors") == []
            assert await rows(engine, "SELECT * FROM bronze_outcomes") == []
            sealed = await rows(engine, "SELECT transport_id FROM bronze_events")
            assert [r["transport_id"] for r in sealed] == ["ahead"]
        finally:
            await runtime.aclose()
            await engine.dispose()


class Holding:
    """A flow whose run fails as a whole until ``fail`` is cleared (LR-7)."""

    def __init__(self, builtin: Normaliser) -> None:
        self.builtin = builtin
        self.fail = True

    @property
    def source_id(self) -> str:
        return self.builtin.source_id

    def normalise(self, batch: Sequence[ConnectorEvent]) -> list[Outcome]:
        return self.builtin.normalise(batch)

    def normalise_or_hold(self, batch: Sequence[ConnectorEvent]) -> list[Outcome]:
        if self.fail:
            raise BatchHeld("SandboxUnavailable", item_caused=False)
        return self.builtin.normalise(batch)


async def test_a_held_batch_writes_no_outcome_until_it_is_released(
    tmp_path: Path, secrets_file: Path
) -> None:
    """The poll past the retry stores the item; the re-read names the first seal, so there
    is still one row."""
    builtin = normalisers.normaliser_for(XDR)
    assert builtin is not None
    holding = Holding(builtin)
    normalisers.register(holding)
    with fresh_database() as url:
        intake, runtime, sources, engine, clock = await _one_source(
            tmp_path, secrets_file, url, HALF
        )
        try:
            moment = NOW - timedelta(minutes=30)
            publish(sources, xdr_alert("da-held", moment), moment, "held")
            [report] = await intake.poll_once()
            assert report.error is not None
            assert "BatchHeld" in report.error
            assert await rows(engine, "SELECT * FROM bronze_outcomes") == []
            assert len(await rows(engine, "SELECT id FROM bronze_events")) == 1
            holding.fail = False
            clock.at = NOW + timedelta(minutes=10)
            [report] = await intake.poll_once()
            assert report.error is None, report.error
            assert report.stored == 1
            decided = await rows(
                engine,
                "SELECT o.outcome FROM bronze_outcomes o JOIN bronze_events e "
                "ON o.received_at = e.received_at AND o.item_id = e.id",
            )
            assert [r["outcome"] for r in decided] == ["emitted"]
            assert len(await rows(engine, "SELECT id FROM bronze_events")) == 1
        finally:
            await runtime.aclose()
            await engine.dispose()


class SealClock:
    """The seal writer's clock: yesterday for the first poll, then the database's."""

    def __init__(self) -> None:
        self.at: datetime | None = None

    def __call__(self) -> datetime:
        assert self.at is not None
        return self.at


async def test_every_sealed_item_is_accounted_for_also_when_read_again_the_next_day(
    tmp_path: Path, secrets_file: Path
) -> None:
    """NB-023's scan finds no sealed intake item without an outcome: a re-read of items
    behind the cursor on another UTC day (a new seal) takes ``duplicate``; inventory reads
    are sealed as ``request`` rows (on demand, no outcome); a source whose ticks fetch is
    never stale."""
    from vibesoar_worker.kernels import accounting
    from vibesoar_worker.kernels.accounting import AccountingSettings, UnaccountedScanner

    root = write_capabilities(tmp_path / "capabilities", [XDR])
    seals = SealClock()
    with fresh_database() as url:
        engine = app_rw(url)
        world = fed_world(secrets_file, tmp_path)
        loader, runtime = notebook_loader(
            secrets_file, world.transport, root, engine, seal_clock=lambda: seals(), controls=True
        )
        previous = accounting.current()
        try:
            today = datetime.now(UTC) - timedelta(seconds=1)
            seals.at = today - timedelta(days=1)
            for n in range(3):
                moment = NOW - timedelta(minutes=30 - n)
                publish(world.sources, xdr_alert(f"da-day-{n}", moment), moment, f"day-{n}")
            source = xdr_of(loader)
            clock = Clock(NOW)
            intake = make_intake(engine, source, clock)
            [report] = await intake.poll_once()
            assert report.stored == 3
            seals.at = today
            clock.at = NOW + timedelta(seconds=5)
            [again] = await intake.poll_once()
            assert again.error is None
            assert again.stored == 0
            assert isinstance(source, NotebookConnector)
            inventory = await source.fetch_inventory()

            sealed = await rows(
                engine,
                "SELECT e.transport_id, e.step, o.outcome FROM bronze_events e LEFT JOIN "
                "bronze_outcomes o ON o.received_at = e.received_at AND o.item_id = e.id "
                "ORDER BY e.received_at, e.transport_id",
            )
            intake_rows = [r for r in sealed if r["step"] == "intake"]
            assert [r["outcome"] for r in intake_rows][:3] == ["emitted"] * 3
            assert [r["outcome"] for r in intake_rows][3:] == ["duplicate"]
            assert sum(1 for r in sealed if r["step"] == "request") == len(inventory)

            scanner = UnaccountedScanner(
                system_sessions(engine),
                AccountingSettings(after_minutes=1),
                now=lambda: today + timedelta(minutes=20),
            )
            result = await scanner.scan([XDR])
            assert result.unaccounted == {}
            installed = accounting.current()
            assert installed is not None
            assert installed is runtime.accounting
            assert installed.stale.quiet_ticks(XDR) == 0
            assert installed.warnings() == []
        finally:
            accounting.install(previous)
            await runtime.aclose()
            await engine.dispose()


QUIET: Final = """import knots

knots.tick()
"""


async def test_a_notebook_that_stops_fetching_becomes_stale(
    tmp_path: Path, secrets_file: Path
) -> None:
    from vibesoar_worker.kernels import accounting

    previous = accounting.current()
    with fresh_database() as url:
        root = write_capabilities(tmp_path / "capabilities", [XDR], code={f"bronze-{XDR}": QUIET})
        engine = app_rw(url)
        world = fed_world(secrets_file, tmp_path)
        loader, runtime = notebook_loader(
            secrets_file, world.transport, root, engine, controls=True
        )
        try:
            intake = make_intake(engine, xdr_of(loader), Clock(NOW))
            for _ in range(3):
                [report] = await intake.poll_once()
                assert report.error is None
            installed = accounting.current()
            assert installed is not None
            assert installed.warnings() == [f"source_stale:{XDR}"]
        finally:
            accounting.install(previous)
            await runtime.aclose()
            await engine.dispose()
