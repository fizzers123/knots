"""The intake writes Bronze (LY-011, ADR 0019 section 3.1): exactly the committed items,
in the batch's transaction, behind a savepoint that never fails the batch.

Every test runs on a fresh database (``bronze_support``) as ``app_rw`` under row level
security, and fails if a payload marker reaches a log line.
"""

import hashlib
import json
import logging
import uuid
from collections.abc import AsyncIterator, Iterator, MutableMapping, Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import cast

import pytest
import structlog
from prometheus_client import REGISTRY
from pydantic import JsonValue
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.sources.mock import DefenderXdrSource
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.flows import FlowEnvironment, FlowStage, FlowVersionStatus
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_db import models as db
from vibesoar_layers.bronze import BronzeItem, BronzeWriter, WriteReport
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.signals import normalisers, store
from vibesoar_worker.signals.intake import (
    BatchHeld,
    DecidedBatch,
    ProdChanged,
)
from vibesoar_worker.signals.normalisers import Normaliser, Outcome, Status

from .bronze_support import (
    MARKERS,
    OFF,
    ON,
    Clock,
    Database,
    bronze_rows,
    fresh_database,
    ids,
    make_intake,
    near_now,
    new_id,
    only,
    open_database,
    publish,
    system_scope,
    xdr_alert,
)

XDR = "defender-xdr"


@pytest.fixture
async def database() -> AsyncIterator[Database]:
    with fresh_database() as url:
        async for opened in open_database(url):
            yield opened


@pytest.fixture
def clock() -> Clock:
    return near_now()


@pytest.fixture(autouse=True)
def builtin_normalisers() -> Iterator[None]:
    normalisers.reset()
    yield
    normalisers.reset()


@pytest.fixture(autouse=True)
def no_values_in_logs(caplog: pytest.LogCaptureFixture) -> Iterator[None]:
    caplog.set_level(logging.INFO)
    entries: list[MutableMapping[str, object]]
    with structlog.testing.capture_logs() as entries:
        yield
    lines = [repr(e) for e in entries] + [r.getMessage() for r in caplog.records]
    leaked = sorted({m for m in MARKERS for line in lines if m in line})
    assert not leaked, f"values in logs: {leaked}"


def metric(name: str, **labels: str) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


def sha(payload: object) -> str:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode()).hexdigest()


class RawSource(DefenderXdrSource):
    """Defender XDR that also hands the intake items no ``ConnectorEvent`` validates."""

    broken: tuple[object, ...] = ({"id": "", "kind": "alert"}, {"kind": 7})

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        good = await super().fetch_events(since)
        return cast(list[ConnectorEvent], [*good, *self.broken])


def raw_xdr(clock: Clock) -> RawSource:
    return RawSource(now=clock, generate=False, scheduled_outages=False)


def deep(levels: int) -> dict[str, JsonValue]:
    value: dict[str, JsonValue] = {"leaf": MARKERS[0]}
    for _ in range(levels):
        value = {"n": value}
    return value


async def test_bronze_holds_exactly_the_committed_items(database: Database, clock: Clock) -> None:
    """The batch: a good alert, a duplicate (the same alert id), one the normaliser
    rejects (``schema``), one from the future, an oversize and a too deep one. Bronze
    never holds the transport rejects: the two raw items, the oversize and the too deep
    one. A signal and its Bronze item share the id, and every row has the source's
    ceiling as its classification."""
    source = raw_xdr(clock)
    at = clock.advance(seconds=-30)
    broken = xdr_alert("da-broken", at)
    del broken["severity"]
    good, dup = xdr_alert("da-good", at), xdr_alert("da-good", at)
    publish(source, good, at, "x-good")
    publish(source, dup, at + timedelta(seconds=1), "x-dup")
    publish(source, broken, at, "x-broken")
    publish(source, xdr_alert("da-future", at + timedelta(hours=2)), at, "x-future")
    publish(source, xdr_alert("da-huge", at, pad="x" * 70_000), at, "x-huge")
    publish(source, xdr_alert("da-deep", at, nested=deep(30)), at, "x-deep")
    clock.advance(seconds=30)
    intake = make_intake(database.sessions, {XDR: source}, clock, ON)

    [report] = await intake.poll_once()

    assert report.rejections == {
        "transport_schema": 2,
        "schema": 1,
        "future": 1,
        "oversize": 1,
        "too_deep": 1,
    }
    rows = {r.transport_id: r for r in await bronze_rows(database.owner)}
    assert sorted(rows) == ["x-broken", "x-dup", "x-future", "x-good"]
    assert {k: (r.outcome, r.reason) for k, r in rows.items()} == {
        "x-good": (BronzeOutcome.EMITTED, None),
        "x-dup": (BronzeOutcome.DUPLICATE, None),
        "x-broken": (BronzeOutcome.REJECTED, "schema"),
        "x-future": (BronzeOutcome.REJECTED, "future"),
    }
    stored_ids = {str(s.id) for s in await signals(database)}
    assert str(rows["x-good"].id) in stored_ids
    assert rows["x-good"].payload_sha256 == sha(good)
    assert rows["x-good"].payload == json.dumps(
        good, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    for row in rows.values():
        assert row.classification is Classification.CONFIDENTIAL
        assert row.step is BronzeStep.BUILTIN
        assert (row.flow_id, row.flow_version, row.connector_version) == (None, None, None)
        assert row.received_at == clock.at
        assert row.testing is False
    assert metric("knots_bronze_rows_total", source=XDR, outcome="emitted") >= 1


async def test_a_reread_is_not_stored_twice_and_a_second_poll_adds_nothing(
    database: Database, clock: Clock
) -> None:
    """The event sent twice is refetched twice: once within the batch, once as a stored
    signal."""
    suite = build_sources(now=clock, generate=False)
    at = clock.advance(seconds=-60)
    first_id = new_id("x")
    publish(suite.defender_xdr, xdr_alert(new_id("da"), at), at, first_id)
    clock.advance(seconds=60)
    intake = make_intake(database.sessions, only(suite, XDR), clock, ON)
    await intake.poll_once()
    await intake.poll_once()
    event = ConnectorEvent(
        id=first_id, kind="alert", occurred_at=at, payload=xdr_alert("da-other", at)
    )
    again = await intake.ingest(XDR, [event, event], received_at=lambda _e: clock.at)

    assert again.refetched == 2
    assert ids(await bronze_rows(database.owner)) == [first_id]


async def test_a_held_batch_is_absent_until_it_is_committed(
    database: Database, clock: Clock
) -> None:
    """The item is recorded when it is finally committed."""
    builtin = normalisers.normaliser_for(XDR)
    assert builtin is not None
    holding = Holding(builtin)
    normalisers.register(holding)
    suite = build_sources(now=clock, generate=False)
    at = clock.advance(seconds=-10)
    held_id = new_id("x")
    publish(suite.defender_xdr, xdr_alert(new_id("da"), at), at, held_id)
    clock.advance(seconds=10)
    intake = make_intake(database.sessions, only(suite, XDR), clock, ON)

    [held] = await intake.poll_once()
    assert held.error is not None
    assert held.error.startswith("BatchHeld")
    assert await bronze_rows(database.owner) == []
    assert await cursor(database) is None

    holding.fail = False
    clock.advance(seconds=60)
    [released] = await intake.poll_once()
    assert released.stored == 1
    [row] = await bronze_rows(database.owner)
    assert row.transport_id == held_id
    assert row.received_at == clock.at


async def test_the_flow_version_that_decided_and_its_rejections_are_recorded(
    database: Database, clock: Clock
) -> None:
    """``x-late``: the flow emitted it, the intake's own check rejected it."""
    builtin = normalisers.normaliser_for(XDR)
    assert builtin is not None
    flow = Deciding(builtin, ignore={"x-noise"}, reject={"x-bad": "flow_rejected"})
    normalisers.register(flow)
    suite = build_sources(now=clock, generate=False)
    at = clock.advance(seconds=-10)
    for event_id in ("x-ok", "x-noise", "x-bad"):
        publish(suite.defender_xdr, xdr_alert(f"da-{event_id}", at), at, event_id)
    publish(suite.defender_xdr, xdr_alert("da-late", at + timedelta(hours=3)), at, "x-late")
    clock.advance(seconds=10)
    intake = make_intake(database.sessions, only(suite, XDR), clock, ON)

    await intake.poll_once()

    rows = {r.transport_id: r for r in await bronze_rows(database.owner)}
    assert {
        k: (r.outcome, r.reason, r.step, r.flow_id, r.flow_version) for k, r in rows.items()
    } == {
        "x-ok": (BronzeOutcome.EMITTED, None, BronzeStep.FLOW, XDR, 4),
        "x-noise": (BronzeOutcome.IGNORED, None, BronzeStep.FLOW, XDR, 4),
        "x-bad": (BronzeOutcome.REJECTED, "flow_rejected", BronzeStep.FLOW, XDR, 4),
        "x-late": (BronzeOutcome.REJECTED, "future", BronzeStep.BUILTIN, None, None),
    }
    assert flow.record_origins_seen == [True]


async def test_portal_is_never_recorded_and_staff_reports_are(
    database: Database, clock: Clock
) -> None:
    """A reported mail is mail content: ``cid`` (LAYERS L6)."""
    ticket_id = await add_ticket(database)
    intake = make_intake(database.sessions, {}, clock, ON, correlate=False)
    at = clock.at - timedelta(minutes=1)
    portal = ConnectorEvent(
        id=f"portal:{new_id('r')}",
        kind="portal_report",
        occurred_at=at,
        payload={
            "reportId": str(uuid.uuid4()),
            "submittedAt": at.isoformat(),
            "submittedBy": "jmeier",
            "category": "phishing",
        },
    )
    mail = ConnectorEvent(
        id=f"report-phishing:{new_id('r')}",
        kind="reported_mail",
        occurred_at=at,
        payload=reported_mail(at),
    )

    for source_id, event in (("portal", portal), ("report-phishing", mail)):
        done = await intake.ingest(
            source_id, [event], received_at=lambda _e: clock.at, link_ticket_id=ticket_id
        )
        assert done.stored == 1

    [row] = await bronze_rows(database.owner)
    assert (row.source_id, row.transport_id) == ("report-phishing", mail.id)
    assert row.classification is Classification.CID


class FailingWriter(BronzeWriter):
    """A Bronze write that fails in the database itself after writing part of its rows."""

    async def write(
        self, session: AsyncSession, items: Sequence[BronzeItem], *, now: datetime | None = None
    ) -> WriteReport:
        await super().write(session, items, now=now)
        await session.execute(select(func.sqrt(-1)))
        return WriteReport()


async def test_a_failing_bronze_write_never_fails_or_changes_the_batch(
    database: Database, clock: Clock
) -> None:
    """The cursor is saved in the same transaction; Bronze is rolled back to the
    savepoint."""
    suite = build_sources(now=clock, generate=False)
    at = clock.advance(seconds=-10)
    publish(suite.defender_xdr, xdr_alert(new_id("da"), at), at, new_id("x"))
    publish(suite.defender_xdr, xdr_alert(new_id("da"), at), at, new_id("x"))
    clock.advance(seconds=10)
    intake = make_intake(database.sessions, only(suite, XDR), clock, ON)
    intake.bronze = FailingWriter(ON)
    before = metric("knots_bronze_dropped_total", source=XDR, reason="write_failed")

    [report] = await intake.poll_once()

    assert (report.stored, report.error) == (2, None)
    assert len(await signals(database)) == 2
    assert await cursor(database) is not None
    assert await bronze_rows(database.owner) == []
    assert metric("knots_bronze_dropped_total", source=XDR, reason="write_failed") == before + 2


async def test_bronze_off_writes_nothing(database: Database, clock: Clock) -> None:
    suite = build_sources(now=clock, generate=False)
    at = clock.advance(seconds=-10)
    publish(suite.defender_xdr, xdr_alert(new_id("da"), at), at, new_id("x"))
    clock.advance(seconds=10)
    intake = make_intake(database.sessions, only(suite, XDR), clock, OFF)

    [report] = await intake.poll_once()

    assert intake.bronze_enabled is False
    assert metric("knots_bronze_enabled") == 0
    assert report.stored == 1
    assert await bronze_rows(database.owner) == []
    assert make_intake(database.sessions, {}, clock, ON).bronze_enabled is True
    assert metric("knots_bronze_enabled") == 1


async def test_the_budget_keeps_metadata_and_hash(database: Database, clock: Clock) -> None:
    suite = build_sources(now=clock, generate=False)
    at = clock.advance(seconds=-10)
    big = [xdr_alert(new_id("da"), at, pad="y" * 40_000) for _ in range(30)]
    for payload in big:
        publish(suite.defender_xdr, payload, at, new_id("x"))
    clock.advance(seconds=10)
    tight = BronzeSettings(enabled=True, max_bytes_per_source_day=1024**2)
    intake = make_intake(database.sessions, only(suite, XDR), clock, tight, correlate=False)
    before = metric("knots_bronze_dropped_total", source=XDR, reason="budget")

    [report] = await intake.poll_once()

    rows = await bronze_rows(database.owner)
    assert report.stored == len(rows) == 30
    dropped = [r for r in rows if r.payload is None]
    assert dropped
    assert all(r.payload_sha256 and r.payload_bytes > 40_000 for r in dropped)
    assert metric("knots_bronze_dropped_total", source=XDR, reason="budget") == before + len(
        dropped
    )


async def test_reprocessed_marks_origins_and_never_writes_bronze_or_a_cursor(
    database: Database, clock: Clock
) -> None:
    """The flow records no origins; the intake records them, marked ``reprocessed``."""
    await add_flow_version(database, XDR, 4)
    builtin = normalisers.normaliser_for(XDR)
    assert builtin is not None
    flow = Deciding(builtin)
    normalisers.register(flow)
    intake = make_intake(database.sessions, {}, clock, ON, correlate=False)
    at = clock.at - timedelta(minutes=5)
    event = ConnectorEvent(
        id=new_id("x"), kind="alert", occurred_at=at, payload=xdr_alert(new_id("da"), at)
    )

    with pytest.raises(ValueError, match="cursor"):
        await intake.ingest(
            XDR,
            [event],
            received_at=lambda _e: clock.at,
            reprocessed=True,
            cursor=store.CursorUpdate(at, frozenset()),
        )
    report = await intake.ingest(XDR, [event], received_at=lambda _e: clock.at, reprocessed=True)

    assert report.stored == 1
    assert flow.record_origins_seen == [False]
    async with database.owner() as session, session.begin():
        await system_scope(session)
        origins = list(await session.scalars(select(db.SignalFlowOrigin)))
    assert [(str(o.signal_id), o.flow_id, o.version, o.reprocessed) for o in origins] == [
        (report.signal_ids[0], XDR, 4, True)
    ]
    assert await bronze_rows(database.owner) == []
    assert await cursor(database) is None


async def test_a_reprocessed_batch_not_decided_by_the_approved_version_stores_nothing(
    database: Database, clock: Clock
) -> None:
    """ADR 0019 3.7: a reprocessed batch the built-in fallback or another version decided
    (PROD changed mid-run) is refused before its transaction: no signal, no origin. First
    the built-in normaliser decides (the flow was disabled or rolled back), then version 4
    decides while the run approved version 3 (another version was promoted)."""
    await add_flow_version(database, XDR, 4)
    intake = make_intake(database.sessions, {}, clock, ON, correlate=False)
    at = clock.at - timedelta(minutes=5)

    def alert() -> ConnectorEvent:
        return ConnectorEvent(
            id=new_id("x"), kind="alert", occurred_at=at, payload=xdr_alert(new_id("da"), at)
        )

    with pytest.raises(ProdChanged):
        await intake.ingest(XDR, [alert()], received_at=lambda _e: clock.at, reprocessed=True)
    with pytest.raises(ProdChanged):
        await intake.ingest(
            XDR,
            [alert()],
            received_at=lambda _e: clock.at,
            reprocessed=True,
            approved_flow=(XDR, 4),
        )
    builtin = normalisers.normaliser_for(XDR)
    assert builtin is not None
    normalisers.register(Deciding(builtin))
    with pytest.raises(ProdChanged):
        await intake.ingest(
            XDR,
            [alert()],
            received_at=lambda _e: clock.at,
            reprocessed=True,
            approved_flow=(XDR, 3),
        )
    assert await signals(database) == []
    async with database.owner() as session, session.begin():
        await system_scope(session)
        assert list(await session.scalars(select(db.SignalFlowOrigin))) == []

    report = await intake.ingest(
        XDR, [alert()], received_at=lambda _e: clock.at, reprocessed=True, approved_flow=(XDR, 4)
    )
    assert report.stored == 1
    async with database.owner() as session, session.begin():
        await system_scope(session)
        origins = list(await session.scalars(select(db.SignalFlowOrigin)))
    assert [(o.flow_id, o.version, o.reprocessed) for o in origins] == [(XDR, 4, True)]


class Deciding:
    """A stand-in for the source's PROD flow (version 4) over the built-in normaliser."""

    def __init__(
        self,
        builtin: Normaliser,
        *,
        ignore: frozenset[str] | set[str] = frozenset(),
        reject: dict[str, str] | None = None,
    ) -> None:
        self.builtin = builtin
        self.ignore = set(ignore)
        self.reject = dict(reject or {})
        self.record_origins_seen: list[bool] = []

    @property
    def source_id(self) -> str:
        return self.builtin.source_id

    def normalise(self, batch: Sequence[ConnectorEvent]) -> list[Outcome]:
        return self.decide(batch, hold=False).outcomes

    def decide(
        self, batch: Sequence[ConnectorEvent], *, hold: bool, record_origins: bool = True
    ) -> DecidedBatch:
        del hold
        self.record_origins_seen.append(record_origins)
        outcomes: list[Outcome] = []
        for event, outcome in zip(batch, self.builtin.normalise(batch), strict=True):
            if event.id in self.ignore:
                outcomes.append(Outcome(event.id, Status.IGNORED))
            elif event.id in self.reject:
                outcomes.append(Outcome(event.id, Status.REJECTED, reason=self.reject[event.id]))
            else:
                outcomes.append(outcome)
        return DecidedBatch(outcomes, flow_id=XDR, flow_version=4, run_id=uuid.uuid4())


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


async def signals(database: Database) -> list[db.Signal]:
    async with database.owner() as session, session.begin():
        await system_scope(session)
        return list(await session.scalars(select(db.Signal)))


async def cursor(database: Database) -> db.SignalSourceCursor | None:
    async with database.owner() as session, session.begin():
        found: db.SignalSourceCursor | None = await session.scalar(
            select(db.SignalSourceCursor).where(db.SignalSourceCursor.source_id == XDR)
        )
        return found


async def add_flow_version(database: Database, flow_id: str, version: int) -> None:
    """A flow version row (what origins and canary runs reference)."""
    at = datetime(2026, 10, 1, 12, tzinfo=UTC)
    async with database.owner() as session, session.begin():
        await session.merge(db.User(id="admin1", display_name="admin1", roles=["platform_admin"]))
        session.add(
            db.Flow(
                id=flow_id,
                name=f"{flow_id} flow",
                stage=FlowStage.NORMALISE,
                source_id=flow_id,
                repository_path=f"flows/{flow_id}/",
                enabled=False,
            )
        )
        await session.flush()
        session.add(
            db.FlowVersion(
                flow_id=flow_id,
                version=version,
                commit_sha="a" * 40,
                branch="main",
                notebook_sha256="b" * 64,
                test_sha256="c" * 64,
                author_id="admin1",
                committed_at=at,
                test_passed=True,
                tests_run=3,
                tests_failed=0,
                coverage_percent=Decimal(100),
                test_ran_at=at,
                environment=FlowEnvironment.TEST,
                deployed_by="admin1",
                deployed_at=at,
                status=FlowVersionStatus.IN_TEST,
            )
        )


async def add_ticket(
    database: Database, ticket_id: str = "SEC-RPT-0001", *, created_at: datetime | None = None
) -> str:
    async with database.owner() as session, session.begin():
        await session.execute(
            insert(db.AssignmentGroup)
            .values(id="soc-l1", name="SOC L1", capability="detection")
            .on_conflict_do_nothing()
        )
        session.add(
            db.Ticket(
                id=ticket_id,
                type="security_report",
                title="Security report",
                state="new",
                priority="medium",
                classification="internal",
                assignment_group_id="soc-l1",
                **({"created_at": created_at} if created_at is not None else {}),
            )
        )
    return ticket_id


def reported_mail(at: datetime, message: str | None = None) -> dict[str, JsonValue]:
    return {
        "messageId": f"<{message or uuid.uuid4().hex}@invoices-portal.example>",
        "reportedBy": "jmeier@privatbank.example",
        "reportedAt": at.isoformat(),
        "original": {
            "from": "billing@invoices-portal.example",
            "subject": f"Outstanding invoice {MARKERS[0]}",
        },
        "verdictHint": "phish",
    }
