"""The whole catalog through the real worker, on a throwaway database.

Stories are planted one after the other, as LV-020's reset will: each at the clock's
time, then Defender for Endpoint is polled (VS-020) and every signal source is read once
(the signal intake with its correlator). Each signal or detection story must open exactly
its work item (routed team, priority, title, source), no operator story may open one, and
every signal must get the disposition its story expects. Then the enrichment service
fills each created work item's sections from the same world, after an inventory sync
(host names in titles resolve through the synced CMDB, as in the demo).
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import event, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.context import ContextSection
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus
from vibesoar_contracts.firewall import RuleSnapshot
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import Entity, Provenance, Signal, Ticket
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_demo_stories import LIVE_START, live, load_stories, plant, story_key
from vibesoar_worker.detection.service import DetectionService, DetectionSettings
from vibesoar_worker.detection.signals import SignalCorrelator
from vibesoar_worker.enrichment.pipeline import EnrichmentService
from vibesoar_worker.inventory.service import InventorySync
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake
from vibesoar_worker.signals.runtime import FLOORS, LABELS

from .support import START, has_data

Sessions = async_sessionmaker[AsyncSession]
GAP = timedelta(minutes=31)
DISPOSITIONS = {
    "creates": "correlated",
    "joins": "correlated",
    "new": "new",
    "suppressed": "suppressed",
    "false_positive": "false_positive",
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="module")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_lv011_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        engine = sync_engine(url)
        try:
            with Session(engine) as session, session.begin():
                run_scenario("smoke", session)
        finally:
            engine.dispose()
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[Sessions]:
    """Sessions as ``app_rw``, like the worker in a deployment."""
    owner = async_engine(database_url)
    async with owner.begin() as connection:
        await connection.execute(
            text("SELECT setval('ticket_number_seq', :n, false)"), {"n": LIVE_START}
        )
    await owner.dispose()
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@dataclass
class Clock:
    at: datetime = START

    def __call__(self) -> datetime:
        return self.at


async def system_rows(sessions: Sessions) -> tuple[list[Ticket], list[Signal]]:
    async with sessions() as session, session.begin():
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
        tickets = list(await session.scalars(select(Ticket).order_by(Ticket.created_at)))
        signals = list(await session.scalars(select(Signal)))
    return tickets, signals


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    engine = async_engine(database_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


async def next_number(owner: Sessions, number: int) -> None:
    """What the operators' work items before this one leave behind: the next number."""
    async with owner() as session, session.begin():
        await session.execute(text("SELECT setval('ticket_number_seq', :n, false)"), {"n": number})


async def test_the_catalog_through_the_real_worker(sessions: Sessions, owner: Sessions) -> None:
    """Every story through the real worker, after the smoke seed.

    The Python normalisers come back first: importing ``vibesoar_worker.flows`` (the flow
    tests) swaps in flow normalisers that read the flow store of the configured database.
    Below the live start, the work item stays seeded and its context is planted. A reported
    mail's external id is a hash, so it is checked by the mail entity instead. The declared
    references are noted by the enrichment itself (GP-001). Every rule and zone a network
    section shows (and links) is a node of the graph, and every rule has provenance: rule
    #61 of SEC-INC-48240 opened an empty drawer (BD-006).
    """
    normalisers.reset()
    clock = Clock()
    suite = build_suite(now=clock)
    sources = build_sources(now=clock, generate=False, scheduled_outages=False)
    registry = ConnectorRegistry()
    await suite.register(registry)
    detection = DetectionService(
        sessions, registry, now=clock, settings=DetectionSettings(lookback_minutes=60)
    )
    intake = SignalIntake(
        sessions,
        {source.connector_id: source for source in sources.all()},
        correlator=SignalCorrelator(sessions, labels=LABELS, now=clock),
        settings=IntakeSettings(
            lookback_minutes=24 * 60, breaker_failures=1000, read_timeout_seconds=5
        ),
        floors=FLOORS,
        now=clock,
    )
    await InventorySync(sessions, registry, now=clock).run()

    opened: dict[str, Ticket] = {}
    seen = {t.id for t in (await system_rows(sessions))[0]}
    stories = load_stories()
    for story in stories:
        if live(story):
            await next_number(owner, story.ticket.number)
        start = clock.at
        plant(story, start, suite, sources, include_signals=live(story))
        clock.at = start + story.duration + timedelta(minutes=1)
        await detection.poll_once()
        await intake.poll_once()
        tickets, _ = await system_rows(sessions)
        new = [t for t in tickets if t.id not in seen]
        seen.update(t.id for t in new)
        if story.creation.by == "operator" or not live(story):
            assert new == [], f"{story.id}: correlation opened {[t.id for t in new]}"
        else:
            assert len(new) == 1, f"{story.id}: expected one work item, got {[t.id for t in new]}"
            opened[story.id] = new[0]
        clock.at += GAP

    _, signals = await system_rows(sessions)
    by_key: dict[str, list[Signal]] = {}
    for signal in signals:
        key = story_key(signal.external_id)
        if key is not None:
            by_key.setdefault(key, []).append(signal)
    for story in stories:
        ticket = opened.get(story.id)
        if ticket is not None:
            assert ticket.id == story.ticket_id, "the story's own number"
            assert ticket.priority == story.creation.routed_priority, story.id
            assert ticket.assignment_group_id == story.creation.routed_team, story.id
            assert ticket.title == story.creation.title, story.id
            assert ticket.source == story.ticket.source, story.id
            assert ticket.classification == story.ticket.classification, story.id
        for item in story.signal_events if live(story) else []:
            if item.kind == "reported_mail":
                continue
            [stored] = [
                s for s in by_key.get(story.id, []) if s.external_id.endswith(f"-{item.key}")
            ]
            assert stored.disposition == DISPOSITIONS[item.expect.disposition], (
                story.id,
                item.key,
                stored.disposition,
            )
            if item.expect.disposition in ("creates", "joins"):
                assert ticket is not None
                assert stored.ticket_id == ticket.id, (story.id, item.key)
    numbers = [int(t.id.rsplit("-", 1)[1]) for t in opened.values()]
    assert numbers == sorted(numbers), "work items open in planting order"
    assert opened["sec-inc-48213"].id == "SEC-INC-48213", "the first live case is 48213"
    assert len(opened) == len([s for s in stories if live(s) and s.creation.by != "operator"])

    service = EnrichmentService(sessions, registry, budget_seconds=10, now=clock)
    shown: dict[str, tuple[set[str], set[str]]] = {}
    for story_id, ticket in opened.items():
        story = next(s for s in stories if s.id == story_id)
        report = await service.enrich(ticket.id)
        assert report is not None
        for kind in story.sections:
            section = report.sections[kind]
            assert section.status is ContextStatus.OK, (story_id, kind.value, section.message)
            assert has_data(section), (story_id, kind.value, report.subjects)
        assert set(story.references) <= set(report.rules_noted), (story_id, report.rules_noted)
        shown[story_id] = _network_objects(report.sections.get(ContextSectionKind.NETWORK))

    assert shown["sec-inc-48240"][0] == {"firewall_rule:fw-zh-01-61"}
    async with sessions() as session, session.begin():
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
        known = set(await session.scalars(select(Entity.id)))
        with_provenance = set(await session.scalars(select(Provenance.object_id)))
        rule_61 = await session.scalar(
            select(Entity).where(Entity.id == "firewall_rule:fw-zh-01-61")
        )
        provenance_61 = await session.scalar(
            select(Provenance).where(Provenance.object_id == "firewall_rule:fw-zh-01-61")
        )
    for story_id, (rules, zones) in shown.items():
        assert rules <= known, (story_id, sorted(rules - known))
        assert zones <= known, (story_id, sorted(zones - known))
        assert rules <= with_provenance, (story_id, sorted(rules - with_provenance))
    assert rule_61 is not None
    assert rule_61.display_name == "Rule #61 Srv-Payments-Test-to-Internet"
    policy = RuleSnapshot.model_validate(rule_61.attributes["policy"])
    assert (policy.source_zone_id, policy.destination_zone_id) == (
        "zone:srv-payments-test",
        "zone:internet",
    )
    assert provenance_61 is not None
    assert provenance_61.request_ticket_id is None, "no request on record: orphaned"
    assert "no request on record" in provenance_61.reason


def _network_objects(section: ContextSection | None) -> tuple[set[str], set[str]]:
    """The rule ids and zone ids a network section links (rules, NAC zones)."""
    data = section.data if section is not None else {}
    rules, nac = data.get("rules"), data.get("nac")
    rule_ids = {
        r["entityId"]
        for r in (rules if isinstance(rules, list) else [])
        if isinstance(r, dict) and isinstance(r.get("entityId"), str)
    }
    zone_ids = {
        h["zoneId"]
        for h in (nac if isinstance(nac, list) else [])
        if isinstance(h, dict) and isinstance(h.get("zoneId"), str)
    }
    return {str(r) for r in rule_ids}, {str(z) for z in zone_ids}
