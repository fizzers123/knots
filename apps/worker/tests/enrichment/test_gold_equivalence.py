"""NB-041: the ``access`` section on Identity's Gold equals the section on today's read, on
the demo world.

One mock world (``apps/mockworld`` over ASGI, a fixed clock, ``SEC-INC-48213`` replayed)
answers both sides through the shipped baseline Active Directory connector
(``connect_suite``):

- **legacy:** ``fetch_access`` with ``_shares`` reading the directory's inventory;
- **gold:** the same connector's intake reads (what the scheduled reads send), sealed
  through ``bronze-active-directory``, run through ``silver-active-directory`` and
  ``capabilities/identity/gold.ipynb`` (``knots.testing``, every record validated against
  the contract), and ``fetch_access`` with ``_shares`` on those ``memberships``.

Compared: the whole section of every demo user (status, source, data). The degraded
cases: the directory down degrades both sections alike; an invalid user item, which Silver
rejects, changes neither (today's shares read never parses users); the directory's
inventory read failing (its scheduled read on Gold) degrades both, with their own message.
A last test reads the stored Gold with the switch on ``gold`` on a scratch database.
Everything is fictional: documentation addresses, ``.example`` names, synthetic items.
"""

import functools
import json
import uuid
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import httpx
import pytest
from knots.testing import BronzeReplay, Flow
from pydantic import JsonValue
from sqlalchemy import event
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ConnectorRegistry,
    ConnectorRunner,
    DevFileSecretsProvider,
    fetch_context_section,
)
from vibesoar_connectors_mock import ScenarioEngine, build_suite, ensure_dev_secrets
from vibesoar_connectors_mock.remote import PROD_TENANT, connect_suite, world_transport
from vibesoar_connectors_mock.scenario import SEC_INC_48213
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.capability_data import MembershipRecord
from vibesoar_contracts.context import ContextSection
from vibesoar_contracts.enums import Capability, ContextSectionKind, ContextStatus
from vibesoar_contracts.notebooks import (
    CapabilitySwitchMode,
    EquivalenceRunStatus,
    NotebookMeta,
)
from vibesoar_contracts.silver import silver_dataset
from vibesoar_db import capability_switches as switches
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_layers.datasets import RecordWrite, RecordWriter
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.enrichment import sections
from vibesoar_worker.enrichment.subjects import Subjects

Json = dict[str, JsonValue]
ROOT: Final = Path(__file__).resolve().parents[4]
IDENTITY: Final = ROOT / "capabilities" / "identity"
WORLD_URL: Final = "http://mock-world"
NOW: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
SINCE: Final = NOW - timedelta(days=3)
SOURCE: Final = "active-directory"
BASE: Final = "/ldap/v1"
USERS: Final = ("avogel", "jmeier", "msteiner", "rhuber", "rkeller")
JUSTIFICATION: Final = "Evidence for switching Identity to Gold (CHG-2026-142)"


def _clock() -> datetime:
    return NOW


@dataclass
class Tamper(httpx.AsyncBaseTransport):
    """Keeps each answer's body under the current label; adds ``extra`` to the inventory's
    first page; answers 503 for paths that start with one of ``down``."""

    inner: httpx.AsyncBaseTransport
    extra: Sequence[Json] = ()
    down: set[str] = field(default_factory=set)
    label: str = ""
    bodies: dict[str, list[JsonValue]] = field(default_factory=dict)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if any(request.url.path.startswith(p) for p in self.down):
            return httpx.Response(503, json={"error": "unavailable"})
        response = await self.inner.handle_async_request(request)
        raw = await response.aread()
        body: JsonValue = json.loads(raw) if raw else None
        entries = request.method == "GET" and request.url.path.endswith("/entries")
        if entries and self.extra and isinstance(body, dict) and "skip" not in request.url.params:
            found = body.get("entries")
            if isinstance(found, list):
                body["entries"] = [*found, *self.extra]
                raw = json.dumps(body).encode()
        self.bodies.setdefault(self.label, []).append(body)
        headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
        return httpx.Response(response.status_code, headers=headers, content=raw)


@dataclass
class DemoWorld:
    registry: ConnectorRegistry
    tamper: Tamper


async def demo_world(tmp_path: Path, extra: Sequence[Json] = ()) -> DemoWorld:
    secrets_file, admin_file = tmp_path / "dev-secrets.json", tmp_path / "admin.json"
    ensure_dev_secrets(secrets_file)
    ensure_world_secrets(secrets_file, admin_file)
    suite = build_suite(now=_clock)
    await ScenarioEngine(suite, now=_clock).replay(SEC_INC_48213)
    sources = build_sources(now=_clock, generate=False, scheduled_outages=False)
    provider = DevFileSecretsProvider(secrets_file)
    app = create_app(
        MockWorldSettings(),
        secrets_provider=provider,
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=Worlds(World(PROD_TENANT, suite, sources, "demo", "off")),
        load_planters=False,
    )
    tamper = Tamper(httpx.ASGITransport(app=app), extra)
    transport = world_transport(WORLD_URL, provider, transport=tamper)
    registry = ConnectorRegistry()
    for connector in connect_suite(transport).all():
        if connector.connector_id == SOURCE:
            await registry.register(connector)
    return DemoWorld(registry, tamper)


@dataclass
class GoldRun:
    memberships: list[MembershipRecord]
    rejected: dict[str, str]


async def gold_of(world: DemoWorld, at: datetime = NOW) -> GoldRun:
    """The directory's intake reads, sealed, through its Silver notebook and Identity's
    Gold notebook."""
    runner = world.registry.runner(SOURCE)
    for read in ("events", "inventory"):
        world.tamper.bodies.pop(read, None)
    world.tamper.label = "events"
    await runner.fetch_events(SINCE)
    world.tamper.label = "inventory"
    await runner.fetch_inventory()
    world.tamper.label = ""
    replay = BronzeReplay.load(IDENTITY / "bronze" / f"bronze-{SOURCE}.ipynb")
    for read, name in (("events", "changes"), ("inventory", "entries")):
        for body in world.tamper.bodies.get(read, []):
            replay.answer(name, body)
    sealed = [
        *replay.tick(operation="events", since=SINCE.isoformat()).items,
        *replay.tick(operation="inventory").items,
    ]
    silver = Flow.load(IDENTITY / "silver" / f"silver-{SOURCE}.ipynb").run(
        inputs={f"bronze.{SOURCE}": sealed}, parameters={"observed_at": at.isoformat()}
    )
    records: dict[str, list[Json]] = {}
    for written in silver.written:
        name = written.dataset.removeprefix("silver.")
        model = silver_dataset(name).record
        stored = model.model_validate(written.record).model_dump(mode="json", by_alias=True)
        records.setdefault(name, []).append(stored)
    gold = Flow.load(IDENTITY / "gold/gold.ipynb").run(
        inputs={
            "silver.directory_accounts@active-directory": records["directory_accounts"],
            "silver.cloud_accounts@entra-id": [],
            "silver.inventory@active-directory": records["inventory"],
            "silver.inventory@entra-id": [],
            "silver.vdi_sessions@citrix": [],
        }
    )
    assert gold.refused == []
    found = [MembershipRecord.model_validate(r) for r in gold.records("gold.identity.memberships")]
    return GoldRun(found, dict(silver.rejected))


async def section(world: DemoWorld) -> ContextSection:
    """The access section of every demo user, as the pipeline builds it."""
    subjects = Subjects([f"user:{u}" for u in USERS])

    async def fetch(runner: ConnectorRunner) -> sections.Item:
        return await sections.fetch_access(runner, subjects)

    return await fetch_context_section(
        ContextSectionKind.ACCESS, world.registry.runner(SOURCE), fetch, now=_clock
    )


async def on_gold(
    world: DemoWorld, records: list[MembershipRecord], monkeypatch: pytest.MonkeyPatch
) -> ContextSection:
    async def memberships() -> list[MembershipRecord]:
        return list(records)

    with monkeypatch.context() as patch:
        patch.setattr(
            sections, "_shares", functools.partial(sections._shares, memberships=memberships)
        )
        return await section(world)


def dicts(value: JsonValue) -> list[Json]:
    assert isinstance(value, list)
    return [v for v in value if isinstance(v, dict)]


async def test_the_access_section_is_identical_for_every_demo_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await demo_world(tmp_path)
    today = await section(world)
    gold = await gold_of(world)
    found = await on_gold(world, gold.memberships, monkeypatch)
    assert found.model_dump(mode="json") == today.model_dump(mode="json")
    assert today.status is ContextStatus.OK
    users = {str(u["userId"]): u for u in dicts(today.data["users"])}
    [resource] = dicts(users["user:jmeier"]["resources"])
    assert (resource["rights"], resource["grantedByRequestId"]) == ("Modify", "ACC-REQ-30551")
    assert resource["resourceProvenanceLink"] == {
        "objectId": "share:fs-zh01-finance",
        "requestTicketId": "ACC-REQ-19044",
    }
    assert resource["dataOwnerId"] == "rhuber"


async def test_the_shares_are_what_the_access_section_reads(tmp_path: Path) -> None:
    world = await demo_world(tmp_path)
    runner = world.registry.runner(SOURCE)

    async def none() -> None:
        return None

    today = await sections._shares(runner, memberships=none)
    gold = await gold_of(world)

    async def memberships() -> list[MembershipRecord]:
        return gold.memberships

    found = await sections._shares(runner, memberships=memberships)
    read = ("resourceId", "name", "acl", "requestTicketId", "dataOwnerId")
    assert [{k: s.get(k) for k in read} for s in found] == [
        {k: s.get(k) for k in read} for s in today
    ]


async def test_the_directory_down_degrades_both_sections_alike(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await demo_world(tmp_path)
    gold_keeps_the_directorys_last_state = await gold_of(world)
    world.tamper.down.add(BASE)
    today = await section(world)
    found = await on_gold(world, gold_keeps_the_directorys_last_state.memberships, monkeypatch)
    assert today.status is ContextStatus.DEGRADED
    assert found.model_dump(mode="json") == today.model_dump(mode="json")


async def test_an_invalid_user_item_changes_neither_section(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Silver rejects the item, and the shares rule ignores it."""
    broken: Json = {
        "sAMAccountName": "Not A Login",
        "displayName": "NB-041 synthetic user",
        "@knots.entity": {
            "entityId": "user:nb041-broken",
            "kind": "user",
            "displayName": "NB-041 synthetic user",
        },
    }
    world = await demo_world(tmp_path, [broken])
    today = await section(world)
    gold = await gold_of(world)
    assert "schema" in gold.rejected.values()
    found = await on_gold(world, gold.memberships, monkeypatch)
    assert today.status is ContextStatus.OK
    assert found.model_dump(mode="json") == today.model_dump(mode="json")


async def test_a_failed_inventory_read_degrades_both_sections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Today the access section's own inventory read fails; on Gold the directory's latest
    scheduled read failed. Both sections are degraded, with no data; each names its cause."""
    from vibesoar_worker.capability_data import runtime

    world = await demo_world(tmp_path)
    world.tamper.down.add(f"{BASE}/entries")
    today = await section(world)

    async def gold_mode(_sessions: object, _capability: Capability) -> CapabilitySwitchMode:
        return CapabilitySwitchMode.GOLD

    async def failed(_sessions: object, source: str) -> db.ScheduledRead:
        return db.ScheduledRead(
            source_id=source,
            every_seconds=900,
            started_at=datetime.now(UTC),
            status="failed",
            code="kernel_unavailable",
            succeeded_at=datetime.now(UTC) - timedelta(hours=2),
        )

    monkeypatch.setattr(runtime, "consumer_sessions", object)
    monkeypatch.setattr(runtime, "switch_mode", gold_mode)
    monkeypatch.setattr(runtime, "last_read", failed)
    found = await section(world)
    for got in (today, found):
        assert (got.status, got.source, got.data) == (ContextStatus.DEGRADED, SOURCE, {})
    assert found.message is not None
    assert "scheduled read" in found.message


@pytest.fixture
async def system(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """System scope as ``app_rw``: the worker's sessions."""
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _set_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield system_sessions(engine)
    await engine.dispose()


async def test_the_shares_come_from_the_stored_gold_once_identity_is_on_gold(
    tmp_path: Path,
    system: async_sessionmaker[AsyncSession],
    sessions: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On today's read the inventory is asked; on ``gold`` the section shows the stored
    memberships and the inventory is not read."""
    from vibesoar_worker.capability_data import runtime
    from vibesoar_worker.capability_data.catalog import SilverSchedule

    world = await demo_world(tmp_path)
    today = await section(world)
    gold = await gold_of(world)
    data = json.loads((IDENTITY / "gold/gold.ipynb").read_text())
    writer = RecordWriter.for_notebook(
        "identity/gold", 1, NotebookMeta.model_validate(data["metadata"]["knots"])
    )
    prepared, refused = writer.prepare_all(
        RecordWrite(
            "gold.identity.memberships", r.model_dump(mode="json", by_alias=True), observed_at=NOW
        )
        for r in gold.memberships
    )
    assert refused == []
    async with system() as session, session.begin():
        await writer.write(session, prepared, latest_wins=True)
    schedule = SilverSchedule("identity/silver-active-directory", 2, SOURCE, 900)
    started = datetime.now(UTC)
    await runtime.record_read(system, schedule, started, None, started)
    monkeypatch.setattr(runtime, "consumer_sessions", lambda: system)
    world.tamper.bodies.clear()
    assert (await section(world)).model_dump(mode="json") == today.model_dump(mode="json")
    assert any(label == "" for label in world.tamper.bodies)
    run = uuid.uuid4()
    async with sessions() as session, session.begin():
        session.add(
            db.GoldEquivalenceRunRow(
                id=run,
                capability=Capability.IDENTITY,
                gold_version=1,
                requested_by="admin1",
                justification=JUSTIFICATION,
                started_at=datetime.now(UTC) - timedelta(seconds=5),
                ended_at=datetime.now(UTC) - timedelta(seconds=1),
                status=EquivalenceRunStatus.PASSED,
                consumers=["identity-access-shares"],
                compared=1,
            )
        )
    async with sessions() as session, session.begin():
        await switches.add_recorded(
            session,
            db.CapabilitySwitchRow(
                capability=Capability.IDENTITY,
                mode=CapabilitySwitchMode.GOLD,
                gold_version=1,
                equivalence_run_id=run,
                justification=JUSTIFICATION,
                switched_by="admin2",
            ),
        )
    calls: list[str] = []
    real = world.registry.runner(SOURCE).fetch_inventory

    async def counted() -> object:
        calls.append("fetch_inventory")
        return await real()

    monkeypatch.setattr(world.registry.runner(SOURCE), "fetch_inventory", counted)
    found = await section(world)
    assert found.model_dump(mode="json") == today.model_dump(mode="json")
    assert calls == []


async def test_the_equivalence_consumer_compares_equal_on_the_demo_world(tmp_path: Path) -> None:
    from vibesoar_worker.capability_data.equivalence import compare, consumers_of
    from vibesoar_worker.ueba.collect import SHARES_CONSUMER, share_outputs

    assert SHARES_CONSUMER in [c.name for c in consumers_of(Capability.IDENTITY)]
    world = await demo_world(tmp_path)
    runner = world.registry.runner(SOURCE)

    async def none() -> None:
        return None

    gold = await gold_of(world)

    async def memberships() -> list[MembershipRecord]:
        return gold.memberships

    result = compare(
        SHARES_CONSUMER,
        share_outputs(await sections._shares(runner, memberships=none)),
        share_outputs(await sections._shares(runner, memberships=memberships)),
    )
    assert (result.compared, result.differing) == (1, 0)


def share_item(entity_id: str, name: str, acl: list[JsonValue]) -> Json:
    return {
        "server": "FS-ZH01",
        "path": "D:\\Shares\\NB041",
        "acl": acl,
        "dataOwnerId": "rhuber",
        "requestTicketId": "ACC-REQ-41001",
        "@knots.entity": {"entityId": entity_id, "kind": "share", "displayName": name},
    }


async def test_each_ace_stays_an_entry_with_its_own_rights_in_the_acls_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    acl: list[JsonValue] = [
        {"group": "GG-FS-ZH01-Finance-RW", "rights": "Read"},
        {"group": "GG-ZH-Finance", "rights": ["Modify"]},
        {"group": "GG-FS-ZH01-Finance-RW", "rights": ["Write", "Delete"]},
    ]
    extra = [
        share_item("share:nb041-archive", "\\\\FS-ZH01\\Archive$", acl),
        share_item("share:nb041-board", "\\\\FS-ZH01\\Board$", [acl[1]]),
    ]
    world = await demo_world(tmp_path, extra)
    today = await section(world)
    gold = await gold_of(world)
    found = await on_gold(world, gold.memberships, monkeypatch)
    assert found.model_dump(mode="json") == today.model_dump(mode="json")
    users = {str(u["userId"]): u for u in dicts(today.data["users"])}
    rights = [(r["resourceId"], r["rights"]) for r in dicts(users["user:jmeier"]["resources"])]
    assert rights == [
        ("share:fs-zh01-finance", "Modify"),
        ("share:nb041-archive", "Read"),
        ("share:nb041-archive", ["Modify"]),
        ("share:nb041-archive", ["Write", "Delete"]),
        ("share:nb041-board", ["Modify"]),
    ]


async def test_a_share_removed_between_two_reads_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    extra = [
        share_item(
            "share:nb041-archive",
            "\\\\FS-ZH01\\Archive$",
            [{"group": "GG-ZH-Finance", "rights": "Read"}],
        )
    ]
    world = await demo_world(tmp_path, extra)
    first = await gold_of(world)
    world.tamper.extra = []
    second = await gold_of(world, at=NOW + timedelta(minutes=15))
    kept = {r.target_id: r for r in first.memberships}
    gold_never_deletes = {r.target_id: r for r in second.memberships}
    kept.update(gold_never_deletes)
    assert "share:nb041-archive" in kept
    today = await section(world)
    found = await on_gold(world, list(kept.values()), monkeypatch)
    assert found.model_dump(mode="json") == today.model_dump(mode="json")
