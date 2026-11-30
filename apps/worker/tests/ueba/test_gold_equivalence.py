"""NB-041: UEBA on Gold equals UEBA on today's reads, on the demo world.

One mock world (``apps/mockworld`` over ASGI, a fixed clock, ``SEC-INC-48213`` replayed)
answers both sides:

- **legacy:** today's :class:`Collector` with the shipped baseline connectors of Active
  Directory, Entra ID and Defender for Endpoint (``connect_suite``): the inventories and the
  per-user ``sign_ins`` and ``alerts`` queries;
- **gold:** the same connectors' intake reads (``fetch_events``, ``fetch_inventory``: what
  the scheduled reads send), sealed through each source's Bronze notebook
  (``knots.testing.BronzeReplay``), its Silver notebook, then ``capabilities/identity/
  gold.ipynb`` and ``capabilities/ueba/gold.ipynb`` (``knots.testing.Flow``, every record
  validated against the contract), and the collector's Gold path on those records.

Compared: the ``Observations`` field for field and in today's order, every user's factors
and scores (public and restricted), and the degraded cases, a source down and an invalid
answer: the same factor degrades, through the same rule the stored Gold uses
(``capability_data.runtime.read_degraded``). Gold keeps every record it ever wrote, so the
tests that read twice (a user removed, a machine that became shared, an alert's category
changed) run both reads into in-memory stores that keep records as Silver's and Gold's do.
Everything is fictional: documentation addresses, ``.example`` names, synthetic items.
"""

import json
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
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

from vibesoar_connector_sdk import ConnectorRegistry, DevFileSecretsProvider
from vibesoar_connectors_mock import ScenarioEngine, build_suite, ensure_dev_secrets
from vibesoar_connectors_mock.remote import PROD_TENANT, connect_suite, world_transport
from vibesoar_connectors_mock.scenario import SEC_INC_48213
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.capability_data import (
    CAPABILITY_CONTRACTS,
    ActivityReadRecord,
    GoldAccountRecord,
    UserActivityRecord,
)
from vibesoar_contracts.enums import Capability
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
from vibesoar_worker.capability_data.runtime import read_degraded
from vibesoar_worker.ueba import score_all
from vibesoar_worker.ueba.collect import (
    Collector,
    DirectoryUnavailableError,
    StoredUebaGold,
    UebaGold,
    gold_source,
)
from vibesoar_worker.ueba.models import FactorStatus, Observations

Json = dict[str, JsonValue]
ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
WORLD_URL: Final = "http://mock-world"
NOW: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
SINCE: Final = NOW - timedelta(days=3)
HOMES: Final = {
    "active-directory": "identity",
    "entra-id": "identity",
    "defender-endpoint": "detection",
}
BASES: Final = {
    "active-directory": "/ldap/v1",
    "entra-id": "/graph/entra-id/v1.0",
    "defender-endpoint": "/mde/api",
}
USERS: Final = ("avogel", "jmeier", "msteiner", "rhuber", "rkeller")


def _clock() -> datetime:
    return NOW


@dataclass(frozen=True)
class Extra:
    """A synthetic item added to the first page of every answer of ``method`` whose path
    ends with ``path`` (an intake read's page or a query's answer)."""

    method: str
    path: str
    list_field: str
    item: Json


@dataclass
class Tamper(httpx.AsyncBaseTransport):
    """Keeps each answer's body under the current label, adds the extras and answers 503
    for every request of a product that is ``down``."""

    inner: httpx.AsyncBaseTransport
    extras: Sequence[Extra] = ()
    down: set[str] = field(default_factory=set)
    label: str = ""
    bodies: dict[str, list[JsonValue]] = field(default_factory=dict)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if any(request.url.path.startswith(BASES[p]) for p in self.down):
            return httpx.Response(503, json={"error": "unavailable"})
        response = await self.inner.handle_async_request(request)
        raw = await response.aread()
        body: JsonValue = json.loads(raw) if raw else None
        for extra in self.extras:
            mine = request.method == extra.method and request.url.path.endswith(extra.path)
            if mine and isinstance(body, dict) and "skip" not in request.url.params:
                found = body.get(extra.list_field)
                if isinstance(found, list):
                    body[extra.list_field] = [*found, extra.item]
                    raw = json.dumps(body).encode()
        self.bodies.setdefault(self.label, []).append(body)
        headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
        return httpx.Response(response.status_code, headers=headers, content=raw)


@dataclass
class DemoWorld:
    registry: ConnectorRegistry
    tamper: Tamper
    suite: MockSuite


async def demo_world(tmp_path: Path, extras: Sequence[Extra] = ()) -> DemoWorld:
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
    tamper = Tamper(httpx.ASGITransport(app=app), extras)
    transport = world_transport(WORLD_URL, provider, transport=tamper)
    registry = ConnectorRegistry()
    for connector in connect_suite(transport).all():
        if connector.connector_id in HOMES:
            await registry.register(connector)
    return DemoWorld(registry, tamper, suite)


def _request(requests: Mapping[str, Json], key: str) -> str:
    for name, declared in requests.items():
        record = declared.get("record")
        if isinstance(record, dict) and key in record:
            return name
    raise AssertionError(key)


@dataclass
class SilverRun:
    records: dict[str, list[Json]]
    rejected: dict[str, str]


def _key(dataset: str, record: Json) -> str:
    fields = silver_dataset(dataset).key if "." not in dataset else gold_key(dataset)
    return json.dumps([record.get(f) for f in fields])


def gold_key(ref: str) -> tuple[str, ...]:
    capability, name = ref.split(".")[1:]
    return CAPABILITY_CONTRACTS[Capability(capability)].dataset(name).key


async def silver_of(
    world: DemoWorld, source: str, at: datetime = NOW, since: datetime = SINCE
) -> SilverRun:
    """The source's intake reads on the world now, sealed and run through its Silver
    notebook with the read's time ``at``; each record as the Silver store returns it."""
    runner = world.registry.runner(source)
    for read in ("events", "inventory"):
        world.tamper.bodies.pop(f"{source}:{read}", None)
    world.tamper.label = f"{source}:events"
    await runner.fetch_events(since)
    world.tamper.label = f"{source}:inventory"
    await runner.fetch_inventory()
    world.tamper.label = ""
    folder = CAPABILITIES / HOMES[source]
    replay = BronzeReplay.load(folder / "bronze" / f"bronze-{source}.ipynb")
    assert replay.meta is not None
    for read, key in (("events", "id"), ("inventory", "entityId")):
        name = _request(replay.meta.requests, key)
        for body in world.tamper.bodies.get(f"{source}:{read}", []):
            replay.answer(name, body)
    sealed = [
        *replay.tick(operation="events", since=since.isoformat()).items,
        *replay.tick(operation="inventory").items,
    ]
    result = Flow.load(folder / "silver" / f"silver-{source}.ipynb").run(
        inputs={f"bronze.{source}": sealed}, parameters={"observed_at": at.isoformat()}
    )
    assert result.refused == []
    records: dict[str, list[Json]] = {}
    for written in result.written:
        name = written.dataset.removeprefix("silver.")
        model = silver_dataset(name).record
        stored = model.model_validate(written.record).model_dump(mode="json", by_alias=True)
        records.setdefault(name, []).append(stored)
    return SilverRun(records, dict(result.rejected))


@dataclass
class Store:
    """A record store as Silver's and Gold's keep records: by dataset and key, the later
    write wins, nothing is ever deleted."""

    records: dict[str, dict[str, Json]] = field(default_factory=dict)

    def write(self, dataset: str, found: Sequence[Json]) -> None:
        mine = self.records.setdefault(dataset, {})
        for record in found:
            mine[_key(dataset, record)] = record

    def read(self, dataset: str) -> list[Json]:
        return list(self.records.get(dataset, {}).values())


@dataclass
class MemoryGold:
    """The stored Gold of the runs so far, and which sources are degraded (by the stored
    Gold's own rule, on the scheduled reads' rows below)."""

    gold: Store = field(default_factory=Store)
    silver: dict[str, Store] = field(default_factory=dict)
    down: set[str] = field(default_factory=set)
    rejected: set[str] = field(default_factory=set)

    async def identities(self) -> list[GoldAccountRecord]:
        found = self.gold.read("gold.identity.identities")
        return [GoldAccountRecord.model_validate(r) for r in found]

    async def user_activity(self) -> list[UserActivityRecord]:
        found = self.gold.read("gold.ueba.user_activity")
        return [UserActivityRecord.model_validate(r) for r in found]

    async def activity_reads(self) -> list[ActivityReadRecord]:
        found = self.gold.read("gold.ueba.activity_reads")
        return [ActivityReadRecord.model_validate(r) for r in found]

    async def degraded(self, source: str, now: datetime) -> bool:
        row = db.ScheduledRead(
            source_id=source,
            every_seconds=300,
            started_at=now - timedelta(minutes=1),
            status="failed" if source in self.down else "succeeded",
            code="kernel_unavailable" if source in self.down else None,
            succeeded_at=now - timedelta(minutes=6 if source in self.down else 1),
        )
        return read_degraded(row, source in self.rejected, now)


async def gold_of(
    world: DemoWorld,
    before: MemoryGold | None = None,
    at: datetime = NOW,
    since: datetime = SINCE,
) -> tuple[MemoryGold, dict[str, SilverRun]]:
    """One read of every source at ``at`` into the Silver stores, then one tick of both
    Gold notebooks over them into the Gold store (``before``'s stores, if given)."""
    gold = before if before is not None else MemoryGold()
    runs = {source: await silver_of(world, source, at, since) for source in HOMES}
    for source, run in runs.items():
        store = gold.silver.setdefault(source, Store())
        for name, found in run.records.items():
            store.write(name, found)

    def silver(source: str, name: str) -> list[Json]:
        return gold.silver[source].read(name)

    identity = Flow.load(CAPABILITIES / "identity" / "gold/gold.ipynb").run(
        inputs={
            "silver.directory_accounts@active-directory": silver(
                "active-directory", "directory_accounts"
            ),
            "silver.cloud_accounts@entra-id": silver("entra-id", "cloud_accounts"),
            "silver.inventory@active-directory": silver("active-directory", "inventory"),
            "silver.inventory@entra-id": silver("entra-id", "inventory"),
            "silver.vdi_sessions@citrix": [],
        }
    )
    assert identity.refused == []
    gold.gold.write("gold.identity.identities", identity.records("gold.identity.identities"))
    gold.gold.write("gold.identity.memberships", identity.records("gold.identity.memberships"))
    ueba = Flow.load(CAPABILITIES / "ueba" / "gold/gold.ipynb").run(
        inputs={
            "silver.cloud_sign_ins@entra-id": silver("entra-id", "cloud_sign_ins"),
            "gold.identity.identities": gold.gold.read("gold.identity.identities"),
            "silver.endpoint_machines@defender-endpoint": silver(
                "defender-endpoint", "endpoint_machines"
            ),
            "silver.endpoint_threats@defender-endpoint": silver(
                "defender-endpoint", "endpoint_threats"
            ),
        }
    )
    assert ueba.refused == []
    for dataset in ("gold.ueba.user_activity", "gold.ueba.activity_reads"):
        gold.gold.write(dataset, ueba.records(dataset))
    return gold, runs


def scores(observations: Observations) -> dict[str, Json]:
    return {
        s.user_id: {
            "public": s.public.model_dump(mode="json", by_alias=True),
            "restricted": s.restricted.model_dump(mode="json", by_alias=True),
        }
        for s in score_all(observations, NOW)
    }


async def legacy(world: DemoWorld) -> Observations:
    async def none() -> UebaGold | None:
        return None

    return await Collector(world.registry, gold=none).collect(NOW)


async def on_gold(world: DemoWorld, gold: MemoryGold) -> Observations:
    async def mine() -> UebaGold | None:
        return gold

    return await Collector(world.registry, gold=mine).collect(NOW)


async def test_observations_factors_and_scores_are_identical_for_every_demo_user(
    tmp_path: Path,
) -> None:
    """Field for field, in today's order. The demo's story is in both: Jana's failed
    sign-in and the stealer on her laptop."""
    world = await demo_world(tmp_path)
    today = await legacy(world)
    gold, _ = await gold_of(world)
    found = await on_gold(world, gold)
    assert found == today
    assert scores(found) == scores(today)
    assert sorted(u.user_id for u in today.users) == list(USERS)
    assert [(s.user_id, s.success) for s in found.sign_ins or []] == [("jmeier", False)]
    assert [(a.user_id, a.device_name, a.threat) for a in found.malware_alerts or []] == [
        ("jmeier", "LAPTOP-ZH-0412", "VaultLeech")
    ]
    jana = next(s for s in score_all(found, NOW) if s.user_id == "jmeier")
    assert jana.public.score == 14
    assert found.degraded == today.degraded == []


async def test_the_directory_users_are_identical(tmp_path: Path) -> None:
    world = await demo_world(tmp_path)
    gold, _ = await gold_of(world)

    async def mine() -> UebaGold | None:
        return gold

    async def none() -> UebaGold | None:
        return None

    found = await Collector(world.registry, gold=mine).directory_users()
    today = await Collector(world.registry, gold=none).directory_users()
    assert sorted(found, key=lambda u: u.user_id) == sorted(today, key=lambda u: u.user_id)


FACTORS: Final = {
    "entra-id": ("off_hours_activity", "unusual_sign_in_location"),
    "defender-endpoint": ("malware_on_own_device",),
}


def statuses(observations: Observations) -> dict[str, dict[str, str]]:
    return {
        s.user_id: {f.id: f.status.value for f in s.public.factors}
        for s in score_all(observations, NOW)
    }


@pytest.mark.parametrize("source", ["entra-id", "defender-endpoint"])
async def test_a_source_down_degrades_the_same_factor(tmp_path: Path, source: str) -> None:
    """Gold keeps the last state of the source's Silver; the source being down is what
    degrades it on both sides."""
    world = await demo_world(tmp_path)
    gold, _ = await gold_of(world)
    world.tamper.down.add(source)
    today = await legacy(world)
    gold.down.add(source)
    found = await on_gold(world, gold)
    assert today.degraded == found.degraded == [source]
    assert found == today
    assert scores(found) == scores(today)
    for factor in FACTORS[source]:
        assert statuses(found)["jmeier"][factor] == FactorStatus.UNAVAILABLE.value


async def test_the_directory_down_stops_both(tmp_path: Path) -> None:
    world = await demo_world(tmp_path)
    gold, _ = await gold_of(world)
    world.tamper.down.add("active-directory")
    with pytest.raises(DirectoryUnavailableError):
        await legacy(world)
    gold.down.add("active-directory")
    with pytest.raises(DirectoryUnavailableError):
        await on_gold(world, gold)


BROKEN_SIGN_IN: Final[Json] = {
    "id": "entra-nb041-broken",
    "createdDateTime": "2026-10-28T08:30:00Z",
    "userPrincipalName": "rkeller@privatbank.example",
    "location": {"city": "Zurich"},
    "status": {"code": 0},
}
BROKEN_MACHINE: Final[Json] = {
    "id": "nb041broken0000000000000000000000000000",
    "osPlatform": "Windows11",
    "loggedOnUsers": [{"accountName": "rkeller"}],
}


@pytest.mark.parametrize(
    ("source", "extras"),
    [
        (
            "entra-id",
            [
                Extra(
                    "GET",
                    "/auditLogs/signIns",
                    "value",
                    {
                        **BROKEN_SIGN_IN,
                        "@knots.event": {
                            "id": "entra-nb041-broken",
                            "kind": "sign_in",
                            "occurredAt": "2026-10-28T08:30:00Z",
                            "entityIds": ["user:rkeller"],
                        },
                    },
                ),
                Extra("POST", "/query/sign_ins", "value", BROKEN_SIGN_IN),
            ],
        ),
        (
            "defender-endpoint",
            [
                Extra(
                    "GET",
                    "/machines",
                    "value",
                    {
                        **BROKEN_MACHINE,
                        "@knots.entity": {
                            "entityId": "device:nb041-broken",
                            "kind": "device",
                            "displayName": "NB041-BROKEN",
                        },
                    },
                ),
            ],
        ),
    ],
)
async def test_an_invalid_answer_degrades_the_same_factor(
    tmp_path: Path, source: str, extras: list[Extra]
) -> None:
    """Silver rejects the broken item for its schema, and the rule marks the source
    degraded."""
    world = await demo_world(tmp_path, extras)
    today = await legacy(world)
    gold, silver = await gold_of(world)
    assert "schema" in silver[source].rejected.values()
    gold.rejected.add(source)
    found = await on_gold(world, gold)
    assert today.degraded == found.degraded == [source]
    assert found == today
    assert scores(found) == scores(today)
    for factor in FACTORS[source]:
        assert statuses(found)["rkeller"][factor] == FactorStatus.UNAVAILABLE.value


JUSTIFICATION: Final = "Evidence for switching UEBA to Gold (CHG-2026-141)"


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


async def _store(system: async_sessionmaker[AsyncSession], gold: MemoryGold) -> None:
    for capability, dataset in (
        ("identity", "gold.identity.identities"),
        ("ueba", "gold.ueba.user_activity"),
        ("ueba", "gold.ueba.activity_reads"),
    ):
        data = json.loads((CAPABILITIES / capability / "gold/gold.ipynb").read_text())
        meta = NotebookMeta.model_validate(data["metadata"]["knots"])
        writer = RecordWriter.for_notebook(f"{capability}/gold", 1, meta)
        prepared, refused = writer.prepare_all(
            RecordWrite(dataset, r, observed_at=NOW) for r in gold.gold.read(dataset)
        )
        assert refused == []
        async with system() as session, session.begin():
            await writer.write(session, prepared, latest_wins=True)


async def test_the_collector_reads_the_stored_gold_once_the_switch_is_on_gold(
    tmp_path: Path,
    system: async_sessionmaker[AsyncSession],
    sessions: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With no Gold runtime in the process the collector does today's reads and the
    database is not asked, and while the switch is legacy it does the same. On Gold, the
    sources have no scheduled read yet, so Gold says they are degraded and a run on the
    stored Gold stops at the directory, as today's run does without the directory. The
    rollback to legacy ends the Gold reads."""
    from vibesoar_worker.capability_data import runtime

    world = await demo_world(tmp_path)
    gold, _ = await gold_of(world)
    await _store(system, gold)
    stored = StoredUebaGold(system)
    assert sorted(a.model_dump_json() for a in await stored.identities()) == sorted(
        a.model_dump_json() for a in await gold.identities()
    )
    assert sorted(a.model_dump_json() for a in await stored.user_activity()) == sorted(
        a.model_dump_json() for a in await gold.user_activity()
    )
    assert await stored.activity_reads() == await gold.activity_reads()
    assert await gold_source() is None
    monkeypatch.setattr(runtime, "consumer_sessions", lambda: system)
    assert await gold_source() is None
    run = uuid.uuid4()
    async with sessions() as session, session.begin():
        session.add(
            db.GoldEquivalenceRunRow(
                id=run,
                capability=Capability.UEBA,
                gold_version=1,
                requested_by="admin1",
                justification=JUSTIFICATION,
                started_at=datetime.now(UTC) - timedelta(seconds=5),
                ended_at=datetime.now(UTC) - timedelta(seconds=1),
                status=EquivalenceRunStatus.PASSED,
                consumers=["ueba-observations"],
                compared=5,
            )
        )
    async with sessions() as session, session.begin():
        await switches.add_recorded(
            session,
            db.CapabilitySwitchRow(
                capability=Capability.UEBA,
                mode=CapabilitySwitchMode.GOLD,
                gold_version=1,
                equivalence_run_id=run,
                justification=JUSTIFICATION,
                switched_by="admin2",
            ),
        )
    found = await gold_source()
    assert isinstance(found, StoredUebaGold)
    with pytest.raises(DirectoryUnavailableError):
        await Collector(world.registry).collect(NOW)
    async with sessions() as session, session.begin():
        await switches.add_recorded(
            session,
            db.CapabilitySwitchRow(
                capability=Capability.UEBA,
                mode=CapabilitySwitchMode.LEGACY,
                justification=JUSTIFICATION,
                switched_by="admin1",
            ),
        )
    assert await gold_source() is None


async def test_the_equivalence_consumer_compares_equal_on_the_demo_world(tmp_path: Path) -> None:
    from vibesoar_worker.capability_data.equivalence import compare, consumers_of
    from vibesoar_worker.ueba.collect import CONSUMER, observation_outputs

    assert CONSUMER in [c.name for c in consumers_of(Capability.UEBA)]
    world = await demo_world(tmp_path)
    gold, _ = await gold_of(world)
    result = compare(
        CONSUMER,
        observation_outputs(await legacy(world)),
        observation_outputs(await on_gold(world, gold)),
    )
    assert (result.compared, result.differing, result.fields) == (len(USERS) + 1, 0, ())


LATER: Final = NOW + timedelta(minutes=15)


async def test_a_user_removed_between_two_reads_is_gone(tmp_path: Path) -> None:
    """Gold keeps the record; the consumer sees only what the latest read holds."""
    world = await demo_world(tmp_path)
    gold, _ = await gold_of(world)
    for mock in (world.suite.active_directory, world.suite.entra_id):
        del mock.users["avogel"]
    gold, _ = await gold_of(world, gold, LATER)
    assert "avogel" in {a.login for a in await gold.identities()}
    today = await legacy(world)
    found = await on_gold(world, gold)
    assert "avogel" not in [u.user_id for u in found.users]
    assert found == today
    assert scores(found) == scores(today)


async def test_an_alert_on_a_machine_that_became_shared_is_gone(tmp_path: Path) -> None:
    world = await demo_world(tmp_path)
    gold, _ = await gold_of(world)
    machine = world.suite.defender_endpoint.machines["device:laptop-zh-0412"]
    users = machine["loggedOnUsers"]
    assert isinstance(users, list)
    machine["loggedOnUsers"] = [*users, {"accountName": "msteiner"}]
    gold, _ = await gold_of(world, gold, LATER)
    today = await legacy(world)
    found = await on_gold(world, gold)
    assert today.malware_alerts == found.malware_alerts == []
    assert found == today
    assert scores(found) == scores(today)


def set_alerts(world: DemoWorld, **fields: JsonValue) -> None:
    """Change the product's alerts, in its alerts list and in its event feed (the mock's
    feed, synthetic data) alike."""
    mock = world.suite.defender_endpoint
    for alert in mock.alerts:
        alert.update(fields)
    for item in mock._events:
        if item.kind == "alert":
            item.payload.update(fields)


async def test_a_lower_case_malware_category_counts_on_neither_side(tmp_path: Path) -> None:
    """And the product's own spelling counts on both."""
    world = await demo_world(tmp_path)
    set_alerts(world, threatFamilyName=None, category="malware")
    today = await legacy(world)
    gold, _ = await gold_of(world)
    found = await on_gold(world, gold)
    assert today.malware_alerts == found.malware_alerts == []
    assert found == today
    set_alerts(world, category="Malware")
    today = await legacy(world)
    gold, _ = await gold_of(world, gold, LATER)
    found = await on_gold(world, gold)
    assert [a.threat for a in found.malware_alerts or []] == [None]
    assert found == today


async def test_the_device_name_is_the_dns_names_first_label(tmp_path: Path) -> None:
    world = await demo_world(tmp_path)
    machine = world.suite.defender_endpoint.machines["device:laptop-zh-0412"]
    machine["computerDnsName"] = "nb041-renamed.corp.privatbank.example"
    today = await legacy(world)
    gold, _ = await gold_of(world)
    found = await on_gold(world, gold)
    assert [a.device_name for a in found.malware_alerts or []] == ["NB041-RENAMED"]
    assert found == today


def stealer(world: DemoWorld, alert_id: str, at: datetime, threat: str) -> None:
    world.suite.defender_endpoint.raise_alert(
        alert_id,
        "device:laptop-zh-0412",
        at,
        ["user:jmeier"],
        {
            "id": alert_id,
            "title": "Another stealer",
            "severity": "High",
            "category": "Malware",
            "threatFamilyName": threat,
        },
    )


async def test_alerts_come_in_the_order_the_product_lists_them(tmp_path: Path) -> None:
    """Gold orders malware alerts by the read each was last listed in and its place there.
    The mock product lists its alerts in creation order, in its alerts answer and its feed
    alike (``MockConnector.fetch_events`` sorts by time)."""
    world = await demo_world(tmp_path)
    stealer(world, "da-nb041-second", NOW - timedelta(minutes=5), "SecondLeech")
    today = await legacy(world)
    gold, _ = await gold_of(world)
    found = await on_gold(world, gold)
    assert [a.threat for a in found.malware_alerts or []] == ["VaultLeech", "SecondLeech"]
    assert found == today


async def test_an_old_alert_the_product_still_returns_is_on_both_sides_and_counts_nowhere(
    tmp_path: Path,
) -> None:
    """The documented limit (UEBA README, "Gold"): Gold lists alerts in the event feed's
    order, legacy in the alerts query's answer order. The mock appends the back-dated alert
    to its list (``raise_alert``) while its feed is in time order, so here the two orders
    differ; the alerts, the rest of the observations, the factors and the scores do not.

    Gold read the old alert when it happened, and the product still returns it today; it is
    outside UEBA's window, so it adds no factor."""
    world = await demo_world(tmp_path)
    old = NOW - timedelta(days=45)
    stealer(world, "da-nb041-old", old, "OldLeech")
    gold, _ = await gold_of(world, at=old + timedelta(hours=1), since=old - timedelta(hours=1))
    gold, _ = await gold_of(world, gold)
    today = await legacy(world)
    found = await on_gold(world, gold)
    assert [a.threat for a in today.malware_alerts or []] == ["VaultLeech", "OldLeech"]
    assert [a.threat for a in found.malware_alerts or []] == ["OldLeech", "VaultLeech"]
    assert sorted(a.model_dump_json() for a in found.malware_alerts or []) == sorted(
        a.model_dump_json() for a in today.malware_alerts or []
    )
    rest = {"malware_alerts"}
    assert found.model_dump(exclude=rest) == today.model_dump(exclude=rest)
    assert scores(found) == scores(today)
    jana = next(s for s in score_all(found, NOW) if s.user_id == "jmeier")
    assert jana.public.score == 14
