"""NB-043: the inventory sync with the ticketing switch on ``legacy`` and on ``gold``, and
the Gold of ticketing and sandbox against today's mapped reads, on the demo world.

**The sync.** One story of CMDB changes runs twice on a scratch database, each time from
an empty inventory and a fresh mock world (``apps/mockworld`` in process, the demo CMDB):

- ``legacy``: today's sync (the CMDB's three tables through today's ``servicenow-cmdb``
  connector) at each step's time;
- ``gold``: each step's CMDB read is the intake's ``table_cmdb_ci`` read, sealed by
  ``bronze-servicenow-cmdb`` (``knots.testing.BronzeReplay``, as the broker does), turned
  into Silver by ``silver-servicenow-cmdb`` and written as the Silver runtime writes it
  (the read time as ``observed_at``, the change notified); the ticketing ``gold.ipynb``
  runs in its long-lived kernel on the Gold runtime (NB-034, real sandbox) and commits
  ``gold.ticketing.services``; an equivalence run of the Gold version in PROD passes and
  is the evidence of a real switch to ``gold`` by another admin; the sync then reads the
  stores, never the CMDB.

After every step the services, instances, owners and entity graph rows (entities,
aliases, edges) and the step's outbox events are equal both ways. The steps: the demo
CMDB, an unchanged re-read, a moved host with a new owner, a dropped host, a malformed
service, an answer without services and an outage. The reports are equal too: in the
outage the ``gold`` sync never calls the CMDB, its newest read is older than two
intervals of its schedule, so it is ``degraded`` and writes nothing, as ``legacy`` is.

**Rejects of the read** (``silver_outcomes``): the read sealed by the Bronze seal writer,
Silver's rejects written as the Silver runtime writes them. An item Silver refuses blocks
the unlink of a host the CMDB dropped (it counts as a reject); a repeated host or service
number keeps the first and counts one reject, as today's sync does.

**Sandbox and vulnerabilities** (no consumer switches yet): today's ANY.RUN and Tenable
reads on the same world, through their Bronze and Silver notebooks into Silver; each
capability's ``gold.ipynb`` as an equivalence candidate in a fresh kernel over that
Silver (``candidate_gold``, the records kept in memory) equals the projection of today's
mapped reads and the query answers the enrichment reads.

Everything is fictional: the mock world's documentation addresses and ``.example``
domains. Without a database the tests skip (``conftest``); without the sandbox (Linux
x86-64, Landlock ABI 6) the kernel tests skip.
"""

import asyncio
import inspect
import json
import platform
import re
import sys
import time
import uuid
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import ClassVar, Final

import httpx
import pytest
from knots import SealedItem
from knots.notebook import sha256
from knots.sandbox import landlock_abi
from knots.testing import BronzeReplay, Flow
from pydantic import JsonValue, ValidationError
from sqlalchemy import delete, event, select, text, update
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ConnectorError,
    ConnectorEvent,
    ConnectorRegistry,
    DevFileSecretsProvider,
    InventoryItem,
    QueryResult,
)
from vibesoar_connector_sdk.broker.seal import SealCandidate, SealContext
from vibesoar_connector_sdk.kinds.sandbox import Analysis
from vibesoar_connector_sdk.kinds.vuln import Finding
from vibesoar_connectors_mock import (
    FailureMode,
    ScenarioEngine,
    ServiceNowCmdbMock,
    build_suite,
    demo,
    ensure_dev_secrets,
)
from vibesoar_connectors_mock.remote import PROD_TENANT, connect_suite, world_transport
from vibesoar_connectors_mock.remote.client import RemoteSuite
from vibesoar_connectors_mock.scenario import SEC_INC_48213
from vibesoar_connectors_mock.servicenow_cmdb import OWNERS
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.enums import Capability, ContextStatus, EntityKind
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.layers import BronzeStep
from vibesoar_contracts.notebooks import (
    CapabilitySwitchMode,
    EquivalenceRunStatus,
    NotebookKind,
    NotebookMeta,
)
from vibesoar_contracts.silver import (
    InventoryObservation,
    SampleVerdictRecord,
    VulnerabilityRecord,
)
from vibesoar_contracts.silver import ServiceRecord as GoldService
from vibesoar_db import capability_switches as switches
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_layers.calls import listen_connect
from vibesoar_layers.datasets import RecordWrite, RecordWriter
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.capability_data import equivalence
from vibesoar_worker.capability_data.catalog import GoldNotebook, SilverSchedule, StaticNotebooks
from vibesoar_worker.capability_data.equivalence import (
    EquivalenceJob,
    candidate_gold,
    evaluate,
    record,
)
from vibesoar_worker.capability_data.notify import SilverChange, notify_silver_changed
from vibesoar_worker.capability_data.port import GoldPort
from vibesoar_worker.capability_data.runtime import (
    GoldRuntime,
    GoldTickResult,
    GoldTickStatus,
    ScheduledReadSettings,
    record_read,
)
from vibesoar_worker.capability_data.settings import GoldSettings
from vibesoar_worker.capability_data.store import commit
from vibesoar_worker.capability_data.tasks import gold_equivalence_task, register_consumers
from vibesoar_worker.detection.normalize import known_entities
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.enrichment.gold import SANDBOX_CONSUMER, VULNERABILITIES_CONSUMER
from vibesoar_worker.inventory import InventorySync, runtime
from vibesoar_worker.inventory.models import Snapshot, normalise
from vibesoar_worker.inventory.service import (
    CONSUMER,
    INVENTORY_REQUEST,
    NoReadError,
    Read,
    SyncReport,
    gold_snapshot,
    outputs,
    register_consumer,
    switch_mode,
)
from vibesoar_worker.kernels.host import KernelHost, default_ports
from vibesoar_worker.kernels.lease import LocalLeases
from vibesoar_worker.kernels.settings import KernelSettings
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import Fetched, JsonObject, TickPort, TickRequest
from vibesoar_worker.silver_records.batch import wire_item
from vibesoar_worker.silver_records.store import INSERT_OUTCOMES

Json = dict[str, JsonValue]
Sessions = async_sessionmaker[AsyncSession]
ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
WORLD_URL: Final = "http://mock-world"
NOW: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
"""The world's fixed clock; the story's first step."""
SINCE: Final = NOW - timedelta(days=3)
CMDB_SOURCE: Final = "servicenow-cmdb"
TICKETING_GOLD: Final = CAPABILITIES / "ticketing" / "gold/gold.ipynb"
SANDBOX_GOLD: Final = CAPABILITIES / "sandbox" / "gold/gold.ipynb"
HOMES: Final = {CMDB_SOURCE: "ticketing", "tenable": "ticketing", "anyrun": "sandbox"}
JUSTIFICATION: Final = "Evidence for switching Ticketing to Gold (CHG-2026-143)"
MOVED_OWNER: Final = "kwalder"
ZIP_SHA256: Final = "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261"
TECHNIQUE: Final = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
DEVICES: Final = ("device:laptop-zh-0412", "device:laptop-zh-0388", "device:fs-zh01")


def sandbox_available() -> bool:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


needs_sandbox = pytest.mark.skipif(
    not sandbox_available(), reason="Gold kernels need Linux x86-64 with Landlock ABI 6"
)


@dataclass
class Recorder(httpx.AsyncBaseTransport):
    """Keeps each answer's body under the current read (``read``)."""

    inner: httpx.AsyncBaseTransport
    read: str = ""
    bodies: dict[str, list[JsonValue]] = field(default_factory=dict)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await self.inner.handle_async_request(request)
        raw = await response.aread()
        if self.read:
            self.bodies.setdefault(self.read, []).append(json.loads(raw) if raw else None)
        headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
        return httpx.Response(response.status_code, headers=headers, content=raw)


@dataclass
class DemoWorld:
    """A fresh PROD world with the fixed clock and SEC-INC-48213 replayed, its products
    through today's connectors over HTTP; the CMDB mock is the world's own."""

    cmdb: ServiceNowCmdbMock
    recorder: Recorder
    suite: RemoteSuite
    registry: ConnectorRegistry

    async def events(self, source: str) -> list[ConnectorEvent]:
        self.recorder.read = "events"
        try:
            return await self.suite.get(source).fetch_events(SINCE)
        finally:
            self.recorder.read = ""

    async def inventory(self, source: str) -> list[InventoryItem]:
        self.recorder.read = "inventory"
        self.recorder.bodies.pop("inventory", None)
        try:
            return await self.suite.get(source).fetch_inventory()
        finally:
            self.recorder.read = ""

    async def query(self, source: str, kind: str, params: Json) -> QueryResult:
        return await self.suite.get(source).query(kind, params)


async def demo_world(tmp_path: Path) -> DemoWorld:
    secrets_file, admin_file = tmp_path / "dev-secrets.json", tmp_path / "admin.json"
    ensure_dev_secrets(secrets_file)
    ensure_world_secrets(secrets_file, admin_file)
    suite = build_suite(now=lambda: NOW)
    await ScenarioEngine(suite, now=lambda: NOW).replay(SEC_INC_48213)
    sources = build_sources(now=lambda: NOW, generate=False, scheduled_outages=False)
    provider = DevFileSecretsProvider(secrets_file)
    app = create_app(
        MockWorldSettings(),
        secrets_provider=provider,
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=Worlds(World(PROD_TENANT, suite, sources, "demo", "off")),
        load_planters=False,
    )
    recorder = Recorder(httpx.ASGITransport(app=app))
    remote = connect_suite(world_transport(WORLD_URL, provider, transport=recorder))
    registry = ConnectorRegistry()
    await registry.register(remote.get(CMDB_SOURCE))
    cmdb = suite.get(CMDB_SOURCE)
    assert isinstance(cmdb, ServiceNowCmdbMock)
    return DemoWorld(cmdb, recorder, remote, registry)


def _intake_request(source: str, read: str) -> str:
    meta = BronzeReplay.load(
        CAPABILITIES / HOMES[source] / "bronze" / f"bronze-{source}.ipynb"
    ).meta
    assert meta is not None
    key = "id" if read == "events" else "entityId"
    for name, declared in meta.requests.items():
        mapped = declared.get("record")
        if isinstance(mapped, dict) and key in mapped:
            return name
    raise AssertionError(read)


def sealed_reads(source: str, bodies: Mapping[str, Sequence[JsonValue]]) -> list[SealedItem]:
    """The bodies of ``events`` and ``inventory`` sealed by the source's intake notebook."""
    replay = BronzeReplay.load(CAPABILITIES / HOMES[source] / "bronze" / f"bronze-{source}.ipynb")
    for read in ("events", "inventory"):
        for body in bodies.get(read, []):
            replay.answer(_intake_request(source, read), body)
    items: list[SealedItem] = []
    if bodies.get("events"):
        items.extend(replay.tick(operation="events", since=SINCE.isoformat()).items)
    if bodies.get("inventory"):
        items.extend(replay.tick(operation="inventory").items)
    return items


def silver_writer(source: str) -> RecordWriter:
    path = CAPABILITIES / HOMES[source] / "silver" / f"silver-{source}.ipynb"
    meta = NotebookMeta.model_validate(json.loads(path.read_text())["metadata"]["knots"])
    return RecordWriter.for_notebook(f"{HOMES[source]}/silver-{source}", 1, meta)


async def write_silver(
    sessions: Sessions, source: str, items: Sequence[SealedItem], at: datetime
) -> dict[str, int]:
    """Run the source's Silver notebook on ``items`` and commit what it emits as the Silver
    runtime does: the read time ``at``, one transaction, the change notified. Returns the
    records written per dataset name."""
    flow = Flow.load(CAPABILITIES / HOMES[source] / "silver" / f"silver-{source}.ipynb")
    result = flow.run(
        inputs={f"bronze.{source}": list(items)}, parameters={"observed_at": at.isoformat()}
    )
    writer = silver_writer(source)
    prepared, refused = writer.prepare_all(
        RecordWrite(w.dataset, w.record, observed_at=at) for w in result.written
    )
    assert refused == []
    counts: dict[str, int] = {}
    for p in prepared:
        counts[p.target.name] = counts.get(p.target.name, 0) + 1
    if prepared:
        async with sessions() as session, session.begin():
            await writer.write(session, prepared)
            await notify_silver_changed(session, [SilverChange(d, source) for d in sorted(counts)])
    return counts


def as_app_rw(engine: AsyncEngine) -> AsyncEngine:
    @event.listens_for(engine.sync_engine, "connect")
    def _set_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    return engine


@pytest.fixture
async def app_rw(database_url: str) -> AsyncIterator[tuple[AsyncEngine, Sessions]]:
    """The worker's login: ``app_rw`` in system scope."""
    engine = as_app_rw(async_engine(database_url))
    yield engine, system_sessions(engine)
    await engine.dispose()


async def wipe(owner: Sessions) -> None:
    """An empty inventory, graph, Silver and Gold, as at the start of a test."""
    async with owner() as session, session.begin():
        await session.execute(delete(db.TicketService))
        await session.execute(delete(db.Ticket).where(db.Ticket.id.like("SEC-VUL-%")))
        await session.execute(text("DELETE FROM entities"))
        await session.execute(delete(db.Service))
        await session.execute(delete(db.User).where(db.User.id.in_([*OWNERS, MOVED_OWNER])))
        await session.execute(delete(db.OutboxEvent))
        await session.execute(delete(db.GoldRecord))
        await session.execute(delete(db.SilverRecord))


def _row(model: object, skip: frozenset[str] = frozenset()) -> Json:
    table = getattr(type(model), "__table__")  # noqa: B009 - a mapped class's table
    found: Json = {}
    for column in table.columns:
        if column.name in skip:
            continue
        value = getattr(model, column.key)
        found[column.name] = json.loads(json.dumps(value, default=str))
    return found


async def state(owner: Sessions) -> dict[str, list[Json]]:
    """What the sync owns, row by row, sorted: services, instances, the owners, entities,
    aliases and edges. Server-set creation times and serial ids are left out (they differ
    between two databases for the same content); an entity keeps its id, its key."""
    skip = frozenset({"created_at", "updated_at", "id"})
    async with owner() as session:
        services = list(await session.scalars(select(db.Service).order_by(db.Service.id)))
        instances = list(
            await session.scalars(select(db.ServiceInstance).order_by(db.ServiceInstance.id))
        )
        users = list(
            await session.scalars(
                select(db.User).where(db.User.id.in_([*OWNERS, MOVED_OWNER])).order_by(db.User.id)
            )
        )
        entities = list(await session.scalars(select(db.Entity).order_by(db.Entity.id)))
        aliases = list(await session.scalars(select(db.EntityAlias).order_by(db.EntityAlias.alias)))
        edges = list(await session.scalars(select(db.Edge)))
    return {
        "services": [_row(r, frozenset({"created_at"})) for r in services],
        "instances": [_row(r, frozenset({"created_at"})) for r in instances],
        "owners": [
            {"id": u.id, "displayName": u.display_name, "roles": list(u.roles)} for u in users
        ],
        "entities": [{**_row(r, skip), "id": r.id} for r in entities],
        "aliases": [_row(r) for r in aliases],
        "edges": sorted(
            (_row(r, skip) for r in edges), key=lambda e: json.dumps(e, sort_keys=True)
        ),
    }


async def events_since(owner: Sessions, after: int) -> list[Json]:
    """The outbox events after id ``after`` as a sorted multiset (type, aggregate, payload)."""
    async with owner() as session:
        rows = await session.scalars(select(db.OutboxEvent).where(db.OutboxEvent.id > after))
        found = [
            {
                "type": r.event_type,
                "aggregate": f"{r.aggregate_type}:{r.aggregate_id}",
                "payload": json.loads(json.dumps(r.payload, default=str)),
            }
            for r in rows
        ]
    return sorted(found, key=lambda e: json.dumps(e, sort_keys=True))


async def last_event(owner: Sessions) -> int:
    async with owner() as session:
        newest = await session.scalar(
            select(db.OutboxEvent.id).order_by(db.OutboxEvent.id.desc()).limit(1)
        )
    return 0 if newest is None else newest


async def add_prod_gold(owner: Sessions) -> None:
    """``ticketing/gold`` version 1 as the life cycle leaves it in PROD (a sufficient test,
    deployed by ``admin1``, promoted by ``admin2``); once per database."""
    flow_id, now = "ticketing-gold", datetime(2026, 11, 8, 9, tzinfo=UTC)
    async with owner() as session, session.begin():
        for login in ("admin1", "admin2", "admin3"):
            await session.merge(db.User(id=login, display_name=login, roles=["platform_admin"]))
        if await session.get(db.Flow, flow_id) is None:
            session.add(
                db.Flow(
                    id=flow_id,
                    name="Ticketing Gold",
                    stage=FlowStage.CORRELATE,
                    repository_path="capabilities/ticketing/gold/gold.ipynb",
                    enabled=False,
                    capability_id=Capability.TICKETING,
                    notebook_kind=NotebookKind.GOLD,
                    notebook_stem="gold",
                )
            )
            await session.flush()
        if await session.get(db.FlowVersion, (flow_id, 1)) is not None:
            return
        session.add(
            db.FlowVersion(
                flow_id=flow_id,
                version=1,
                commit_sha=f"{1:040x}",
                branch="main",
                notebook_sha256=sha256(TICKETING_GOLD.read_bytes()),
                test_sha256="0" * 64,
                author_id="admin3",
                committed_at=now,
                test_passed=True,
                tests_run=6,
                tests_failed=0,
                coverage_percent=Decimal(100),
                test_ran_at=now,
                environment=FlowEnvironment.TEST,
                deployed_by="admin1",
                deployed_at=now,
                status=FlowVersionStatus.IN_TEST,
            )
        )
        await session.flush()
        session.add(
            db.FlowRun(
                flow_id=flow_id,
                version=1,
                environment=RunEnvironment.TEST,
                started_at=now,
                ended_at=now,
                status=FlowRunStatus.SUCCEEDED,
                input_count=1,
                output_count=1,
                rejected_count=0,
            )
        )
        await session.flush()
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == 1)
            .values(
                status=FlowVersionStatus.IN_PROD,
                environment=FlowEnvironment.PROD,
                promoted_by="admin2",
                promoted_at=now,
            )
        )


async def switch(
    owner: Sessions, mode: CapabilitySwitchMode, run_id: str | None = None, by: str = "admin2"
) -> None:
    """A row of ``capability_switches`` (the database checks a switch to ``gold``)."""
    async with owner() as session, session.begin():
        await session.merge(db.User(id=by, display_name=by, roles=["platform_admin"]))
        await switches.add_recorded(
            session,
            db.CapabilitySwitchRow(
                capability=Capability.TICKETING,
                mode=mode,
                gold_version=1 if mode is CapabilitySwitchMode.GOLD else None,
                equivalence_run_id=None if run_id is None else uuid.UUID(run_id),
                justification=JUSTIFICATION,
                switched_by=by,
            ),
        )


@pytest.fixture
async def legacy_after(sessions: Sessions) -> AsyncIterator[None]:
    """Ticketing is ``legacy`` before and after the test (the other inventory tests run
    today's sync), and the test's inventory is gone."""
    await switch(sessions, CapabilitySwitchMode.LEGACY, by="admin1")
    yield
    await switch(sessions, CapabilitySwitchMode.LEGACY, by="admin1")
    runtime.configure(None)
    await wipe(sessions)


class NoKernels:
    async def kernels(self) -> list[KernelSpec]:
        return []


def fast_kernels() -> KernelSettings:
    return KernelSettings.model_validate(
        {
            "enabled": True,
            "poll_seconds": 0.2,
            "heartbeat_seconds": 0.5,
            "backoff_seconds": 0.1,
            "backoff_max_seconds": 0.4,
            "tick_timeout_seconds": 5.0,
            "start_timeout_seconds": 10.0,
            "stop_seconds": 2.0,
        }
    )


@dataclass
class TicketingGold:
    runtime: GoldRuntime
    host: KernelHost
    results: list[GoldTickResult]

    async def written_after(self, seen: int, seconds: float = 20.0) -> GoldTickResult:
        """The first committed tick after result ``seen`` that read records."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            for result in self.results[seen:]:
                if result.status is GoldTickStatus.WRITTEN and result.records_read > 0:
                    return result
                assert result.status is not GoldTickStatus.FAILED, result.code
            await asyncio.sleep(0.05)
        raise AssertionError("no Gold tick")

    async def aclose(self) -> None:
        await self.runtime.aclose()
        await self.host.aclose()


async def start_gold(engine: AsyncEngine, sessions: Sessions) -> TicketingGold:
    notebook = GoldNotebook.load("ticketing/gold", 1, TICKETING_GOLD.read_bytes())
    results: list[GoldTickResult] = []
    gold = GoldRuntime(
        StaticNotebooks(gold=[notebook]),
        sessions,
        settings=GoldSettings(debounce_ms=50, poll_seconds=0.2),
        observe=results.append,
    )
    host = KernelHost(
        catalog=gold.catalog(NoKernels()),
        leases=LocalLeases(),
        settings=fast_kernels(),
        ports=gold.ports(default_ports),
    )
    await host.start()
    await gold.start(host, connect=listen_connect(engine))
    assert await gold.wait_listening(5)
    return TicketingGold(gold, host, results)


def _move_and_hand_over(cmdb: ServiceNowCmdbMock) -> None:
    cmdb.move_host(demo.LAPTOP_NAME, "AT-1044")
    cmdb.set_owner("AA-1107", MOVED_OWNER, "K. Walder")


def _drop_host(cmdb: ServiceNowCmdbMock) -> None:
    cmdb.hosts[:] = [h for h in cmdb.hosts if h["name"] != demo.LAPTOP_2_NAME]


def _malformed_service(cmdb: ServiceNowCmdbMock) -> None:
    finance = next(s for s in cmdb.services if s["number"] == "AA-1107")
    finance["busines_criticality"] = "<script>banana</script>"


def _no_services(cmdb: ServiceNowCmdbMock) -> None:
    cmdb.services.clear()


def _outage(cmdb: ServiceNowCmdbMock) -> None:
    cmdb.inject_failure(FailureMode.SERVER_ERROR)


def _nothing(cmdb: ServiceNowCmdbMock) -> None:
    del cmdb


STEPS: Final[tuple[tuple[str, Callable[[ServiceNowCmdbMock], None]], ...]] = (
    ("the demo CMDB", _nothing),
    ("an unchanged re-read", _nothing),
    ("a moved host and a new owner", _move_and_hand_over),
    ("a dropped host", _drop_host),
    ("a malformed service", _malformed_service),
    ("an answer without services", _no_services),
    ("an outage", _outage),
)


@dataclass(frozen=True)
class Step:
    report: SyncReport
    state: dict[str, list[Json]]
    events: list[Json]

    def counts(self) -> tuple[int, int, int, int, dict[str, JsonValue] | None]:
        r = self.report
        changes = None if r.changes is None else r.changes.payload()
        return (r.services, r.instances, r.hosts, r.rejected, changes)


def at(step: int) -> datetime:
    return NOW + timedelta(hours=step)


def clock(moment: datetime) -> Callable[[], datetime]:
    return lambda: moment


async def legacy_story(world: DemoWorld, sessions: Sessions, owner: Sessions) -> list[Step]:
    steps: list[Step] = []
    for index, (_name, change) in enumerate(STEPS):
        change(world.cmdb)
        before = await last_event(owner)
        sync = InventorySync(sessions, world.registry, now=clock(at(index)))
        report = await sync.run()
        steps.append(Step(report, await state(owner), await events_since(owner, before)))
    return steps


async def cmdb_read(world: DemoWorld) -> list[SealedItem] | None:
    """Today's intake read of the CMDB (``table_cmdb_ci``), sealed; ``None`` in an outage
    (the intake's tick fails and seals nothing)."""
    try:
        await world.inventory(CMDB_SOURCE)
    except ConnectorError:
        return None
    return sealed_reads(CMDB_SOURCE, {"inventory": world.recorder.bodies["inventory"]})


CMDB_SCHEDULE: Final = SilverSchedule(
    notebook_id="ticketing/silver-servicenow-cmdb",
    version=3,
    source=CMDB_SOURCE,
    every_seconds=900,
)


async def scheduled_read(sessions: Sessions, started: datetime, *, failed: bool = False) -> None:
    """The scheduled read's attempt as the Gold runtime records it (``scheduled_reads``,
    NB-041): the Gold consumers' view of the CMDB as a source."""
    await record_read(sessions, CMDB_SCHEDULE, started, "unavailable" if failed else None, None)


async def evidence(sessions: Sessions, owner: Sessions) -> str:
    """A real equivalence run of the PROD Gold version, by ``admin1``: its id.

    It is the inventory sync's evidence: the enrichment's vulnerabilities consumer (NB-092,
    its own module) reads the enrichment's runtime, which this story does not build, so it
    is unregistered. It compares the services, instances, hosts and the rejected count."""
    found = EquivalenceJob.model_validate(
        {
            "runId": str(uuid.uuid4()),
            "capability": "ticketing",
            "goldVersion": 1,
            "requestedBy": "admin1",
            "startedAt": (datetime.now(UTC) - timedelta(seconds=5)).isoformat(),
            "justification": JUSTIFICATION,
        }
    )

    async def no_loader(_id: str, _v: int, _c: str, _d: str) -> GoldNotebook | None:
        return None

    equivalence.unregister(VULNERABILITIES_CONSUMER)
    result = await evaluate(found, sessions, no_loader)
    assert result.consumers == (CONSUMER,)
    assert result.status is EquivalenceRunStatus.PASSED, result
    services, instances, hosts, rejected = 17, 48, 121, 1
    assert result.compared == services + instances + hosts + rejected
    assert await record(sessions, found, result, datetime.now(UTC))
    async with owner() as session:
        row = await session.get(db.GoldEquivalenceRunRow, uuid.UUID(found.run_id))
    assert row is not None
    assert row.status is EquivalenceRunStatus.PASSED
    return found.run_id


async def gold_story(
    world: DemoWorld, engine: AsyncEngine, sessions: Sessions, owner: Sessions
) -> list[Step]:
    """The story on Gold. Each sync runs at its read's time: the clock only judges the
    read's age."""
    gold = await start_gold(engine, sessions)
    steps: list[Step] = []
    try:
        for index, (_name, change) in enumerate(STEPS):
            change(world.cmdb)
            seen = len(gold.results)
            sealed = await cmdb_read(world)
            await scheduled_read(sessions, at(index), failed=sealed is None)
            written = await write_silver(sessions, CMDB_SOURCE, sealed or [], at(index))
            if written.get("cmdb_services"):
                await gold.written_after(seen)
            if index == 0:
                await add_prod_gold(owner)
                runtime.configure(InventorySync(sessions, world.registry, now=clock(at(0))))
                await switch(owner, CapabilitySwitchMode.GOLD, await evidence(sessions, owner))
            before = await last_event(owner)
            sync = InventorySync(sessions, world.registry, now=clock(at(index)))
            report = await sync.run()
            steps.append(Step(report, await state(owner), await events_since(owner, before)))
    finally:
        await gold.aclose()
    return steps


@needs_sandbox
async def test_the_sync_is_the_same_with_legacy_and_gold(
    tmp_path: Path,
    sessions: Sessions,
    app_rw: tuple[AsyncEngine, Sessions],
    legacy_after: None,
) -> None:
    """In the outage step Gold's latest scheduled read failed (``scheduled_reads``, NB-041's
    rule), so the sync is degraded and writes nothing, as legacy's. AA-1107's last valid
    read was the dropped host's step: the malformed read and the outage left it, so its age
    shows them."""
    del legacy_after
    engine, worker = app_rw
    register_consumer()
    try:
        legacy_world = await demo_world(tmp_path / "legacy")
        legacy = await legacy_story(legacy_world, worker, sessions)
        await wipe(sessions)
        gold_world = await demo_world(tmp_path / "gold")
        gold = await gold_story(gold_world, engine, worker, sessions)
    finally:
        equivalence.unregister(CONSUMER)

    async with sessions() as session:
        assert await switch_mode(session) is CapabilitySwitchMode.GOLD
    assert len(legacy) == len(gold) == len(STEPS)
    for (name, _), old, new in zip(STEPS, legacy, gold, strict=True):
        assert new.state == old.state, name
        assert new.events == old.events, name
        assert new.report.status is old.report.status, name
        assert new.counts() == old.counts(), name
    first = legacy[0]
    assert first.report.status is ContextStatus.OK
    assert (first.report.services, first.report.instances, first.report.hosts) == (17, 48, 121)
    assert first.events, "the first sync writes the graph"
    assert legacy[1].events == [], "an unchanged CMDB changes nothing"
    assert legacy[2].report.changes is not None
    assert legacy[2].report.changes.edges_removed == 2
    assert legacy[3].report.changes is not None
    assert legacy[3].report.changes.hosts_unlinked == 1
    assert legacy[4].report.rejected > 0
    for empty in (legacy[5], legacy[6]):
        assert empty.report.status is ContextStatus.DEGRADED
        assert empty.events == []
    services = {s["id"]: s for s in gold[-1].state["services"]}
    assert services["AA-1107"]["synced_at"] == str(at(3))
    assert services["AA-1042"]["synced_at"] == str(at(4))
    assert services["AA-1107"]["criticality"] == "tier1", "the last valid record stays"
    assert services["AA-1107"]["owner_id"] == MOVED_OWNER


async def test_without_a_cmdb_read_in_silver_the_gold_sync_writes_nothing(
    sessions: Sessions, app_rw: tuple[AsyncEngine, Sessions], registry: ConnectorRegistry
) -> None:
    await wipe(sessions)
    read_but_nothing_in_silver = datetime.now(UTC)
    await scheduled_read(app_rw[1], read_but_nothing_in_silver)
    report = await InventorySync(app_rw[1], registry).read_gold()
    assert isinstance(report, SyncReport)
    assert report.status is ContextStatus.DEGRADED
    assert report.message == ("ticketing Gold: NoReadError; the last synced inventory is kept")


async def test_a_store_outage_degrades_the_gold_sync_and_writes_nothing(
    registry: ConnectorRegistry,
) -> None:
    class Down(AbstractAsyncContextManager[AsyncSession]):
        async def __aenter__(self) -> AsyncSession:
            raise OperationalError("SELECT", {}, OSError("the database is down"))

        async def __aexit__(self, *_exc: object) -> None:
            return None

    def down() -> Down:
        return Down()

    sync = InventorySync(down, registry)
    report = await sync.read_gold()
    assert isinstance(report, SyncReport)
    assert report.status is ContextStatus.DEGRADED
    assert await sync.mode() is CapabilitySwitchMode.LEGACY, "an unreadable switch is legacy"


def gold_services(cmdb: ServiceNowCmdbMock) -> list[GoldService]:
    """The Gold services of the CMDB's valid services (what ``silver-servicenow-cmdb``
    keeps of them: the sync's parser, NB-031)."""
    return [
        GoldService(
            source_id=CMDB_SOURCE,
            service_id=s.id,
            entity_id=s.entity_id,
            name=s.name,
            description=s.description,
            criticality=s.criticality,
            data_classification=s.data_classification,
            owner_id=s.owner_id,
            owner_name=s.owner_name,
            business_unit=s.business_unit,
        )
        for s in normalise(cmdb.services, [], []).services.values()
    ]


async def silver_read(cmdb: ServiceNowCmdbMock, observed: datetime) -> list[InventoryObservation]:
    """The CMDB's inventory items as ``silver.inventory`` keeps them (one per entity id)."""
    return [
        InventoryObservation(
            source_id=CMDB_SOURCE,
            entity_id=i.entity_id,
            kind=i.kind,
            display_name=i.display_name,
            attributes=i.attributes,
            observed_at=observed,
        )
        for i in await cmdb.fetch_inventory()
    ]


def today(cmdb: ServiceNowCmdbMock) -> Snapshot:
    return normalise(cmdb.services, cmdb.instances, cmdb.hosts)


async def test_the_snapshot_is_the_newest_read_through_the_syncs_parser() -> None:
    cmdb = ServiceNowCmdbMock()
    older = await silver_read(cmdb, NOW)
    _drop_host(cmdb)
    newer = await silver_read(cmdb, at(1))
    read = gold_snapshot(gold_services(cmdb), [*older, *newer][::-1])
    assert read.at == at(1)
    assert read.snapshot == today(cmdb)
    assert "device:laptop-zh-0388" not in read.snapshot.hosts


async def test_a_service_listed_invalid_or_without_gold_is_rejected_as_today() -> None:
    """Gold keeps the last valid record of AA-1107, taken before it is made malformed."""
    cmdb = ServiceNowCmdbMock()
    services = gold_services(cmdb)
    _malformed_service(cmdb)
    read = gold_snapshot(services, await silver_read(cmdb, NOW))
    assert read.snapshot == today(cmdb)
    assert read.snapshot.rejected > 1
    without = gold_snapshot(
        [s for s in services if s.service_id != "AA-1210"],
        await silver_read(ServiceNowCmdbMock(), NOW),
    )
    assert "AA-1210" not in without.snapshot.services
    assert without.snapshot.rejected > 1


async def test_other_kinds_and_other_sources_are_left_out() -> None:
    cmdb = ServiceNowCmdbMock()
    other = InventoryObservation(
        source_id=CMDB_SOURCE,
        entity_id="application:7-zip",
        kind=EntityKind.APPLICATION,
        display_name="7-Zip",
        attributes={},
        observed_at=NOW,
    )
    foreign = gold_services(cmdb)[0].model_copy(update={"source_id": "another-cmdb"})
    read = gold_snapshot(
        [foreign, *gold_services(cmdb)[1:]], [other, *await silver_read(cmdb, NOW)]
    )
    assert read.snapshot.rejected == 1 + sum(
        1 + sum(1 for h in cmdb.hosts if h["u_service_instance"] == i["number"])
        for i in cmdb.instances
        if i["service"] == foreign.service_id
    )


def test_no_read_is_no_snapshot() -> None:
    with pytest.raises(NoReadError):
        gold_snapshot([], [])


def test_the_consumers_output_names_every_record_and_the_rejects() -> None:
    snapshot = today(ServiceNowCmdbMock())
    found = outputs(snapshot)
    assert len(found) == 17 + 48 + 121 + 1
    assert found["rejected"] == {"count": 0}
    assert found["service:AA-1107"]["criticality"] == "tier1"
    assert found["host:device:fs-zh01"]["instance_id"] == "AT-1108"
    assert isinstance(Read(snapshot, NOW).at, datetime)


async def silver_of_today(world: DemoWorld, sessions: Sessions, source: str) -> None:
    """Today's ``fetch_events`` and ``fetch_inventory`` of ``source``, sealed and written to
    Silver as the Silver runtime writes them."""
    world.recorder.bodies.clear()
    await world.events(source)
    events = list(world.recorder.bodies.get("events", []))
    await world.inventory(source)
    bodies = {"events": events, "inventory": world.recorder.bodies.get("inventory", [])}
    await write_silver(sessions, source, sealed_reads(source, bodies), NOW)


async def candidate(data: bytes, capability: str, sessions: Sessions, dataset: str) -> list[Json]:
    """The Gold notebook at ``path`` as an equivalence candidate: one fresh kernel over the
    Silver of the database, its records in memory (never stored)."""
    notebook = GoldNotebook.load(f"{capability}/gold", 1, data)
    view = await candidate_gold(notebook, sessions, GoldSettings())
    assert view is not None
    return [r.model_dump(mode="json", by_alias=True) for r in await view.records(dataset)]


def project_analysis(event: ConnectorEvent) -> SampleVerdictRecord | None:
    """Today's ``analysis.completed`` event as the contract's record (NB-031's projection of
    the mapped read), or ``None`` when the contract refuses it."""
    payload = event.payload
    main = payload.get("mainObject")
    mitre = payload.get("mitre")
    ids = [m.get("id") for m in mitre if isinstance(m, dict)] if isinstance(mitre, list) else []
    found = [str(i).upper() for i in ids if isinstance(i, str) and TECHNIQUE.match(i.upper())]
    refs = [e for e in known_entities(event.entity_ids) if e.startswith(("ip:", "domain:"))]
    try:
        return SampleVerdictRecord.model_validate(
            {
                "sourceId": "anyrun",
                "fileId": f"file:{main.get('sha256')}" if isinstance(main, dict) else None,
                "taskId": payload.get("taskId"),
                "verdict": payload.get("verdict"),
                "score": payload.get("score"),
                "threatName": payload.get("threatName"),
                "techniques": list(dict.fromkeys(found)),
                "contactedIds": refs,
                "reportRef": payload.get("reportRef"),
                "completedAt": payload.get("completedAt"),
                **{
                    name: payload.get(name)
                    for name in (
                        "status",
                        "environment",
                        "mainObject",
                        "tags",
                        "mitre",
                        "droppedFiles",
                        "network",
                        "iocs",
                    )
                },
            }
        )
    except ValidationError:
        return None


def project_findings(inventory: Sequence[InventoryItem]) -> list[VulnerabilityRecord]:
    """Today's Tenable assets, each finding on the device listed before it, as the
    contract's record (NB-031's projection of the mapped read)."""
    found: list[VulnerabilityRecord] = []
    device: str | None = None
    for item in inventory:
        if item.kind is EntityKind.DEVICE:
            device = item.entity_id
            continue
        if item.kind is not EntityKind.VULNERABILITY or device is None:
            continue
        a = item.attributes
        try:
            found.append(
                VulnerabilityRecord.model_validate(
                    {
                        "sourceId": "tenable",
                        "deviceId": device,
                        "vulnerabilityId": item.entity_id,
                        "applicationId": a.get("applicationId"),
                        "pluginId": a.get("pluginId"),
                        "name": a.get("pluginName"),
                        "cves": a.get("cve", []),
                        "severity": a.get("severity"),
                        "cvssV3": a.get("cvssV3BaseScore"),
                        "vpr": a.get("vpr"),
                        "exploitAvailable": a.get("exploitAvailable"),
                        "installedVersion": a.get("installedVersion"),
                        "fixedVersion": a.get("fixedVersion"),
                        "state": a.get("state"),
                        "firstFound": a.get("firstFound"),
                        "lastFound": a.get("lastFound"),
                        "path": a.get("path"),
                        "cisaKnownExploited": a.get("cisaKnownExploited"),
                    }
                )
            )
        except ValidationError:
            continue
    return found


def by_key(records: Sequence[Json], *key: str) -> dict[str, Json]:
    """Records by their dataset key, the later one winning (the store's latest wins)."""
    return {"/".join(str(r[k]) for k in key): r for r in records}


@needs_sandbox
async def test_sample_verdicts_are_todays_mapped_analyses(
    tmp_path: Path, sessions: Sessions, app_rw: tuple[AsyncEngine, Sessions]
) -> None:
    await wipe(sessions)
    world = await demo_world(tmp_path)
    events = await world.events("anyrun")
    await silver_of_today(world, app_rw[1], "anyrun")
    gold = await candidate(SANDBOX_GOLD.read_bytes(), "sandbox", app_rw[1], "sample_verdicts")

    projected = [
        p.model_dump(mode="json", by_alias=True)
        for e in events
        if e.kind == "analysis.completed" and (p := project_analysis(e)) is not None
    ]
    assert projected, "the demo world has a completed analysis"
    assert by_key(gold, "sourceId", "fileId") == by_key(projected, "sourceId", "fileId")
    answer = (await world.query("anyrun", "analysis", {"sha256": ZIP_SHA256})).items
    report = Analysis.model_validate(answer[0])
    [demo_verdict] = [r for r in gold if r["fileId"] == f"file:{ZIP_SHA256}"]
    assert (
        demo_verdict["verdict"],
        demo_verdict["score"],
        demo_verdict["threatName"],
        demo_verdict["reportRef"],
    ) == (report.verdict, report.score, report.threat_name, report.report_ref)
    assert demo_verdict["verdict"] == "malicious"
    await wipe(sessions)


@needs_sandbox
async def test_vulnerabilities_are_todays_mapped_findings(
    tmp_path: Path, sessions: Sessions, app_rw: tuple[AsyncEngine, Sessions]
) -> None:
    await wipe(sessions)
    world = await demo_world(tmp_path)
    inventory = await world.inventory("tenable")
    await silver_of_today(world, app_rw[1], "tenable")
    gold = await candidate(TICKETING_GOLD.read_bytes(), "ticketing", app_rw[1], "vulnerabilities")

    key = ("sourceId", "deviceId", "vulnerabilityId")
    projected = [r.model_dump(mode="json", by_alias=True) for r in project_findings(inventory)]
    assert projected, "the demo world has findings"
    assert by_key(gold, *key) == by_key(projected, *key)
    for device in DEVICES:
        answer = (await world.query("tenable", "asset_vulnerabilities", {"deviceId": device})).items
        findings = [Finding.model_validate(i) for i in answer]
        mine = [r for r in gold if r["deviceId"] == device]
        assert sorted(
            (r["pluginId"], r["severity"], r["exploitAvailable"], r["cves"]) for r in mine
        ) == sorted(
            (
                f.model_extra["pluginId"] if f.model_extra else None,
                f.severity,
                f.exploit_available,
                f.cve,
            )
            for f in findings
        )
    await wipe(sessions)


SILVER_FLOW: Final = "ticketing-silver-servicenow-cmdb"


class GoldSync(InventorySync):
    """The sync with the ticketing switch on ``gold`` (the switch itself is the story's)."""

    async def mode(self) -> CapabilitySwitchMode:
        return CapabilitySwitchMode.GOLD


async def sealed_cmdb_read(
    sessions: Sessions, cmdb: ServiceNowCmdbMock, at: datetime
) -> list[SealedItem]:
    """The CMDB's inventory items sealed by the Bronze seal writer (the database dates
    them), then Silver's records and rejects written as the Silver runtime writes them."""
    items = await cmdb.fetch_inventory()
    writer = BronzeSealWriter(sessions, item_id=signal_id, settings=BronzeSettings(enabled=True))
    payloads: list[Json] = [i.model_dump(mode="json", by_alias=True) for i in items]
    receipts = await writer.seal(
        SealContext(CMDB_SOURCE, INVENTORY_REQUEST, BronzeStep.REQUEST),
        [
            SealCandidate(
                event_kind=i.kind.value,
                occurred_at=None,
                size=len(json.dumps(p)),
                transport_id=i.entity_id,
                entity_ids=(i.entity_id,),
                payload=p,
            )
            for i, p in zip(items, payloads, strict=True)
        ],
    )
    sealed = [
        SealedItem(wire_item(r.item_id, r.sha256, INVENTORY_REQUEST, p, i))
        for r, p, i in zip(receipts, payloads, items, strict=True)
    ]
    keys = {str(r.item_id): r.received_at for r in receipts}
    flow = Flow.load(CAPABILITIES / "ticketing" / "silver/silver-servicenow-cmdb.ipynb")
    result = flow.run(
        inputs={f"bronze.{CMDB_SOURCE}": sealed}, parameters={"observed_at": at.isoformat()}
    )
    writer_ = silver_writer(CMDB_SOURCE)
    prepared, refused = writer_.prepare_all(
        RecordWrite(w.dataset, w.record, observed_at=at) for w in result.written
    )
    assert refused == []
    skipped = [s for s in result.skipped if s.reason is not None]
    async with sessions() as session, session.begin():
        await writer_.write(session, prepared)
        if skipped:
            await session.execute(
                INSERT_OUTCOMES,
                {
                    "flow_id": SILVER_FLOW,
                    "flow_version": 2,
                    "received_at": [keys[s.item].isoformat() for s in skipped],
                    "item_id": [s.item for s in skipped],
                    "reason": [s.reason for s in skipped],
                    "fields": [chr(31).join(s.fields) for s in skipped],
                },
            )
    return sealed


async def commit_ticketing_gold(sessions: Sessions) -> None:
    """One Gold tick of ``ticketing/gold.ipynb`` over the stored Silver, committed by the
    Gold runtime's port and store (the notebook runs in process here; the story runs it in
    its kernel)."""
    notebook = GoldNotebook.load("ticketing/gold", 1, TICKETING_GOLD.read_bytes())
    port = GoldPort(
        capability=Capability.TICKETING,
        notebook_id="ticketing/gold",
        version=1,
        meta=notebook.meta,
        sessions=sessions,
        max_input_records=50_000,
    )
    services = await port.read("silver.cmdb_services", CMDB_SOURCE)
    findings = await port.read("silver.vulnerability_findings", "tenable")
    result = Flow.load(TICKETING_GOLD).run(
        inputs={
            f"silver.cmdb_services@{CMDB_SOURCE}": services,
            "silver.vulnerability_findings@tenable": findings,
        }
    )
    for written in result.written:
        assert await port.emit_record(written.dataset, written.record, None)
    await commit(sessions, port)


def nested(document: Json, *names: str) -> JsonValue:
    """A nested field of a JSON row."""
    found: JsonValue = document
    for name in names:
        assert isinstance(found, dict), name
        found = found.get(name)
    return found


def a_read_time() -> datetime:
    """A read time just before the database dates its seals."""
    return datetime.now(UTC) - timedelta(seconds=2)


async def test_a_host_silver_refused_blocks_the_unlink_and_counts_as_a_reject(
    sessions: Sessions, app_rw: tuple[AsyncEngine, Sessions], registry: ConnectorRegistry
) -> None:
    """NB-041's rule: a last success older than three intervals writes nothing, and so does
    a failed latest scheduled read."""
    worker = app_rw[1]
    await wipe(sessions)
    cmdb = ServiceNowCmdbMock()
    first = a_read_time()
    await scheduled_read(worker, first)
    await sealed_cmdb_read(worker, cmdb, first)
    await commit_ticketing_gold(worker)
    sync = GoldSync(worker, registry, now=clock(first), seal_tolerance=timedelta(0))
    assert (await sync.run()).rejected == 0

    _drop_host(cmdb)
    wide = next(h for h in cmdb.hosts if h["name"] == "FS-ZH01")
    beyond_silver_inventorys_64_fields = {f"u_field_{n}": n for n in range(60)}
    wide.update(beyond_silver_inventorys_64_fields)
    second = a_read_time()
    await scheduled_read(worker, second)
    await sealed_cmdb_read(worker, cmdb, second)
    await commit_ticketing_gold(worker)
    before = await state(sessions)
    report = await GoldSync(worker, registry, now=clock(second), seal_tolerance=timedelta(0)).run()

    assert report.status is ContextStatus.OK
    assert report.rejected == 1, "Silver's reject of FS-ZH01 is a reject of the read"
    assert report.changes is not None
    assert report.changes.hosts_unlinked == 0, "a read with a reject never unlinks"
    after = await state(sessions)
    dropped = next(e for e in after["entities"] if e["id"] == "device:laptop-zh-0388")
    assert nested(dropped, "attributes", "serviceInstanceId") == "AT-1043"
    assert after["edges"] == before["edges"]
    stale = await GoldSync(
        worker, registry, now=clock(second + timedelta(minutes=46)), seal_tolerance=timedelta(0)
    ).run()
    assert stale.status is ContextStatus.DEGRADED
    assert await state(sessions) == after
    await scheduled_read(worker, second + timedelta(seconds=1), failed=True)
    failed = await GoldSync(
        worker, registry, now=clock(second + timedelta(seconds=2)), seal_tolerance=timedelta(0)
    ).run()
    assert failed.status is ContextStatus.DEGRADED
    assert await state(sessions) == after
    await wipe(sessions)


async def test_a_repeated_number_or_host_keeps_the_first_and_counts_as_today(
    sessions: Sessions, app_rw: tuple[AsyncEngine, Sessions], registry: ConnectorRegistry
) -> None:
    worker = app_rw[1]

    def repeat(cmdb: ServiceNowCmdbMock) -> None:
        workplace = next(s for s in cmdb.services if s["number"] == "AA-1042")
        cmdb.services.append({**workplace, "name": "A second Client Workplace"})
        server = next(h for h in cmdb.hosts if h["name"] == "FS-ZH01")
        cmdb.hosts.append({**server, "os": "Windows Server 2025 Standard"})

    await wipe(sessions)
    gold_cmdb = ServiceNowCmdbMock()
    repeat(gold_cmdb)
    read_at = a_read_time()
    await scheduled_read(worker, read_at)
    await sealed_cmdb_read(worker, gold_cmdb, read_at)
    await commit_ticketing_gold(worker)
    gold = await GoldSync(worker, registry, now=clock(read_at), seal_tolerance=timedelta(0)).run()
    gold_state = await state(sessions)

    await wipe(sessions)
    legacy_cmdb = ServiceNowCmdbMock()
    repeat(legacy_cmdb)
    legacy_registry = ConnectorRegistry()
    await legacy_registry.register(legacy_cmdb)
    legacy = await InventorySync(worker, legacy_registry, now=clock(read_at)).run()
    legacy_state = await state(sessions)

    assert legacy.rejected == 2
    assert (gold.status, gold.rejected) == (legacy.status, legacy.rejected)
    assert gold_state == legacy_state
    workplace = next(s for s in gold_state["services"] if s["id"] == "AA-1042")
    assert workplace["name"] == "Client Workplace", "the first one wins"
    server = next(e for e in gold_state["entities"] if e["id"] == "device:fs-zh01")
    assert nested(server, "attributes", "cmdb", "os") == "Windows Server 2022 Standard"
    await wipe(sessions)


def test_late_consumers_register_before_an_equivalence_run() -> None:
    equivalence.unregister(CONSUMER)
    register_consumers()
    assert [c.name for c in equivalence.consumers_of(Capability.TICKETING)] == [
        VULNERABILITIES_CONSUMER,
        CONSUMER,
    ]
    assert "register_consumers()" in inspect.getsource(gold_equivalence_task)
    for name in (CONSUMER, VULNERABILITIES_CONSUMER, SANDBOX_CONSUMER):
        equivalence.unregister(name)


GOLDEN_WIRE: Final = ROOT / "packages/connectors-mock/tests/remote/golden/wire-2026-11.jsonl"
GOLDEN_SHA256: Final = "4a5d22fc057d0ee9d6958c0faf2c6b217aab5a414b1cf29106df92a5c0037b54"
"""``wire-2026-11.jsonl`` as frozen for the run (docs/history/notebooks/NOTEBOOKS_BACKLOG.md
section 0)."""
SCHEDULED: Final = (
    ("ticketing", CMDB_SOURCE, 900),
    ("ticketing", "tenable", 21_600),
    ("sandbox", "anyrun", 300),
)


class CountingPort(TickPort):
    """The broker of the intake kernels: counts every request a tick asks for, sends none."""

    fetched: ClassVar[list[str]] = []

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        del params
        CountingPort.fetched.append(name)
        return Fetched([])


def counting_ports(spec: KernelSpec, request: TickRequest) -> TickPort:
    del spec, request
    return CountingPort()


class Clock:
    def __init__(self) -> None:
        self.offset = 0.0

    def __call__(self) -> float:
        return time.monotonic() + self.offset


def test_the_new_silver_versions_declare_their_schedules() -> None:
    for capability, source, every in SCHEDULED:
        data = (CAPABILITIES / capability / "silver" / f"silver-{source}.ipynb").read_bytes()
        schedule = SilverSchedule.load(f"{capability}/silver-{source}", 2, data)
        assert schedule is not None
        assert (schedule.source, schedule.every_seconds) == (source, every)


@needs_sandbox
@pytest.mark.parametrize("opened", [False, True], ids=["legacy", "opted-in"])
async def test_on_legacy_the_scheduled_reads_send_nothing(
    sessions: Sessions, app_rw: tuple[AsyncEngine, Sessions], legacy_after: None, opened: bool
) -> None:
    """NB-041's gate: with ticketing and sandbox on ``legacy`` the three new schedules send
    nothing and the golden wire log stays as it is; opened (the equivalence opt-in) each
    read is its intake's own: ``table_cmdb_ci`` and ``assets`` (inventory ticks), and
    ANY.RUN's ``history`` (an events tick)."""
    del legacy_after
    engine, worker = app_rw
    async with sessions() as session:
        assert await switch_mode(session) is CapabilitySwitchMode.LEGACY
        assert await switch_mode(session, Capability.SANDBOX) is CapabilitySwitchMode.LEGACY
    schedules: list[SilverSchedule] = []
    intakes: list[KernelSpec] = []
    for capability, source, _every in SCHEDULED:
        data = (CAPABILITIES / capability / "silver" / f"silver-{source}.ipynb").read_bytes()
        found = SilverSchedule.load(f"{capability}/silver-{source}", 2, data)
        assert found is not None
        schedules.append(found)
        intake = CAPABILITIES / capability / "bronze" / f"bronze-{source}.ipynb"
        intakes.append(
            KernelSpec(
                notebook_id=f"{capability}/bronze-{source}", version=1, notebook=intake.read_bytes()
            )
        )
    golds = [
        GoldNotebook.load("ticketing/gold", 1, TICKETING_GOLD.read_bytes()),
        GoldNotebook.load("sandbox/gold", 1, SANDBOX_GOLD.read_bytes()),
    ]
    clock = Clock()
    gold = GoldRuntime(
        StaticNotebooks(gold=golds, silver=schedules),
        worker,
        settings=GoldSettings(debounce_ms=50, poll_seconds=0.2),
        clock=clock,
        reads=ScheduledReadSettings(shadow="ticketing,sandbox" if opened else ""),
    )

    class Intakes:
        async def kernels(self) -> list[KernelSpec]:
            return list(intakes)

    host = KernelHost(
        catalog=gold.catalog(Intakes()),
        leases=LocalLeases(),
        settings=fast_kernels(),
        ports=gold.ports(counting_ports),
        clock=clock,
    )
    CountingPort.fetched = []
    await host.start()
    await gold.start(host, connect=listen_connect(engine))
    try:
        deadline = time.monotonic() + 20
        while not {f"intake:{s}" for _c, s, _e in SCHEDULED} <= set(host.held()):
            if time.monotonic() > deadline:
                break
            await asyncio.sleep(0.05)
        assert {f"intake:{s}" for _c, s, _e in SCHEDULED} <= set(host.held())
        every_schedule_is_due = max(e for _c, _s, e in SCHEDULED) + 1
        clock.offset += every_schedule_is_due
        deadline = time.monotonic() + (20 if opened else 3)
        wanted = {"table_cmdb_ci", "assets", "history"}
        while time.monotonic() < deadline:
            if opened and wanted <= set(CountingPort.fetched):
                break
            await asyncio.sleep(0.05)
    finally:
        await gold.aclose()
        await host.aclose()
    if opened:
        assert {"table_cmdb_ci", "assets", "history"} <= set(CountingPort.fetched)
    else:
        assert CountingPort.fetched == [], (
            "a scheduled read was sent while every consumer is legacy"
        )
    assert sha256(GOLDEN_WIRE.read_bytes()) == GOLDEN_SHA256
