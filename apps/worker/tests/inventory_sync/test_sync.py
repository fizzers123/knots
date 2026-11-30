"""The CMDB sync: tables and entity graph, idempotency, edits, outages, malformed records."""

import secrets
from collections.abc import AsyncIterator, Mapping
from datetime import timedelta

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import func, select
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorRegistry, ConnectorUnavailableError, QueryResult
from vibesoar_connectors_mock import FailureMode, ServiceNowCmdbMock, demo
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextStatus, EdgeKind, EntityKind
from vibesoar_db.engine import async_engine
from vibesoar_db.models import (
    Edge,
    Entity,
    EntityAlias,
    OutboxEvent,
    Service,
    ServiceInstance,
    User,
)
from vibesoar_worker.inventory import InventorySync, runtime, tasks

from .conftest import NOW

LAPTOP = "device:laptop-zh-0412"
FILE_SERVER = "device:fs-zh01"


async def _entity(sessions: async_sessionmaker[AsyncSession], entity_id: str) -> Entity:
    async with sessions() as session:
        row = await session.get(Entity, entity_id)
    assert row is not None, entity_id
    return row


async def _edges(
    sessions: async_sessionmaker[AsyncSession], from_id: str, kind: EdgeKind
) -> list[str]:
    async with sessions() as session:
        return sorted(
            await session.scalars(
                select(Edge.to_id).where(Edge.from_id == from_id, Edge.kind == kind)
            )
        )


async def _events(sessions: async_sessionmaker[AsyncSession], event_type: str) -> int:
    async with sessions() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(OutboxEvent)
            .where(OutboxEvent.event_type == event_type)
        )
    return int(count or 0)


async def test_first_sync_writes_tables_and_graph(
    sync: InventorySync, sessions: async_sessionmaker[AsyncSession], cmdb: ServiceNowCmdbMock
) -> None:
    report = await sync.run()

    assert report.status is ContextStatus.OK
    assert (report.services, report.instances, report.hosts, report.rejected) == (
        len(cmdb.services),
        len(cmdb.instances),
        len(cmdb.hosts),
        0,
    )
    async with sessions() as session:
        workplace = await session.get(Service, "AA-1042")
        finance = await session.get(Service, "AA-1107")
        prod = await session.get(ServiceInstance, "AT-1108")
        owner = await session.get(User, "nammann")
    assert workplace is not None
    assert workplace.name == "Client Workplace"
    assert workplace.owner_id == "nammann"
    assert workplace.synced_at == NOW
    assert finance is not None
    assert finance.owner_id == "rhuber"
    assert finance.criticality == "tier1"
    assert finance.data_classification == "confidential"
    assert prod is not None
    assert prod.environment == "PROD"
    assert prod.service_id == "AA-1107"
    assert owner is not None
    assert owner.display_name == "Nadia Ammann"
    assert owner.roles == []

    laptop = await _entity(sessions, LAPTOP)
    assert laptop.display_name == demo.LAPTOP_NAME
    assert laptop.attributes["serviceInstanceId"] == "AT-1043"
    assert laptop.attributes["classification"] == "internal"
    assert laptop.sources == ["servicenow-cmdb"]
    assert await _edges(sessions, LAPTOP, EdgeKind.RUNS_ON) == ["service_instance:at-1043"]
    assert await _edges(sessions, "service_instance:at-1043", EdgeKind.INSTANCE_OF) == [
        "service:aa-1042"
    ]
    assert await _edges(sessions, "service:aa-1042", EdgeKind.OWNED_BY) == ["user:nammann"]
    assert await _edges(sessions, FILE_SERVER, EdgeKind.RUNS_ON) == ["service_instance:at-1108"]
    assert await _edges(sessions, "service:aa-1107", EdgeKind.OWNED_BY) == ["user:rhuber"]
    service_entity = await _entity(sessions, "service:aa-1107")
    assert service_entity.kind is EntityKind.SERVICE
    assert service_entity.attributes["criticality"] == "tier1"
    async with sessions() as session:
        alias = await session.get(EntityAlias, f"device:{demo.FILE_SERVER_FQDN}")
    assert alias is not None
    assert alias.entity_id == FILE_SERVER

    assert await _events(sessions, "inventory.synced") == 1
    assert await _events(sessions, "entity.upserted") > len(cmdb.hosts)


async def test_sync_is_idempotent(
    sync: InventorySync, sessions: async_sessionmaker[AsyncSession], registry: ConnectorRegistry
) -> None:
    await sync.run()
    async with sessions() as session:
        events = await session.scalar(select(func.count()).select_from(OutboxEvent))

    later = InventorySync(sessions, registry, now=lambda: NOW + timedelta(minutes=15))
    report = await later.run()

    assert report.status is ContextStatus.OK
    assert not report.changed
    async with sessions() as session:
        assert await session.scalar(select(func.count()).select_from(OutboxEvent)) == events
        finance = await session.get(Service, "AA-1107")
    assert finance is not None
    assert finance.synced_at == NOW + timedelta(minutes=15)


async def test_known_devices_are_merged_not_duplicated(
    sync: InventorySync, sessions: async_sessionmaker[AsyncSession]
) -> None:
    async with sessions() as session, session.begin():
        session.add(
            Entity(
                id=FILE_SERVER,
                kind=EntityKind.DEVICE,
                display_name="FS-ZH01",
                attributes={
                    "classification": "confidential",
                    "ipAddress": demo.FILE_SERVER_IP,
                    "dataOwnerId": "rhuber",
                },
                sources=["defender-endpoint"],
            )
        )
        await session.flush()
        session.add(
            EntityAlias(
                alias=f"device:{demo.FILE_SERVER_FQDN}",
                entity_id=FILE_SERVER,
                source="defender-endpoint",
            )
        )

    await sync.run()

    server = await _entity(sessions, FILE_SERVER)
    assert server.sources == ["defender-endpoint", "servicenow-cmdb"]
    assert server.attributes["classification"] == "confidential", "never lowered"
    assert server.attributes["dataOwnerId"] == "rhuber"
    assert server.attributes["serviceInstanceId"] == "AT-1108"
    cmdb_view = server.attributes["cmdb"]
    assert isinstance(cmdb_view, dict)
    assert cmdb_view["environment"] == "PROD"
    async with sessions() as session:
        devices = await session.scalar(
            select(func.count()).select_from(Entity).where(Entity.display_name == "FS-ZH01")
        )
    assert devices == 1


async def test_moves_in_the_cmdb_move_the_edges(
    sync: InventorySync, sessions: async_sessionmaker[AsyncSession], cmdb: ServiceNowCmdbMock
) -> None:
    await sync.run()
    cmdb.move_host(demo.LAPTOP_NAME, "AT-1044")
    cmdb.set_owner("AA-1107", "kwalder", "K. Walder")

    report = await sync.run()

    assert report.changes is not None
    assert report.changes.edges_removed == 2
    assert report.changes.owners_added == 1
    assert await _edges(sessions, LAPTOP, EdgeKind.RUNS_ON) == ["service_instance:at-1044"]
    assert await _edges(sessions, "service:aa-1107", EdgeKind.OWNED_BY) == ["user:kwalder"]
    laptop = await _entity(sessions, LAPTOP)
    assert laptop.attributes["serviceInstanceId"] == "AT-1044"
    assert await _events(sessions, "entity.edge_removed") == 2


async def test_a_host_the_cmdb_drops_is_no_longer_in_inventory(
    sync: InventorySync, sessions: async_sessionmaker[AsyncSession], cmdb: ServiceNowCmdbMock
) -> None:
    await sync.run()
    cmdb.hosts[:] = [h for h in cmdb.hosts if h["name"] != demo.LAPTOP_2_NAME]

    report = await sync.run()

    assert report.changes is not None
    assert report.changes.hosts_unlinked == 1
    laptop = await _entity(sessions, "device:laptop-zh-0388")
    assert "serviceInstanceId" not in laptop.attributes
    assert await _edges(sessions, "device:laptop-zh-0388", EdgeKind.RUNS_ON) == []


@pytest.mark.parametrize(
    "mode", [FailureMode.UNREACHABLE, FailureMode.SERVER_ERROR, FailureMode.RATE_LIMIT]
)
async def test_a_cmdb_outage_keeps_the_last_synced_inventory(
    sessions: async_sessionmaker[AsyncSession],
    registry: ConnectorRegistry,
    cmdb: ServiceNowCmdbMock,
    mode: FailureMode,
) -> None:
    await InventorySync(sessions, registry, now=lambda: NOW).run()
    async with sessions() as session:
        events = await session.scalar(select(func.count()).select_from(OutboxEvent))
    cmdb.inject_failure(mode)

    report = await InventorySync(sessions, registry, now=lambda: NOW + timedelta(hours=2)).run()

    assert report.status is ContextStatus.DEGRADED
    assert report.message is not None
    assert "last synced inventory is kept" in report.message
    async with sessions() as session:
        finance = await session.get(Service, "AA-1107")
        assert await session.scalar(select(func.count()).select_from(OutboxEvent)) == events
    assert finance is not None
    assert finance.synced_at == NOW, "the age shows the outage"
    assert (await _entity(sessions, LAPTOP)).attributes["serviceInstanceId"] == "AT-1043"


class FlakyCmdb(ServiceNowCmdbMock):
    """Answers the first pages, then drops the connection mid-sync."""

    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        self.calls += 1
        if self.calls > 3:
            msg = "ServiceNow CMDB: connection reset"
            raise ConnectorUnavailableError(msg)
        return await super().query(kind, params)


async def test_a_cmdb_failing_on_a_later_page_writes_nothing(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    flaky = FlakyCmdb()
    registry = ConnectorRegistry()
    await registry.register(flaky)

    report = await InventorySync(sessions, registry, page_size=10).run()

    assert report.status is ContextStatus.DEGRADED
    assert flaky.calls == 4
    async with sessions() as session:
        assert await session.scalar(select(func.count()).select_from(Service)) == 0


async def test_without_a_cmdb_connector_nothing_happens(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    report = await InventorySync(sessions, ConnectorRegistry()).run()
    assert report.status is ContextStatus.UNAVAILABLE
    assert report.message == "servicenow-cmdb: connector is not configured"


async def test_malformed_records_are_rejected_and_nothing_is_unlinked(
    sync: InventorySync, sessions: async_sessionmaker[AsyncSession], cmdb: ServiceNowCmdbMock
) -> None:
    await sync.run()
    finance = next(s for s in cmdb.services if s["number"] == "AA-1107")
    finance["busines_criticality"] = "<script>banana</script>"

    report = await sync.run()

    assert report.status is ContextStatus.OK
    finance_instances = sum(1 for i in cmdb.instances if i["service"] == "AA-1107")
    finance_hosts = sum(
        1 for h in cmdb.hosts if str(h["u_service_instance"]) in {"AT-1108", "AT-1109", "AT-1110"}
    )
    assert report.rejected == 1 + finance_instances + finance_hosts
    async with sessions() as session:
        row = await session.get(Service, "AA-1107")
    assert row is not None
    assert row.criticality == "tier1", "the last valid record stays"
    assert (await _entity(sessions, FILE_SERVER)).attributes["serviceInstanceId"] == "AT-1108"


async def test_an_empty_answer_never_wipes_the_inventory(
    sync: InventorySync, sessions: async_sessionmaker[AsyncSession], cmdb: ServiceNowCmdbMock
) -> None:
    await sync.run()
    cmdb.services.clear()

    report = await sync.run()

    assert report.status is ContextStatus.DEGRADED
    assert (await _entity(sessions, LAPTOP)).attributes["serviceInstanceId"] == "AT-1043"


@pytest.fixture
async def app_rw_sessions(
    database_url: str, server_url: str
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """A non-owner login in ``app_rw``: row level security applies, as in production."""
    role = f"vs_inv_{secrets.token_hex(4)}"
    password = secrets.token_urlsafe(18)
    with psycopg.connect(server_url, autocommit=True) as admin:
        admin.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} IN ROLE app_rw").format(
                sql.Identifier(role), sql.Literal(password)
            )
        )
    url = make_url(database_url).set(username=role, password=password)
    engine = async_engine(url.render_as_string(hide_password=False))
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()
        with psycopg.connect(server_url, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))


async def test_the_sync_runs_as_a_non_owner_system_writer(
    app_rw_sessions: async_sessionmaker[AsyncSession],
    sessions: async_sessionmaker[AsyncSession],
    registry: ConnectorRegistry,
) -> None:
    report = await InventorySync(app_rw_sessions, registry, now=lambda: NOW).run()

    assert report.status is ContextStatus.OK
    assert report.changed
    assert (await _entity(sessions, FILE_SERVER)).attributes["serviceInstanceId"] == "AT-1108"
    assert await _events(sessions, "inventory.synced") == 1


async def test_the_tasks_run_the_configured_sync(
    sync: InventorySync, sessions: async_sessionmaker[AsyncSession]
) -> None:
    runtime.configure(sync)
    try:
        await tasks.sync_inventory()
        await tasks.sync_inventory_periodic(timestamp=1_700_000_000)
    finally:
        runtime.configure(None)
    assert await _events(sessions, "inventory.synced") == 1
