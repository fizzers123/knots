"""AN-034: the publish step against the mock world's TAXII 2.1 servers in process.

- a throwaway database per session (migrated, seeded with ``smoke``), plus a fictional
  incident whose entities carry a CTI indicator of the mock's content;
- the mock's ``TaxiiService`` behind an ``httpx`` transport (standard or OpenCTI-like),
  with a synthetic reader and writer secret generated per test, and a recording of every
  request; it can drop a sighting's ``where_sighted_refs`` before the server sees it (the
  OpenCTI-like server then drops the sighting and still says complete) and fail requests;
- the action engine (``ActionService``) with the publisher and nothing else.

Documentation addresses and ``.example`` domains only; never the user's mock world.
"""

import json
import os
import secrets
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from psycopg import sql
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import Connector, ConnectorRegistry, DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    RequestBroker,
)
from vibesoar_connector_sdk.content import compile_definition
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock import taxii
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import Tlp
from vibesoar_contracts.enums import (
    ActionRunStatus,
    ActivityKind,
    ApprovalDecision,
    ApprovalSubjectType,
    Capability,
    Classification,
    EntityKind,
    Priority,
    TicketType,
)
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_worker.actions.service import ActionService
from vibesoar_worker.cti_publish.publisher import Instances, SightingPublisher
from vibesoar_worker.cti_publish.sighting import (
    Evidence,
    build_objects,
    instance_from_attributes,
    run_key,
    sighting_id,
)

Flavor = Literal["standard", "opencti"]
BASE_URL: Final = "http://mock-world"
INCIDENT: Final = "SEC-INC-48213"
GROUP: Final = "an034-soc"
REQUESTER: Final = "an034-analyst"
APPROVER: Final = "an034-approver"
INSTANCE: Final = "cti-mock"
C2_IP: Final = "ip:203.0.113.47"
LAPTOP: Final = "device:laptop-zh-0412"
STANDARD_C2: Final = taxii.INDICATOR_IDS["c2-ip"]
OPENCTI_C2: Final = taxii.opencti_id(taxii.INDICATOR_IDS["c2-ip"])
CREATED: Final = datetime(2026, 10, 27, 7, 42, tzinfo=UTC)
START: Final = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
ROOTS: Final[dict[Flavor, str]] = {
    "standard": "/taxii/api1/",
    "opencti": "/taxii/opencti/taxii2/root/",
}
WRITER_KEYS: Final = frozenset({"identityId", "identityName", "identityCreated"})
"""Attributes of the writer's instance (``taxii-cti-publish``); the rest are the reader's."""
DEFINITIONS: Final = Path(__file__).resolve().parents[4] / "connectors"
RESET: Final = (
    "DELETE FROM ticket_tags WHERE ticket_id = 'SEC-INC-48213'",
    "DELETE FROM cti_sighting_posts",
    "DELETE FROM approvals WHERE requested_by = 'an034-analyst'",
    "DELETE FROM action_runs WHERE requested_by = 'an034-analyst'",
    "DELETE FROM outbox",
)


def indicator_of(flavor: Flavor) -> str:
    return STANDARD_C2 if flavor == "standard" else OPENCTI_C2


def attributes(flavor: Flavor = "standard", **overrides: str) -> dict[str, str]:
    """The ``taxii-cti`` instance on the mock world (demo version 2's shape)."""
    found = {
        "tenant": "prod",
        "instanceId": INSTANCE,
        "apiRoot": ROOTS[flavor],
        "readCollections": taxii.collection_id(flavor, taxii.FEED_ALIAS),
        "publishCollections": taxii.collection_id(flavor, taxii.SIGHTINGS_ALIAS),
        "defaultClassification": "confidential",
        "identityId": taxii.BANK_IDENTITY_ID,
        "identityName": "Example Privatbank AG",
        "identityCreated": "2026-10-28T06:00:00.000Z",
    }
    found.update(overrides)
    return found


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _cti(stix_id: str, *, state: str = "active") -> JsonValue:
    return {
        "source": "taxii-cti",
        "active": state == "active",
        "indicators": [
            {
                "stixId": stix_id,
                "version": "2026-11-15T12:00:00+00:00",
                "indicatorTypes": ["malicious-activity"],
                "confidence": 90,
                "validFrom": "2026-10-01T00:00:00+00:00",
                "validUntil": "2027-10-01T00:00:00+00:00",
                "tlp": "amber",
                "producer": "Example National CERT (fictional)",
                "collectionId": "ebc76be2-9180-5b2d-810d-269de39a3b17",
                "state": state,
                "active": state == "active",
            }
        ],
    }


def _seed(url: str) -> None:
    engine = sync_engine(url)
    try:
        with Session(engine) as session, session.begin():
            run_scenario("smoke", session)
            for user in (REQUESTER, APPROVER):
                session.add(db.User(id=user, display_name=user))
            session.add(
                db.AssignmentGroup(id=GROUP, name="AN-034 SOC", capability=Capability.DETECTION)
            )
            session.flush()
            session.add(
                db.Ticket(
                    id=INCIDENT,
                    type=TicketType.INCIDENT,
                    title="Malware contained on LAPTOP-ZH-0412",
                    description_md="C2 `203.0.113.47` through the proxy.",
                    state="contained",
                    priority=Priority.HIGH,
                    classification=Classification.CONFIDENTIAL,
                    assignment_group_id=GROUP,
                    created_at=CREATED,
                )
            )
            session.add_all(
                [
                    db.Entity(
                        id=LAPTOP,
                        kind=EntityKind.DEVICE,
                        display_name="LAPTOP-ZH-0412",
                        attributes={
                            "fqdn": "laptop-zh-0412.corp.example-privatbank.example",
                            "ipAddress": "192.0.2.45",
                        },
                    ),
                    db.Entity(
                        id=C2_IP,
                        kind=EntityKind.IP,
                        display_name="203.0.113.47",
                        attributes={f"cti.{INSTANCE}": _cti(STANDARD_C2)},
                    ),
                ]
            )
            session.flush()
            session.add(
                db.ActivityEntry(
                    ticket_id=INCIDENT,
                    kind=ActivityKind.SYSTEM,
                    text_md="created this ticket from an alert",
                    entity_ref=LAPTOP,
                )
            )
            session.add(
                db.Signal(
                    source_id="defender-endpoint",
                    external_id="an034-worker-network-1",
                    kind=SignalKind.EVENT,
                    severity=SignalSeverity.HIGH,
                    title="Connection to a CTI indicator",
                    observed_at=datetime(2026, 10, 27, 7, 36, tzinfo=UTC),
                    received_at=datetime(2026, 10, 27, 7, 37, tzinfo=UTC),
                    entity_refs=[LAPTOP, C2_IP],
                    ticket_id=INCIDENT,
                    disposition=SignalDisposition.CORRELATED,
                    classification=Classification.CONFIDENTIAL,
                )
            )
    finally:
        engine.dispose()


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_{secrets.token_hex(4)}"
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
        _seed(url)
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = async_engine(database_url)
    made = system_sessions(engine)
    async with made() as session, session.begin():
        for statement in RESET:
            await session.execute(text(statement))
    yield made
    await engine.dispose()


async def set_indicator(
    sessions: async_sessionmaker[AsyncSession], stix_id: str, *, state: str = "active"
) -> None:
    """The C2 IP's ``cti.cti-mock`` attribute names ``stix_id`` in ``state``."""
    async with sessions() as session, session.begin():
        entity = await session.get(db.Entity, C2_IP)
        assert entity is not None
        entity.attributes = {f"cti.{INSTANCE}": _cti(stix_id, state=state)}


Fail = Callable[[httpx.Request], int | None]


@dataclass
class World(httpx.AsyncBaseTransport):
    """The mock world's TAXII servers in process, with synthetic secrets."""

    reader: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    writer: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    now: datetime = START
    sent: list[tuple[httpx.Request, bytes]] = field(default_factory=list)
    drop_where_sighted: bool = False
    fail: Fail | None = None
    pending_statuses: int = 0
    """So many status reads answer ``pending`` (the server has not finished)."""
    service: taxii.TaxiiService = field(init=False)

    def __post_init__(self) -> None:
        async def secret_of(tenant: str, credential: str) -> str | None:
            if tenant != "prod":
                return None
            if credential == taxii.READER_CREDENTIAL:
                return self.reader
            if credential == taxii.WRITER_CREDENTIAL:
                return self.writer
            return None

        self.service = taxii.TaxiiService(secret_of, clock=lambda: self.now)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        self.sent.append((request, body))
        if self.fail is not None:
            status = self.fail(request)
            if status is not None:
                return httpx.Response(
                    status,
                    content=b'{"title":"unavailable","http_status":"503"}',
                    headers={"Content-Type": "application/json"},
                )
        if self.drop_where_sighted and request.method == "POST":
            envelope = json.loads(body)
            for item in envelope["objects"]:
                if item.get("type") == "sighting":
                    item.pop("where_sighted_refs", None)
            body = json.dumps(envelope).encode()
        answer = await self.service.handle(
            request.method,
            request.url.path,
            dict(request.headers),
            body,
            query=request.url.params.multi_items(),
        )
        headers = {**answer.headers, "Content-Type": answer.media_type}
        content = answer.content()
        if "/status/" in request.url.path and self.pending_statuses > 0 and answer.status == 200:
            self.pending_statuses -= 1
            body = json.loads(content)
            body.update(
                {"status": "pending", "pending_count": body["success_count"], "success_count": 0}
            )
            content = json.dumps(body).encode()
        return httpx.Response(answer.status, content=content, headers=headers)

    def server(self, flavor: Flavor) -> taxii.Server:
        return self.service.server("prod", flavor)

    def posts(self) -> list[dict[str, JsonValue]]:
        found: list[dict[str, JsonValue]] = []
        for request, body in self.sent:
            if request.method == "POST":
                value = json.loads(body)
                assert isinstance(value, dict)
                found.append(value)
        return found

    def auth_of(self, method: str, part: str) -> set[str]:
        """Who sent the requests of ``method`` whose path holds ``part``."""
        found: set[str] = set()
        for request, _ in self.sent:
            if request.method == method and part in request.url.path:
                value = request.headers.get("authorization", "")
                found.add(
                    "writer"
                    if value == f"Bearer {self.writer}"
                    else "reader"
                    if value == f"Bearer {self.reader}"
                    else "other"
                )
        return found


def definition(connector_id: str, flavor: Flavor) -> CompiledDefinition:
    """The shipped definition, or the version a bank writes for an OpenCTI server (its
    API root as the base path)."""
    text = (DEFINITIONS / connector_id / "connector.yaml").read_text(encoding="utf-8")
    if flavor == "opencti":
        text = text.replace("basePath: /taxii/api1", "basePath: /taxii/opencti/taxii2/root")
    return compile_definition(text.encode()).compiled


@dataclass
class Rig:
    """The engine, the publish step, the two definitions' brokers and the world of one
    test."""

    world: World
    sessions: async_sessionmaker[AsyncSession]
    tmp: Path
    flavor: Flavor = "standard"
    overrides: dict[str, str] = field(default_factory=dict)
    enabled: bool = True
    provided: list[str] = field(default_factory=list)

    def reader_attributes(self) -> dict[str, str]:
        found = attributes(self.flavor, **self.overrides)
        return {k: v for k, v in found.items() if k not in WRITER_KEYS}

    def writer_attributes(self) -> dict[str, str]:
        found = attributes(self.flavor, **self.overrides)
        return {
            "tenant": found["tenant"],
            "instanceId": found["instanceId"],
            **{k: v for k, v in found.items() if k in WRITER_KEYS},
        }

    def instances(self) -> Instances:
        return Instances(
            reader=self.reader_attributes(), writer=self.writer_attributes(), enabled=self.enabled
        )

    def secrets(self) -> DevFileSecretsProvider:
        path = self.tmp / f"secrets-{uuid4().hex}.json"
        path.write_text(
            json.dumps(
                {
                    "taxii-cti/api-token": self.world.reader,
                    "taxii-cti-publish/api-token": self.world.writer,
                }
            )
        )
        return DevFileSecretsProvider(path)

    def broker(self, connector_id: str) -> RequestBroker:
        """The definition's broker on its own instance, over the world."""
        secrets = self.secrets()
        attributes = (
            self.writer_attributes()
            if connector_id == "taxii-cti-publish"
            else self.reader_attributes()
        )
        instance = ConnectorInstance(
            connector_id=connector_id,
            base_url=BASE_URL,
            attributes=attributes,
            secret_refs={"api-token": f"{connector_id}/api-token"},
        )
        transport = HttpTransport(
            BASE_URL,
            secrets,
            service="mock-world",
            policy=HttpPolicy(max_retries=2, backoff_seconds=0.0),
            transport=self.world,
            egress=EgressPolicy(["mock-world"]),
        )
        return RequestBroker(instance, definition(connector_id, self.flavor), secrets, transport)

    def connector(self, connector_id: str) -> DeclarativeConnector:
        """The definition's connector on its broker, as the content runtime loads it."""
        return DeclarativeConnector(
            definition(connector_id, self.flavor), self.broker(connector_id)
        )

    def provide(self, connector_id: str) -> Connector:
        self.provided.append(connector_id)
        return self.connector(connector_id)

    def publisher(self, provide: Callable[[str], Connector] | None = None) -> SightingPublisher:
        return SightingPublisher(
            provide=provide or self.provide,
            instances=self.instances,
            sessions=lambda: self.sessions,
            now=lambda: self.world.now,
        )

    async def engine(self, publisher: SightingPublisher | None = None) -> ActionService:
        registry = ConnectorRegistry()
        await registry.register(publisher or self.publisher())

        async def defer(run_id: UUID) -> None:
            del run_id

        return ActionService(self.sessions, registry, defer=defer, now=lambda: self.world.now)

    def objects(self, *, ticket_id: str = INCIDENT, **overrides: str) -> list[dict[str, JsonValue]]:
        found = attributes(self.flavor, **(self.overrides | overrides))
        cti = instance_from_attributes(
            {k: v for k, v in found.items() if k not in WRITER_KEYS},
            {"instanceId": found["instanceId"], **{k: found[k] for k in WRITER_KEYS}},
        )
        assert cti is not None
        return build_objects(
            cti,
            ticket_id=ticket_id,
            ticket_created=CREATED,
            indicator_id=indicator_of(self.flavor),
            tlp=Tlp.AMBER,
            evidence=Evidence(
                count=1,
                first_seen=datetime(2026, 10, 27, 7, 36, tzinfo=UTC),
                last_seen=datetime(2026, 10, 27, 7, 36, tzinfo=UTC),
                newest=datetime(2026, 10, 27, 7, 37, tzinfo=UTC),
            ),
        )

    async def queued_run(
        self, objects: list[dict[str, JsonValue]] | None = None, *, key: str | None = None
    ) -> UUID:
        """A sighting's run as ``requestSighting`` stores it, approved by another person."""
        found = objects if objects is not None else self.objects()
        sighting = next(o for o in found if o["type"] == "sighting")
        collection = attributes(self.flavor)["publishCollections"]
        run_id = uuid4()
        params: dict[str, JsonValue] = {"collectionId": collection, "objects": list(found)}
        async with self.sessions() as session, session.begin():
            session.add(
                db.ActionRun(
                    id=run_id,
                    action_id="cti.publish_objects",
                    ticket_id=INCIDENT,
                    params=params,
                    dry_run=False,
                    targets=[f"share:taxii.{collection}"],
                    status=ActionRunStatus.QUEUED,
                    requested_by=REQUESTER,
                    approved_by=APPROVER,
                    idempotency_key=key or run_key(str(sighting["id"])),
                    created_at=self.world.now,
                )
            )
            await session.flush()
            session.add(
                db.Approval(
                    subject_type=ApprovalSubjectType.ACTION_RUN,
                    subject_id=str(run_id),
                    step=1,
                    requested_by=REQUESTER,
                    approver_id=APPROVER,
                    decision=ApprovalDecision.APPROVE,
                    decided_at=self.world.now,
                )
            )
        return run_id

    async def run(self, run_id: UUID) -> db.ActionRun:
        async with self.sessions() as session:
            row = await session.get(db.ActionRun, run_id)
            assert row is not None
            return row

    async def events(self, kind: str) -> list[db.OutboxEvent]:
        from sqlalchemy import select

        async with self.sessions() as session:
            return list(
                await session.scalars(
                    select(db.OutboxEvent)
                    .where(db.OutboxEvent.event_type == kind)
                    .order_by(db.OutboxEvent.id)
                )
            )


def sighting_of(flavor: Flavor) -> str:
    return sighting_id(INSTANCE, INCIDENT, indicator_of(flavor))


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
async def rig(world: World, sessions: async_sessionmaker[AsyncSession], tmp_path: Path) -> Rig:
    await set_indicator(sessions, STANDARD_C2)
    return Rig(world=world, sessions=sessions, tmp=tmp_path)
