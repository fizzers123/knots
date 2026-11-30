"""A throwaway database per test session for the lineage and the raw view (LY-012).

Each test runs in one transaction that is rolled back afterwards. Reference rows (people,
teams, work items, signals, a flow version) are written as the owner; then the
transaction switches to ``SET LOCAL ROLE app_rw`` and, in system scope as the worker
would, writes the Bronze rows through ``vibesoar_layers.bronze.BronzeWriter``, a seal
through ``vibesoar_layers.seals.seal_hour``, the outbox events and the decisions; the
evidence copy is written as the owner, as ``bronze_purge()`` writes it (migration 0024).
Every request then runs as ``app_rw`` in the caller's scope, so the forced row level
security of ``bronze_events`` and ``bronze_evidence`` applies as in production.

The clock is the real hour (Bronze partitions exist from 90 days back to 7 days ahead of
the database's own clock), and nothing in a payload or a title is real: documentation
addresses and ``.example`` domains only.
"""

import json
import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from pydantic import JsonValue
from sqlalchemy import insert, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.lineage.routes import get_now
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now as tickets_now
from vibesoar_contracts.decisions import DecisionStatus, FallbackReason
from vibesoar_contracts.enums import (
    Capability,
    Classification,
    ContextSectionKind,
    ContextStatus,
    Priority,
    Role,
    TicketType,
)
from vibesoar_contracts.flows import DecisionPoint, FlowEnvironment, FlowStage, FlowVersionStatus
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db import models as db
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import apply_system_scope
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_layers.bronze import BronzeItem, BronzeWriter, canonical, sha256_hex
from vibesoar_layers.seals import seal_hour

NOW = datetime.now(UTC).replace(minute=30, second=0, microsecond=0)
INCIDENT = "SEC-INC-48213"
CID_INCIDENT = "SEC-INC-47702"
FLOW = "defender-xdr"
COMMIT = "a" * 40
ALERT_KEY = "defender-xdr:da-48213-1"
CID_REF = "user:client-4711"
"""An input ref of a cid work item that may name a client."""


def make_principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.INTERNAL,
    grants: tuple[str, ...] = (),
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=clearance,
        grants=frozenset(grants),
    )


C = Classification
PRINCIPALS: dict[str, Principal] = {
    "rkeller": make_principal(
        "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=C.CONFIDENTIAL
    ),
    "skaufmann": make_principal(
        "skaufmann", Role.INCIDENT_RESPONDER, groups=("soc-l2",), clearance=C.CID
    ),
    "hrkeller": make_principal(
        "hrkeller",
        Role.ANALYST_L2,
        groups=("soc-l2",),
        clearance=C.CONFIDENTIAL,
        grants=("need-to-know:hr",),
    ),
    "avogel": make_principal(
        "avogel", Role.ANALYST_L1, groups=("soc-l2",), clearance=C.CONFIDENTIAL
    ),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=C.CID),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN, clearance=C.CID),
    "slead": make_principal("slead", Role.SOC_LEAD, groups=("soc-l2",), clearance=C.CID),
    "both": make_principal(
        "both", Role.INCIDENT_RESPONDER, Role.AUDITOR, groups=("soc-l2",), clearance=C.CID
    ),
    "adminresponder": make_principal(
        "adminresponder",
        Role.INCIDENT_RESPONDER,
        Role.PLATFORM_ADMIN,
        groups=("soc-l2",),
        clearance=C.CID,
    ),
    "lmeier": make_principal(
        "lmeier", Role.ANALYST_L2, groups=("network-security",), clearance=C.CONFIDENTIAL
    ),
    "jmeier": make_principal("jmeier", Role.EMPLOYEE),
    "granted": make_principal(
        "granted", Role.INCIDENT_RESPONDER, clearance=C.CID, grants=(f"ticket:{INCIDENT}",)
    ),
}


LEAK_TITLE = "Credential stealer on LAPTOP-ZH-0412 for client 4711"
"""A title the lineage must never echo."""
LEAK_VALUE = "jana.meier@privatbank.example"
"""A payload value that must never reach a log line, the lineage or an audit record."""
HR_VALUE = "resignation-letter-filed"
"""A need-to-know value: masked without the ``need-to-know:hr`` grant."""


def _payload(key: str) -> dict[str, JsonValue]:
    return {
        "alertId": f"da-{key}",
        "title": LEAK_TITLE,
        "device": {"name": "LAPTOP-ZH-0412", "ip": "192.0.2.45"},
        "user": {"mail": LEAK_VALUE, "uebaHr": {"note": HR_VALUE}},
        "evidence": [
            {"remoteIp": "203.0.113.47"},
            {"hr": {"restricted": True, "needToKnow": "hr", "classification": "confidential",
                    "value": HR_VALUE}},
        ],
    }  # fmt: skip  # the evidence entry on one line keeps the payload's shape readable


@dataclass(frozen=True)
class SeedSignal:
    key: str
    source_id: str
    ticket_id: str | None
    hours_ago: float
    classification: Classification = Classification.CONFIDENTIAL
    bronze: str = "events"
    """``events``, ``evidence``, ``tampered``, ``dropped``, ``counted`` (purged before the
    link: only the hour's counter), or ``none`` (history from before Bronze)."""
    origin: bool = False

    @property
    def id(self) -> str:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"test:lineage:{self.key}"))

    @property
    def external_id(self) -> str:
        return f"da-{self.key}"

    @property
    def received_at(self) -> datetime:
        return NOW - timedelta(hours=self.hours_ago)


SIGNALS: tuple[SeedSignal, ...] = (
    SeedSignal("sealed", "defender-xdr", INCIDENT, 3, origin=True),
    SeedSignal("fresh", "sentinel", INCIDENT, 0.25),
    SeedSignal("history", "defender-xdr", INCIDENT, 24 * 60, bronze="none"),
    SeedSignal("expired", "sentinel", INCIDENT, 24 * 20, bronze="counted"),
    SeedSignal("kept", "entra-id-protection", INCIDENT, 24 * 20, bronze="evidence"),
    SeedSignal("tampered", "defender-xdr", INCIDENT, 5, bronze="tampered"),
    SeedSignal("dropped", "fortianalyzer", INCIDENT, 4, bronze="dropped"),
    SeedSignal("dlp", "dlp-gateway", INCIDENT, 2, classification=C.CONFIDENTIAL),
    SeedSignal("cid", "dlp-gateway", CID_INCIDENT, 2, classification=C.CID),
    SeedSignal("unlinked", "sentinel", None, 2),
)


def by_key(key: str) -> SeedSignal:
    return next(s for s in SIGNALS if s.key == key)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_lineage_{secrets.token_hex(4)}"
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
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


async def _reference(s: AsyncSession) -> None:
    s.add_all(db.User(id=u, display_name=u.capitalize()) for u in PRINCIPALS)
    s.add_all(
        [
            db.AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            db.AssignmentGroup(
                id="network-security",
                name="Network Security",
                capability=Capability.FIREWALL_POLICY,
            ),
        ]
    )
    await s.flush()
    s.add_all(
        db.GroupMember(group_id="soc-l2", user_id=u)
        for u in ("rkeller", "skaufmann", "hrkeller", "avogel", "slead", "both", "adminresponder")
    )
    s.add_all(
        [
            db.Ticket(
                id=INCIDENT,
                type=TicketType.INCIDENT,
                title=LEAK_TITLE,
                state="contained",
                priority=Priority.HIGH,
                classification=C.CONFIDENTIAL,
                assignment_group_id="soc-l2",
                assignee_id="rkeller",
                created_at=NOW - timedelta(days=61),
            ),
            db.Ticket(
                id=CID_INCIDENT,
                type=TicketType.INCIDENT,
                title="Client list exported",
                state="in_progress",
                priority=Priority.MEDIUM,
                classification=C.CID,
                assignment_group_id="soc-l2",
                created_at=NOW - timedelta(days=10),
            ),
            db.Flow(
                id=FLOW,
                name="Defender XDR",
                stage=FlowStage.NORMALISE,
                source_id="defender-xdr",
                repository_path="flows/defender-xdr/",
                enabled=True,
            ),
        ]
    )
    await s.flush()
    s.add(
        db.FlowVersion(
            flow_id=FLOW,
            version=3,
            commit_sha=COMMIT,
            branch="main",
            notebook_sha256="b" * 64,
            test_sha256="c" * 64,
            author_id="tadmin",
            committed_at=NOW - timedelta(days=3),
            test_passed=True,
            tests_run=3,
            tests_failed=0,
            coverage_percent=Decimal(100),
            test_ran_at=NOW - timedelta(days=3),
            environment=FlowEnvironment.TEST,
            deployed_by="tadmin",
            deployed_at=NOW - timedelta(days=3),
            status=FlowVersionStatus.IN_TEST,
        )
    )
    s.add_all(
        db.Signal(
            id=uuid.UUID(sig.id),
            source_id=sig.source_id,
            external_id=sig.external_id,
            kind=SignalKind.ALERT,
            severity=SignalSeverity.HIGH,
            title=LEAK_TITLE,
            observed_at=sig.received_at - timedelta(seconds=30),
            received_at=sig.received_at,
            entity_refs=["device:laptop-zh-0412"],
            ticket_id=sig.ticket_id,
            disposition=SignalDisposition.CORRELATED if sig.ticket_id else SignalDisposition.NEW,
            classification=sig.classification,
        )
        for sig in SIGNALS
    )
    await s.flush()
    s.add_all(
        db.SignalFlowOrigin(
            signal_id=uuid.UUID(sig.id), flow_id=FLOW, version=3, run_id=uuid.uuid4()
        )
        for sig in SIGNALS
        if sig.origin
    )
    s.add_all(
        db.BronzeCounter(
            source_id=sig.source_id,
            hour=sig.received_at.replace(minute=0, second=0, microsecond=0),
            stored=4,
            bytes=1000,
        )
        for sig in SIGNALS
        if sig.bronze == "counted"
    )
    await s.flush()


def _item(sig: SeedSignal) -> BronzeItem:
    flow = sig.origin
    return BronzeItem(
        id=uuid.UUID(sig.id),
        source_id=sig.source_id,
        event_kind="alert",
        occurred_at=sig.received_at - timedelta(seconds=30),
        received_at=sig.received_at,
        outcome=BronzeOutcome.EMITTED,
        step=BronzeStep.FLOW if flow else BronzeStep.BUILTIN,
        transport_id=sig.external_id,
        payload=_payload(sig.key),
        entity_ids=("device:laptop-zh-0412",),
        flow_id=FLOW if flow else None,
        flow_version=3 if flow else None,
    )


def _raw_values(sig: SeedSignal, **changes: object) -> dict[str, object]:
    data = canonical(_payload(sig.key))
    values: dict[str, object] = {
        "received_at": sig.received_at,
        "id": uuid.UUID(sig.id),
        "source_id": sig.source_id,
        "transport_id": sig.external_id,
        "event_kind": "alert",
        "occurred_at": sig.received_at - timedelta(seconds=30),
        "entity_ids": ["device:laptop-zh-0412"],
        "payload": data.decode(),
        "payload_bytes": len(data),
        "payload_sha256": sha256_hex(data),
        "payload_dropped": None,
        "classification": sig.classification.value
        if sig.source_id != "dlp-gateway"
        else C.CID.value,
        "testing": False,
        "outcome": "emitted",
        "step": "builtin",
    }
    values.update(changes)
    return values


async def _partitions_for_rows_without_the_writer(s: AsyncSession) -> None:
    """The rows written without the writer need their UTC day's partition too: before
    05:00 UTC "tampered" and "dropped" fall on the day before (LY-040: the fixture failed
    in those hours)."""
    for day in sorted({by_key(k).received_at.date() for k in ("tampered", "dropped")}):
        await s.execute(text("SELECT bronze_ensure_partitions(:day, 1)"), {"day": day})


async def _evidence_as_the_purge_writes_it(s: AsyncSession) -> None:
    """Evidence is written by bronze_purge() alone (migration 0024): as its owner, through
    the owner's policy, the way the purge writes it."""
    kept = by_key("kept")
    await s.execute(text("SET LOCAL ROLE vibesoar_owner"))
    await s.execute(text("SELECT set_config('vibesoar.bronze_owner', 'on', true)"))
    await s.execute(
        insert(db.BronzeEvidence).values(
            **_raw_values(kept), ticket_id=INCIDENT, held_at=NOW - timedelta(days=6)
        )
    )
    await s.execute(text("SELECT set_config('vibesoar.bronze_owner', '', true)"))
    await s.execute(text("SET LOCAL ROLE app_rw"))


async def _bronze(s: AsyncSession) -> None:
    """As the worker: app_rw in system scope."""
    await apply_system_scope(s)
    writer = BronzeWriter()
    normal = [sig for sig in SIGNALS if sig.bronze == "events"]
    report = await writer.write(s, [_item(sig) for sig in normal], now=NOW)
    assert report.stored == len(normal), report
    sealed = by_key("sealed")
    await seal_hour(s, sealed.source_id, sealed.received_at.replace(minute=0), now=NOW)
    await _partitions_for_rows_without_the_writer(s)
    tampered = by_key("tampered")
    await s.execute(
        insert(db.BronzeEvent).values(
            **_raw_values(tampered, payload_sha256=sha256_hex(b"something else"))
        )
    )
    dropped = by_key("dropped")
    await s.execute(
        insert(db.BronzeEvent).values(
            **_raw_values(dropped, payload=None, payload_dropped="budget")
        )
    )
    await _evidence_as_the_purge_writes_it(s)
    s.add(
        db.OutboxEvent(
            event_type="ticket.created",
            aggregate_type="ticket",
            aggregate_id=INCIDENT,
            actor_id="vibesoar",
            payload={
                "alertKey": ALERT_KEY,
                "alertProvider": "defender-xdr",
                "alertId": sealed.external_id,
                "connectorId": sealed.source_id,
                "object": sealed.external_id,
            },
            activity_processed_at=NOW,
            audit_processed_at=NOW,
        )
    )
    s.add_all(
        [
            db.Decision(
                id=uuid.uuid5(uuid.NAMESPACE_URL, "test:lineage:decision:flow"),
                point=DecisionPoint.PHISHING_TRIAGE,
                subject=f"ticket:{INCIDENT}",
                status=DecisionStatus.DECIDED,
                requested_at=NOW - timedelta(hours=2),
                decided_at=NOW - timedelta(hours=2),
                flow_id="simple-incident-triage",
                flow_version=2,
                commit_sha=COMMIT,
                record={"subject": f"ticket:{INCIDENT}"},
                input_refs=[f"ticket:{INCIDENT}", "device:laptop-zh-0412", "user:jmeier"],
            ),
            db.Decision(
                id=uuid.uuid5(uuid.NAMESPACE_URL, "test:lineage:decision:fallback"),
                point=DecisionPoint.PHISHING_TRIAGE,
                subject=f"signal:{sealed.id}",
                status=DecisionStatus.FALLBACK,
                requested_at=NOW - timedelta(hours=1),
                decided_at=NOW - timedelta(hours=1),
                fallback_reason=FallbackReason.NO_FLOW,
                record={"subject": f"signal:{sealed.id}"},
                input_refs=[f"signal:{sealed.id}"],
            ),
            db.Decision(
                id=uuid.uuid5(uuid.NAMESPACE_URL, "test:lineage:decision:cid"),
                point=DecisionPoint.PHISHING_TRIAGE,
                subject=f"ticket:{CID_INCIDENT}",
                status=DecisionStatus.FALLBACK,
                requested_at=NOW - timedelta(hours=1),
                decided_at=NOW - timedelta(hours=1),
                fallback_reason=FallbackReason.NO_FLOW,
                record={"subject": f"ticket:{CID_INCIDENT}"},
                input_refs=[f"ticket:{CID_INCIDENT}", CID_REF],
            ),
        ]
    )
    s.add(
        db.ContextSection(
            ticket_id=INCIDENT,
            kind=ContextSectionKind.ENDPOINT,
            status=ContextStatus.OK,
            source="defender-xdr",
            fetched_at=NOW - timedelta(minutes=50),
            message=LEAK_TITLE,
            data={"owner": LEAK_VALUE},
        )
    )
    await s.flush()
    await s.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


@pytest.fixture
async def session(database_url: str) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            s = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            try:
                await _reference(s)
                await s.execute(text("SET LOCAL ROLE app_rw"))
                await _bronze(s)
                yield s
            finally:
                await s.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


@dataclass
class Caller:
    principal: Principal = field(default_factory=lambda: PRINCIPALS["rkeller"])
    now: datetime = NOW

    def use(self, name: str) -> None:
        self.principal = PRINCIPALS[name]


@pytest.fixture
def caller() -> Caller:
    return Caller()


@pytest.fixture
def app(session: AsyncSession, caller: Caller) -> FastAPI:
    application = create_app()

    async def per_request() -> AsyncIterator[AsyncSession]:
        savepoint = await session.begin_nested()
        try:
            yield session
        except BaseException:
            if savepoint.is_active:
                await savepoint.rollback()
            raise
        if savepoint.is_active:
            await savepoint.commit()

    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[tickets_now] = lambda: caller.now
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


async def outbox(session: AsyncSession, event_type: str) -> list[db.OutboxEvent]:
    """The outbox events of a type, read in system scope (then back to none)."""

    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        rows = await session.scalars(
            select(db.OutboxEvent)
            .where(db.OutboxEvent.event_type == event_type)
            .execution_options(populate_existing=True)
        )
        return list(rows)
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


def dumps(value: object) -> str:
    return json.dumps(value, sort_keys=True, default=str)
