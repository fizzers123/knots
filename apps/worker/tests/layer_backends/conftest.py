"""A throwaway database per test session for the layer backend loader and its tasks,
sessions as ``app_rw`` in system scope (the worker) and as the bootstrap login (setup),
an external test backend with its adapter, and activations as the API leaves them: a
signed report, the row, and its audit record chained by the audit writer (LY-040).

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``).
Without a reachable server the database tests skip, unless VIBESOAR_REQUIRE_DB=1 (CI).
"""

import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum

import psycopg
import pytest
from psycopg import sql
from pydantic import JsonValue
from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import (
    AUDIT_BACKEND_ACTIVATED,
    BronzeOutcome,
    BronzeStep,
    ConformanceCase,
    ConformanceCaseResult,
    ConformanceEnvironment,
)
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import LayerConformanceReport, OutboxEvent
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings
from vibesoar_layers.backend import (
    BackendCapability,
    BackendHealth,
    BronzeBatch,
    BronzeRow,
    LayerBackend,
    PurgeReport,
    Reconciliation,
    ShipReport,
    Window,
)
from vibesoar_layers.bronze import BronzeItem
from vibesoar_layers.conformance.adapters import adapter_sha256
from vibesoar_layers.conformance.harness import ConformanceHarness
from vibesoar_layers.conformance.report import signed_upload

Sessions = async_sessionmaker[AsyncSession]


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_layer_backends_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(_libpq(server), autocommit=True, connect_timeout=3)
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
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    engine = async_engine(database_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[Sessions]:
    """Sessions as ``app_rw`` in system scope: what the worker uses."""
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield system_sessions(engine)
    await engine.dispose()


@pytest.fixture(autouse=True)
async def clean(owner: Sessions) -> AsyncIterator[None]:
    """Each test starts without activations, reports, Bronze rows or outbox events."""
    yield
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        for table in (
            "layer_backends",
            "layer_conformance_reports",
            "bronze_outcomes",
            "bronze_events",
            "bronze_seals",
            "bronze_counters",
            "outbox",
        ):
            await session.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - fixed names


@dataclass
class RecordingBackend:
    """An external backend that records what it was given."""

    shipped: list[BronzeRow] = field(default_factory=list)
    down: bool = False
    reconciliation: Reconciliation | None = None
    reconciled: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        return "fakelake"

    @property
    def version(self) -> str:
        return "1.0.0"

    def capabilities(self) -> frozenset[BackendCapability]:
        return frozenset({BackendCapability.BRONZE_COPY})

    async def ship(self, rows: Sequence[BronzeRow]) -> ShipReport:
        if self.down:
            raise ConnectionError("down")
        self.shipped.extend(rows)
        return ShipReport(self.id, rows=len(rows), files=1)

    async def reconcile(self, source: str, hour: datetime) -> Reconciliation:
        self.reconciled.append(source)
        if self.reconciliation is not None:
            return self.reconciliation
        return Reconciliation(self.id, source, hour, 1, "a" * 64, 1, "a" * 64)

    async def read_batches(
        self, source: str, window: Window, limit: int
    ) -> AsyncIterator[BronzeBatch]:
        del source, window, limit
        empty: tuple[BronzeBatch, ...] = ()
        for batch in empty:
            yield batch

    async def export_silver(self, since: datetime) -> ShipReport:
        del since
        return ShipReport(self.id)

    async def purge(self, before: datetime) -> PurgeReport:
        del before
        return PurgeReport(self.id)

    async def health(self) -> BackendHealth:
        return BackendHealth(self.id, healthy=not self.down, checked_at=datetime.now(UTC))


@dataclass
class RecordingAdapter:
    backend_: RecordingBackend = field(default_factory=RecordingBackend)
    version_: str = "1.0.0"
    instance: str = "lakehouse-test"

    @property
    def id(self) -> str:
        return "fakelake"

    @property
    def version(self) -> str:
        return self.version_

    @property
    def classification_cap(self) -> Classification:
        return Classification.CONFIDENTIAL

    def configuration(self) -> Mapping[str, JsonValue]:
        return {"instanceId": self.instance, "cap": "confidential"}

    def backend(self, sessions: Sessions) -> LayerBackend:
        del sessions
        return self.backend_

    def harness(self, sessions: Sessions) -> ConformanceHarness:
        raise NotImplementedError

    def purge_statements(self) -> Sequence[str]:
        return ()

    async def remaining(self, backend: LayerBackend) -> int:
        del backend
        return 0


REPORT_KEY = b"layer-backends-test-key-0123456789abcdef"
"""The test report key (no deployment's secret), at least 32 bytes."""
OTHER_KEY = b"another-test-key-not-the-reports-0123456789"
INSTANCE = "lakehouse-test"
WHY = "Outsourcing assessment OA-2026-17 approved in change management"


class Record(StrEnum):
    """Where the activation's audit record ``layers.backend_activated`` is."""

    CHAINED = "chained"
    """In ``audit_log``: the audit writer chained it (what the API leaves behind)."""
    PENDING = "pending"
    """Still in the outbox, not yet chained."""
    NONE = "none"
    """Nowhere: the row was written as ``app_rw`` could, without the API."""


async def chain(owner: Sessions) -> None:
    """The audit writer's next round: every pending outbox event into ``audit_log``."""
    async with owner() as session, session.begin():
        await session.run_sync(lambda s: append_all(s, role=None))


async def _report(session: AsyncSession, key: bytes) -> uuid.UUID:
    """A passing deployment report of the test adapter, signed with ``key``, as the API stores it
    (``signatureVerified`` as the API found it with the right key)."""
    upload = signed_upload(
        key,
        backend_id="fakelake",
        adapter_version="1.0.0",
        configuration_sha256=adapter_sha256(RecordingAdapter()),
        environment=ConformanceEnvironment.DEPLOYMENT,
        cases=[ConformanceCaseResult(case=c, passed=True, duration_ms=5) for c in ConformanceCase],
        ran_at=datetime.now(UTC) - timedelta(hours=1),
    )
    report_id = uuid.uuid4()
    session.add(
        LayerConformanceReport(
            id=report_id,
            backend_id="fakelake",
            adapter_version=upload.adapter_version,
            configuration_sha256=upload.configuration_sha256,
            environment=upload.environment,
            cases=[c.model_dump(mode="json", by_alias=True) for c in upload.cases],
            passed=True,
            ran_at=upload.ran_at,
            report_sha256=upload.report_sha256,
            key_id=upload.key_id,
            signature=upload.signature,
            signature_verified=True,
            uploaded_by="admin1",
        )
    )
    await session.flush()
    return report_id


async def activate(
    owner: Sessions,
    adapter: RecordingAdapter,
    *,
    kind: str = "activate",
    record: Record = Record.CHAINED,
    signed_with: bytes = REPORT_KEY,
    instance_id: str = INSTANCE,
) -> uuid.UUID:
    """An activation row as the API writes it (the trigger's report check bypassed): its
    signed report, and its audit record ``layers.backend_activated`` naming the row, as
    ``record`` says. Returns the row's id. The activation names the test adapter's version
    and configuration, whatever ``adapter`` is."""
    del adapter
    row_id = uuid.uuid4()
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        if kind == "deactivate":
            await session.execute(
                text(
                    "INSERT INTO layer_backends (id, backend_id, kind, actor_id, reason) "
                    "VALUES (:id, 'fakelake', 'deactivate', 'admin1', 'end of the test')"
                ),
                {"id": row_id},
            )
            return row_id
        report_id = await _report(session, signed_with)
        approval_id = uuid.uuid4()
        sha = adapter_sha256(RecordingAdapter())
        await session.execute(
            text(
                "INSERT INTO layer_backends (id, backend_id, kind, adapter_version, instance_id, "
                "configuration_sha256, conformance_report_id, actor_id, requested_by, "
                "owner_approved_by, owner_approval_id, justification, reason) VALUES "
                "(:id, 'fakelake', 'activate', '1.0.0', :instance, :sha, :report, "
                "'admin2', 'admin1', 'sbrunner', :approval, :why, 'test')"
            ),
            {
                "id": row_id,
                "instance": instance_id,
                "sha": sha,
                "report": report_id,
                "approval": approval_id,
                "why": WHY,
            },
        )
        if record is not Record.NONE:
            session.add(
                OutboxEvent(
                    event_type=AUDIT_BACKEND_ACTIVATED,
                    aggregate_type="layer_backend",
                    aggregate_id="fakelake",
                    actor_id="admin2",
                    payload={
                        "backendId": "fakelake",
                        "activationId": str(row_id),
                        "reportId": str(report_id),
                        "adapterVersion": "1.0.0",
                        "configurationSha256": sha,
                        "instanceId": instance_id,
                        "requestedBy": "admin1",
                        "ownerApprovalId": str(approval_id),
                        "ownerApprovedBy": "sbrunner",
                        "justification": WHY,
                        "outsourcingAssessmentConfirmed": True,
                        "note": "test",
                    },
                )
            )
            await session.flush()
    if record is Record.CHAINED:
        await chain(owner)
    return row_id


def items(source: str, count: int, *, at: datetime | None = None) -> list[BronzeItem]:
    received = at if at is not None else datetime.now(UTC) - timedelta(minutes=5)
    return [
        BronzeItem(
            id=uuid.uuid4(),
            source_id=source,
            event_kind="alert",
            occurred_at=received - timedelta(minutes=1),
            received_at=received,
            outcome=BronzeOutcome.EMITTED,
            step=BronzeStep.BUILTIN,
            transport_id=f"t-{uuid.uuid4().hex[:12]}",
            payload={"title": "Sign-in from 198.51.100.23", "n": n},
        )
        for n in range(count)
    ]
