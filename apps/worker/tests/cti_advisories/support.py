"""What the CTI advisory tests share (AN-033): the mock world's TAXII 2.1 servers in
process, the Silver notebook on what they serve, Silver rows written as a Silver run
writes them, the step run, the writers of activity and audit, and the API in process.

Synthetic data only: the mock's fictional content, a synthetic reader secret, the demo
people."""

import json
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal

import httpx
from fastapi import FastAPI
from knots.testing import Flow, sealed_item
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_audit.writer import append_all
from vibesoar_connectors_mock import taxii
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.datasets import RecordLayer
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.silver import CtiReportRecord
from vibesoar_db import models as db
from vibesoar_db.settings import sqlalchemy_url
from vibesoar_layers.datasets import RecordWriter
from vibesoar_worker.cti_advisories import plan, sync, tasks

ROOT: Final = Path(__file__).resolve().parents[4]
SILVER: Final = ROOT / "capabilities" / "detection" / "silver" / "silver-taxii-cti.ipynb"
START: Final = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
NOW: Final = datetime(2026, 11, 17, 8, 0, tzinfo=UTC)
READER: Final = "an033-synthetic-reader-secret-00000000"
NOTEBOOK: Final = "detection/silver-taxii-cti"
LAPTOP: Final = "device:laptop-zh-0412"
Flavor = Literal["standard", "opencti"]
INSTANCE: Final[dict[Flavor, str]] = {"standard": "cti-mock", "opencti": "cti-opencti"}


def feed(flavor: Flavor) -> str:
    return taxii.collection_id(flavor, taxii.FEED_ALIAS)


def collections(*flavors: Flavor) -> dict[str, frozenset[str]]:
    """The advisory collections of the instances, as the configuration names them."""
    return {INSTANCE[f]: frozenset({feed(f)}) for f in flavors}


def service(clock: datetime = START) -> taxii.TaxiiService:
    async def secret_of(tenant: str, credential: str) -> str | None:
        ok = tenant == "prod" and credential == taxii.READER_CREDENTIAL
        return READER if ok else None

    return taxii.TaxiiService(secret_of, clock=lambda: clock)


async def served(server: taxii.TaxiiService, flavor: Flavor) -> list[dict[str, JsonValue]]:
    """Every object of the read collection, page by page, as the server serves it."""
    layout = taxii.OPENCTI if flavor == "opencti" else taxii.STANDARD
    path = f"{layout.api_root}collections/{feed(flavor)}/objects/"
    headers = {"Accept": taxii.MEDIA_TYPE, "Authorization": f"Bearer {READER}"}
    found: list[dict[str, JsonValue]] = []
    after: str | None = None
    for _ in range(100):
        query = [("limit", "50")] + ([("next", after)] if after else [])
        answer = await server.handle("GET", path, headers, b"", query=query)
        assert answer.status == 200, answer.status
        body = json.loads(answer.content())
        found += [o for o in body.get("objects", []) if isinstance(o, dict)]
        if not body.get("more"):
            return found
        after = str(body["next"])
    msg = "the server never said more: false"
    raise AssertionError(msg)


def silver(objects: Sequence[dict[str, JsonValue]], flavor: Flavor) -> list[CtiReportRecord]:
    """The Silver notebook on one read's objects: its report rows."""
    items = [
        sealed_item(
            o,
            request="feed",
            record={"id": str(o.get("id")), "kind": str(o.get("type")), "payload": o},
            source="taxii-cti",
        )
        for o in objects
    ]
    result = Flow.load(SILVER).run(
        parameters={"collection_id": feed(flavor), "instance_id": INSTANCE[flavor]},
        inputs={"bronze.taxii-cti": items},
    )
    return [CtiReportRecord.model_validate(r) for r in result.records("silver.cti_reports")]


async def write_silver(
    system: async_sessionmaker[AsyncSession], records: Sequence[CtiReportRecord]
) -> None:
    """The rows as a Silver run of ``taxii-cti`` writes them (system scope)."""
    writer = RecordWriter(
        layer=RecordLayer.SILVER,
        notebook_id=NOTEBOOK,
        notebook_version=1,
        outputs=["silver.cti_reports"],
        source="taxii-cti",
    )
    documents: list[dict[str, JsonValue]] = [
        json.loads(r.model_dump_json(by_alias=True)) for r in records
    ]
    prepared = [writer.prepare("silver.cti_reports", d, observed_at=NOW) for d in documents]
    async with system() as session, session.begin():
        await writer.write(session, prepared)


async def run_step(
    system: async_sessionmaker[AsyncSession],
    flavors: Sequence[Flavor] = ("standard",),
    now: datetime = NOW,
) -> sync.SyncReport:
    tasks.configure(system, clock=lambda: now, collections=lambda: collections(*flavors))
    return await tasks.run()


async def write_activity_and_audit(owner: async_sessionmaker[AsyncSession]) -> None:
    async with owner() as session, session.begin():
        await process_pending(session, limit=1000)
    async with owner() as session, session.begin():
        await session.run_sync(lambda s: append_all(s))


async def events(owner: async_sessionmaker[AsyncSession], *types: str) -> list[db.OutboxEvent]:
    async with owner() as session:
        rows = await session.scalars(
            select(db.OutboxEvent)
            .where(db.OutboxEvent.event_type.in_(types or sync.EVENT_TYPES))
            .where(db.OutboxEvent.payload["via"].astext == "taxii-cti")
            .order_by(db.OutboxEvent.id)
        )
        return list(rows)


async def advisories(owner: async_sessionmaker[AsyncSession]) -> list[db.Ticket]:
    async with owner() as session:
        rows = await session.scalars(
            select(db.Ticket).where(db.Ticket.source == "taxii-cti").order_by(db.Ticket.id)
        )
        return list(rows)


async def criteria_of(owner: async_sessionmaker[AsyncSession], ticket_id: str) -> list[str]:
    async with owner() as session:
        row = await session.get(db.AdvisoryApplicabilityRow, ticket_id)
        return [] if row is None else list(row.criteria)


async def one_entry_and_record(
    owner: async_sessionmaker[AsyncSession], event: db.OutboxEvent
) -> tuple[int, int]:
    """The activity entries and audit records of one event."""
    async with owner() as session:
        entries = await session.scalar(
            select(func.count())
            .select_from(db.ActivityEntry)
            .where(db.ActivityEntry.event_ref == str(event.event_id))
        )
        records = await session.scalar(
            select(func.count())
            .select_from(db.AuditRecord)
            .where(db.AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        return int(entries or 0), int(records or 0)


def principal(
    user_id: str, role: Role, groups: tuple[str, ...], clearance: Classification
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset({role}),
        group_ids=frozenset(groups),
        max_classification=clearance,
    )


RKELLER: Final = principal("rkeller", Role.ANALYST_L2, ("soc-l2",), Classification.CONFIDENTIAL)
"""SOC L2, the first detection team, cleared for confidential."""
LMEIER: Final = principal("lmeier", Role.ANALYST_L1, ("soc-l1",), Classification.INTERNAL)
"""SOC L1, cleared for internal only."""


@asynccontextmanager
async def api(database_url: str, caller: Principal) -> AsyncIterator[httpx.AsyncClient]:
    """The API in process on the test database, as ``caller``, under row level security
    (``app_rw``); everything it writes is rolled back afterwards."""
    engine = create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            session = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            await session.execute(text("SET LOCAL ROLE app_rw"))
            application: FastAPI = create_app()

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
            application.dependency_overrides[get_principal] = lambda: caller
            application.dependency_overrides[get_now] = lambda: NOW
            transport = httpx.ASGITransport(app=application)
            try:
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://test/api/v1"
                ) as client:
                    yield client
            finally:
                await session.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


def version(record: CtiReportRecord, at: datetime, **changes: JsonValue) -> CtiReportRecord:
    """A later version of ``record`` with ``changes`` (JSON names)."""
    document = json.loads(record.model_dump_json(by_alias=True))
    document.update(changes)
    document["version"] = at.isoformat()
    return CtiReportRecord.model_validate(document)


def version_key(record: CtiReportRecord) -> str:
    """The version as Silver keys a row (its JSON form)."""
    return str(json.loads(record.model_dump_json(by_alias=True))["version"])


def as_versions(records: Sequence[CtiReportRecord]) -> list[plan.Version]:
    return [plan.Version(r, version_key(r)) for r in records]
