"""The Silver runtime's test world (NB-036): a throwaway database, record notebooks run in
the real flow sandbox, items sealed by the real Bronze seal writer.

The database tests skip without a reachable server unless VIBESOAR_REQUIRE_DB=1 (CI); the
sandbox tests skip where it cannot run (not Linux x86-64, or Landlock below ABI 6). All
data is fictional: ``.example`` names, documentation addresses, synthetic services.
"""

import json
import os
import platform
import secrets
import sys
from collections.abc import AsyncIterator, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Final

import psycopg
import pytest
from knots.notebook import sha256
from knots.sandbox import landlock_abi
from psycopg import sql
from pydantic import JsonValue
from sqlalchemy import delete, event, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import InventoryItem
from vibesoar_connector_sdk.broker.seal import SealCandidate, SealContext
from vibesoar_contracts.enums import Capability, EntityKind
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.layers import BronzeStep
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.silver_records.batch import SealedKey, SilverBatch, wire_item
from vibesoar_worker.silver_records.catalog import RecordNotebook

Sessions = async_sessionmaker[AsyncSession]
JsonObject = dict[str, JsonValue]
ROOT: Final = Path(__file__).resolve().parents[4]
SOURCE: Final = "servicenow-cmdb"
REQUEST: Final = "table_cmdb_ci"
NOTEBOOK_ID: Final = "ticketing/silver-servicenow-cmdb"
FLOW_ID: Final = "ticketing-silver-servicenow-cmdb"
CMDB: Final = ROOT / "capabilities" / "ticketing" / "silver/silver-servicenow-cmdb.ipynb"
T0: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)


def sandbox_available() -> bool:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


needs_sandbox = pytest.mark.skipif(
    not sandbox_available(), reason="the flow sandbox needs Linux x86-64 with Landlock ABI 6"
)


def fast_sandbox() -> SandboxSettings:
    return SandboxSettings()


def cmdb_notebook(
    version: int = 1, data: bytes | None = None, flow_id: str = FLOW_ID
) -> RecordNotebook:
    return RecordNotebook.load(NOTEBOOK_ID, flow_id, version, data or CMDB.read_bytes())


def with_code(code: str) -> bytes:
    """The CMDB notebook's metadata with ``code`` as its only code cell (a test's own)."""
    document = json.loads(CMDB.read_text(encoding="utf-8"))
    document["cells"] = [
        {
            "cell_type": "code",
            "id": "c1",
            "metadata": {},
            "outputs": [],
            "execution_count": None,
            "source": code,
        }
    ]
    return json.dumps(document, indent=1).encode()


def service(number: str, **fields: JsonValue) -> InventoryItem:
    attributes: JsonObject = {
        "sys_class_name": "cmdb_ci_service_business",
        "number": number,
        "name": "Finance File Services",
        "short_description": "File shares of Finance.",
        "busines_criticality": "2 - somewhat critical",
        "u_data_classification": "Confidential",
        "owned_by": {"user_name": "rhuber", "name": "R. Huber"},
        "u_business_unit": "Finance",
        **fields,
    }
    return InventoryItem(
        entity_id=f"service:{number.lower()}",
        kind=EntityKind.SERVICE,
        display_name="Finance File Services",
        attributes=attributes,
    )


async def seal_inventory(
    sessions: Sessions,
    items: Sequence[InventoryItem],
    *,
    enabled: bool = True,
    source: str = SOURCE,
    request: str = REQUEST,
    observed_at: datetime = T0,
) -> SilverBatch:
    """``items`` sealed by the Bronze seal writer as an inventory read (step ``request``),
    and the batch the post-tick hook makes of them."""
    writer = BronzeSealWriter(sessions, item_id=signal_id, settings=BronzeSettings(enabled=enabled))
    candidates = []
    payloads: list[JsonObject] = []
    for item in items:
        payload: JsonObject = item.model_dump(mode="json", by_alias=True)
        payloads.append(payload)
        candidates.append(
            SealCandidate(
                event_kind=item.kind.value,
                occurred_at=None,
                size=len(json.dumps(payload)),
                transport_id=item.entity_id,
                entity_ids=(item.entity_id,),
                payload=payload,
            )
        )
    receipts = await writer.seal(SealContext(source, request, BronzeStep.REQUEST), candidates)
    wired = [
        wire_item(r.item_id, r.sha256, request, p, i)
        for r, p, i in zip(receipts, payloads, items, strict=True)
    ]
    keys = [SealedKey(r.received_at, r.item_id) for r in receipts]
    return SilverBatch(source, "inventory", observed_at, tuple(wired), tuple(keys))


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_{secrets.token_hex(4)}"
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


def as_app_rw(engine: AsyncEngine) -> AsyncEngine:
    @event.listens_for(engine.sync_engine, "connect")
    def _set_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    return engine


@pytest.fixture
async def engine(database_url: str) -> AsyncIterator[AsyncEngine]:
    built = as_app_rw(async_engine(database_url))
    yield built
    await built.dispose()


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    """The migration login. ``silver_records`` is emptied first (the outcomes and Bronze
    are insert-only: each test uses its own items)."""
    built = async_engine(database_url)
    made = async_sessionmaker(built, expire_on_commit=False)
    async with made() as session, session.begin():
        await session.execute(delete(db.SilverRecord))
    yield made
    await built.dispose()


@pytest.fixture
async def sessions(engine: AsyncEngine, owner: Sessions) -> Sessions:
    """System scope as ``app_rw``: the worker's sessions. The CMDB notebook's flow has
    version 1 in PROD (a run's ``flow_runs`` row names it)."""
    await add_version(owner, CMDB.read_bytes(), version=1, status=FlowVersionStatus.IN_PROD)
    return system_sessions(engine)


async def variant(owner: Sessions, name: str, code: str) -> RecordNotebook:
    """The CMDB notebook with ``code``, as version 1 of a flow row of its own."""
    data = with_code(code)
    flow_id = f"t-{name}"[:64]
    await add_version(owner, data, version=1, status=FlowVersionStatus.IN_PROD, flow_id=flow_id)
    return cmdb_notebook(data=data, flow_id=flow_id)


async def silver_rows(sessions: Sessions, dataset: str) -> list[tuple[JsonObject, int, str]]:
    """``(record, version, classification)`` of ``dataset``, by key (system scope)."""
    async with sessions() as session, session.begin():
        found = await session.execute(
            text(
                "SELECT record, version, classification::text FROM silver_records "
                "WHERE dataset = :d ORDER BY record_key"
            ),
            {"d": dataset},
        )
        return [(dict(r[0]), int(r[1]), str(r[2])) for r in found]


async def outcome_rows(sessions: Sessions, items: Sequence[str]) -> list[tuple[str, str]]:
    async with sessions() as session, session.begin():
        found = await session.execute(
            text(
                "SELECT CAST(item_id AS text), reason FROM silver_outcomes "
                "WHERE CAST(item_id AS text) = ANY(:ids) ORDER BY reason"
            ),
            {"ids": list(items)},
        )
        return [(str(r[0]), str(r[1])) for r in found]


async def runs_of(sessions: Sessions, flow_id: str) -> list[tuple[str, str, int, int, int]]:
    async with sessions() as session, session.begin():
        found = await session.execute(
            text(
                "SELECT environment::text, status::text, input_count, output_count, "
                "rejected_count FROM flow_runs WHERE flow_id = :f ORDER BY started_at"
            ),
            {"f": flow_id},
        )
        return [(str(r[0]), str(r[1]), int(r[2]), int(r[3]), int(r[4])) for r in found]


async def add_version(
    owner: Sessions,
    data: bytes,
    *,
    version: int,
    status: FlowVersionStatus,
    flow_id: str = FLOW_ID,
) -> None:
    """``ticketing/silver-servicenow-cmdb`` at ``version`` as the life cycle leaves it
    (another ``flow_id``: a test's own flow row of the notebook, never enabled)."""
    now = datetime(2026, 11, 6, 12, tzinfo=UTC)
    async with owner() as session, session.begin():
        for login in ("admin1", "admin2", "admin3"):
            await session.merge(db.User(id=login, display_name=login, roles=["platform_admin"]))
        if await session.get(db.Flow, flow_id) is None:
            session.add(
                db.Flow(
                    id=flow_id,
                    name=f"ServiceNow CMDB Silver {flow_id}",
                    stage=FlowStage.NORMALISE,
                    source_id=SOURCE,
                    repository_path="capabilities/ticketing/silver/silver-servicenow-cmdb.ipynb"
                    if flow_id == FLOW_ID
                    else f"flows/{flow_id}/",
                    enabled=flow_id == FLOW_ID,
                    capability_id=Capability.TICKETING if flow_id == FLOW_ID else None,
                    notebook_kind=NotebookKind.SILVER if flow_id == FLOW_ID else None,
                    notebook_stem="silver-servicenow-cmdb" if flow_id == FLOW_ID else None,
                )
            )
            await session.flush()
        if await session.get(db.FlowVersion, (flow_id, version)) is not None:
            return
        session.add(
            db.FlowVersion(
                flow_id=flow_id,
                version=version,
                commit_sha=f"{version:040x}",
                branch="main",
                notebook_sha256=sha256(data),
                test_sha256="0" * 64,
                author_id="admin3",
                committed_at=now,
                test_passed=True,
                tests_run=3,
                tests_failed=0,
                coverage_percent=Decimal(100),
                test_ran_at=now,
                environment=FlowEnvironment.TEST,
                deployed_by="admin1",
                deployed_at=now,
                status=FlowVersionStatus.IN_TEST,
            )
        )
        if status is FlowVersionStatus.IN_PROD:
            await session.flush()
            session.add(
                db.FlowRun(
                    flow_id=flow_id,
                    version=version,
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
                .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == version)
                .values(
                    status=FlowVersionStatus.IN_PROD,
                    environment=FlowEnvironment.PROD,
                    promoted_by="admin2",
                    promoted_at=now,
                )
            )


def started(hours: int = 1) -> tuple[datetime, datetime]:
    now = datetime.now(UTC)
    return now, now + timedelta(hours=hours)
