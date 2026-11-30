"""CF-021 worker test world: a throwaway database per session, reset per test. The world
writes as the owner what the life cycle (CF-020) and the audit writer would write; the
worker's loader runs as ``app_rw``. A smaller copy of ``apps/api/tests/config_runtime``'s
world (test packages cannot import each other)."""

import json
import os
import secrets
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import Engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from vibesoar_audit.writer import append_all
from vibesoar_contracts.config import (
    AUDIT_BASELINE_ACTIVATED,
    ConfigActivationKind,
    ConfigDomainId,
    ConfigVersionOrigin,
    ConfigVersionStatus,
)
from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import ConfigActivation, ConfigLoad, ConfigVersion, OutboxEvent
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.config.compiled import CompiledRbac

TABLES = (
    "config_shadow_evaluations",
    "access_test_runs",
    "config_loads",
    "config_activations",
    "config_versions",
    "outbox",
    "audit_log",
)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_cf021w_{secrets.token_hex(4)}"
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


@pytest.fixture(scope="session")
def owner(database_url: str) -> Iterator[Engine]:
    engine = sync_engine(database_url)
    yield engine
    engine.dispose()


@dataclass
class World:
    owner: Engine
    database_url: str
    engines: list[AsyncEngine] = field(default_factory=list)

    def sessions(self) -> Callable[[], AbstractAsyncContextManager[AsyncSession]]:
        engine = create_async_engine(sqlalchemy_url(self.database_url), poolclass=NullPool)
        self.engines.append(engine)

        @asynccontextmanager
        async def open_session() -> AsyncIterator[AsyncSession]:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await session.execute(text("SET ROLE app_rw"))
                yield session

        return open_session

    def baseline(self, compiled: CompiledRbac) -> ConfigVersion:
        """Activate ``compiled`` as the RBAC baseline, with the record the life cycle
        writes: it names its own activation."""
        with Session(self.owner, expire_on_commit=False) as s:
            now = s.execute(text("SELECT now()")).scalar_one()
            row = ConfigVersion(
                id=uuid4(),
                domain=ConfigDomainId.RBAC,
                version=1,
                origin=ConfigVersionOrigin.BASELINE,
                content_sha256="a" * 64,
                compiled=json.loads(compiled.to_json()),
                compiled_sha256=compiled.sha256(),
                schema_version=1,
                status=ConfigVersionStatus.IN_PROD,
                author_id="vibesoar",
                committed_at=now,
                synced_at=now,
            )
            s.add(row)
            s.flush()
            activation_id = uuid4()
            s.add(
                ConfigActivation(
                    id=activation_id,
                    domain=ConfigDomainId.RBAC,
                    version_id=row.id,
                    kind=ConfigActivationKind.BASELINE,
                    activated_by="vibesoar",
                )
            )
            s.add(
                OutboxEvent(
                    event_type=AUDIT_BASELINE_ACTIVATED,
                    aggregate_type="config_version",
                    aggregate_id=str(row.id),
                    actor_id="vibesoar",
                    payload={
                        "domain": "rbac",
                        "version": row.version,
                        "activationId": str(activation_id),
                        "compiledSha256": compiled.sha256(),
                    },
                )
            )
            s.flush()
            append_all(s, role=None)
            s.commit()
        return row

    def loads(self) -> list[ConfigLoad]:
        with Session(self.owner, expire_on_commit=False) as s:
            return list(s.execute(select(ConfigLoad)).scalars())

    def events(self, event_type: str) -> list[OutboxEvent]:
        with Session(self.owner, expire_on_commit=False) as s:
            return list(
                s.execute(select(OutboxEvent).where(OutboxEvent.event_type == event_type))
                .scalars()
                .all()
            )


@pytest.fixture
async def world(owner: Engine, database_url: str) -> AsyncIterator[World]:
    with owner.begin() as conn:
        for table in TABLES:
            conn.execute(text(f"ALTER TABLE {table} DISABLE TRIGGER USER"))
        conn.execute(text(f"TRUNCATE {', '.join(TABLES)} CASCADE"))
        for table in TABLES:
            conn.execute(text(f"ALTER TABLE {table} ENABLE TRIGGER USER"))
    world = World(owner, database_url)
    yield world
    for engine in world.engines:
        await engine.dispose()
