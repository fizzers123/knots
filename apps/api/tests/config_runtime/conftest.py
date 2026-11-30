"""CF-021 test world: a throwaway database per session, reset per test, and a throwaway git
content repository per test. The loader runs as ``app_rw`` (like the API's login); the
world writes as the database owner what the life cycle (CF-020) and the audit writer would
write: versions, activations and the hash-chained audit record of each promotion.

The same file is in ``apps/worker/tests/config_loading`` (test packages cannot import each other).
"""

import json
import os
import secrets
import subprocess
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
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
    AUDIT_PROMOTED_TO_PROD,
    ConfigActivationKind,
    ConfigDomainId,
    ConfigVersionOrigin,
    ConfigVersionStatus,
)
from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    AuditRecord,
    ConfigActivation,
    ConfigLoad,
    ConfigVersion,
    OutboxEvent,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import baseline_documents, compile_rbac

TABLES = (
    "config_shadow_evaluations",
    "access_test_runs",
    "config_loads",
    "config_checks",
    "access_impacts",
    "config_activations",
    "config_versions",
    "outbox",
    "audit_log",
)
JUSTIFICATION = "RBAC change for the loader tests, bank change CHG-4401."
GP009_BLOCK = (
    b"    readByTicketType: # widens ticket.read (and so ticket.watch) for these types only\n"
    b"      firewall_request: global # GP-009, decision of the user 2026-11-01\n"
    b"      firewall_change: global\n"
    b"      rule_recertification: global\n"
)
SUITES = Path(__file__).resolve().parents[4] / "packages" / "policy" / "tests" / "config_suites"


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_cf021_{secrets.token_hex(4)}"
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


def without_gp009() -> dict[str, bytes]:
    """The baseline documents with GP-009 (the SOC reads every firewall ticket) removed."""
    documents = baseline_documents()
    assert GP009_BLOCK in documents["roles"]
    documents["roles"] = documents["roles"].replace(GP009_BLOCK, b"")
    return documents


@dataclass
class Repo:
    path: Path

    def git(self, *args: str) -> str:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.path),
            "GIT_AUTHOR_NAME": "admin1",
            "GIT_AUTHOR_EMAIL": "admin1@privatbank.example",
            "GIT_COMMITTER_NAME": "admin1",
            "GIT_COMMITTER_EMAIL": "admin1@privatbank.example",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        done = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(self.path), *args],  # noqa: S607 - git from PATH
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    def commit_rbac(
        self, documents: dict[str, bytes], suites: dict[str, bytes] | None = None
    ) -> str:
        """Commit ``config/rbac/*.yaml`` (and ``tests/``) as they are given; returns the sha."""
        folder = self.path / "config" / "rbac"
        if folder.exists():
            subprocess.run(["rm", "-rf", str(folder)], check=True)  # noqa: S603, S607 - fixed argv
        (folder / "tests").mkdir(parents=True)
        for name, data in documents.items():
            (folder / f"{name}.yaml").write_bytes(data)
        for name, data in (suites if suites is not None else default_suites()).items():
            (folder / "tests" / f"{name}.yaml").write_bytes(data)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "rbac")
        return self.git("rev-parse", "HEAD")


def default_suites() -> dict[str, bytes]:
    return {path.stem: path.read_bytes() for path in sorted(SUITES.glob("*.yaml"))}


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    path = tmp_path / "content"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    return repo


@dataclass
class World:
    """What the life cycle and the audit writer would have written, as the owner."""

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

    def _next(self, s: Session) -> int:
        top = s.execute(select(ConfigVersion.version).order_by(ConfigVersion.version.desc()))
        return (top.scalars().first() or 0) + 1

    def baseline(self, compiled: CompiledRbac, *, record: bool = True) -> ConfigVersion:
        """Version 1, the shipped baseline, activated by KNOTS (CF-020's first start)."""
        with Session(self.owner, expire_on_commit=False) as s:
            row = ConfigVersion(
                id=uuid4(),
                domain=ConfigDomainId.RBAC,
                version=self._next(s),
                origin=ConfigVersionOrigin.BASELINE,
                commit_sha=None,
                content_sha256="a" * 64,
                compiled=json.loads(compiled.to_json()),
                compiled_sha256=compiled.sha256(),
                schema_version=1,
                status=ConfigVersionStatus.IN_PROD,
                author_id="vibesoar",
                committed_at=_now(s),
                synced_at=_now(s),
            )
            s.add(row)
            s.flush()
            s.add(
                ConfigActivation(
                    id=uuid4(),
                    domain=ConfigDomainId.RBAC,
                    version_id=row.id,
                    kind=ConfigActivationKind.BASELINE,
                    activated_by="vibesoar",
                )
            )
            s.commit()
        if record:
            self.record(row, compiled.sha256(), AUDIT_BASELINE_ACTIVATED)
        return row

    def candidate(
        self, compiled: CompiledRbac, commit: str | None = None, *, shadow: bool = True
    ) -> ConfigVersion:
        """A commit version deployed to TEST by ``admin1`` with a justification; the
        deploy opens one ``running`` shadow window against PROD (CF-020)."""
        with Session(self.owner, expire_on_commit=False) as s:
            row = ConfigVersion(
                id=uuid4(),
                domain=ConfigDomainId.RBAC,
                version=self._next(s),
                origin=ConfigVersionOrigin.COMMIT,
                commit_sha=commit or secrets.token_hex(20),
                content_sha256="b" * 64,
                compiled=json.loads(compiled.to_json()),
                compiled_sha256=compiled.sha256(),
                schema_version=1,
                status=ConfigVersionStatus.VALIDATED,
                author_id="admin1",
                committed_at=_now(s),
                synced_at=_now(s),
            )
            s.add(row)
            s.commit()
            s.execute(
                text(
                    "UPDATE config_versions SET status = 'in_test', deployed_by = 'admin1', "
                    "deployed_at = now(), justification = :why WHERE id = :id"
                ),
                {"id": row.id, "why": JUSTIFICATION},
            )
            if shadow:
                s.execute(
                    text(
                        "INSERT INTO config_shadow_evaluations "
                        "(version_id, prod_version_id, status, started_at) "
                        "SELECT :id, id, 'running', now() FROM config_versions "
                        "WHERE status IN ('in_prod', 'degraded')"
                    ),
                    {"id": row.id},
                )
            s.commit()
        row.justification = JUSTIFICATION
        return row

    def promote(
        self,
        row: ConfigVersion,
        *,
        record_sha256: str | None = None,
        record: bool = True,
    ) -> None:
        """``admin2`` promotes the version in TEST: the PROD version retires, one
        activation row, and the audit record of the promotion with the compiled hash."""
        with Session(self.owner) as s:
            prod = s.execute(
                select(ConfigVersion).where(
                    ConfigVersion.status.in_(
                        [ConfigVersionStatus.IN_PROD, ConfigVersionStatus.DEGRADED]
                    )
                )
            ).scalar_one()
            s.execute(
                text("UPDATE config_versions SET status = 'retired' WHERE id = :id"),
                {"id": prod.id},
            )
            s.execute(
                text(
                    "UPDATE config_versions SET status = 'in_prod', promoted_by = 'admin2', "
                    "promoted_at = now(), restore_previous = 'allowed' WHERE id = :id"
                ),
                {"id": row.id},
            )
            s.add(
                ConfigActivation(
                    id=uuid4(),
                    domain=ConfigDomainId.RBAC,
                    version_id=row.id,
                    from_version_id=prod.id,
                    kind=ConfigActivationKind.PROMOTE,
                    activated_by="admin2",
                )
            )
            s.commit()
        if record:
            sha = record_sha256 if record_sha256 is not None else row.compiled_sha256
            assert sha is not None
            self.record(row, sha, AUDIT_PROMOTED_TO_PROD)

    def latest_activation(self, row: ConfigVersion) -> ConfigActivation:
        with Session(self.owner, expire_on_commit=False) as s:
            return s.execute(
                select(ConfigActivation)
                .where(ConfigActivation.version_id == row.id)
                .order_by(ConfigActivation.activated_at.desc(), ConfigActivation.id.desc())
                .limit(1)
            ).scalar_one()

    def record(
        self,
        row: ConfigVersion,
        sha256: str,
        action: str,
        *,
        activation: ConfigActivation | None = None,
        chain: bool = True,
    ) -> None:
        """The life cycle's event, chained by the audit writer (``audit_append``). Like
        the life cycle's, it names its own activation (the version's newest one unless
        ``activation`` is given); ``chain=False`` leaves it in the outbox."""
        bound = activation if activation is not None else self.latest_activation(row)
        with Session(self.owner) as s:
            s.add(
                OutboxEvent(
                    event_type=action,
                    aggregate_type="config_version",
                    aggregate_id=str(row.id),
                    actor_id="admin2",
                    payload={
                        "domain": "rbac",
                        "version": row.version,
                        "activationId": str(bound.id),
                        "compiledSha256": sha256,
                    },
                )
            )
            s.flush()
            if chain:
                append_all(s, role=None)
            s.commit()

    def chain(self) -> None:
        with Session(self.owner) as s:
            append_all(s, role=None)
            s.commit()

    def tamper(self, row: ConfigVersion, compiled: dict[str, object], sha256: str) -> None:
        """SQL as the owner, past the trigger: a new compiled value and a matching hash."""
        with Session(self.owner) as s:
            s.execute(text("ALTER TABLE config_versions DISABLE TRIGGER config_versions_guard"))
            s.execute(
                text(
                    "UPDATE config_versions SET compiled = CAST(:c AS jsonb), "
                    "compiled_sha256 = :h WHERE id = :id"
                ),
                {"c": json.dumps(compiled), "h": sha256, "id": row.id},
            )
            s.execute(text("ALTER TABLE config_versions ENABLE TRIGGER config_versions_guard"))
            s.commit()

    def status(self, row: ConfigVersion) -> ConfigVersionStatus:
        with Session(self.owner) as s:
            return s.execute(
                select(ConfigVersion.status).where(ConfigVersion.id == row.id)
            ).scalar_one()

    def loads(self) -> list[ConfigLoad]:
        with Session(self.owner, expire_on_commit=False) as s:
            return list(s.execute(select(ConfigLoad).order_by(ConfigLoad.loaded_at)).scalars())

    def events(self, event_type: str | None = None) -> list[OutboxEvent]:
        with Session(self.owner, expire_on_commit=False) as s:
            query = select(OutboxEvent).order_by(OutboxEvent.id)
            if event_type is not None:
                query = query.where(OutboxEvent.event_type == event_type)
            return list(s.execute(query).scalars())

    def audit(self, action: str) -> list[AuditRecord]:
        self.chain()
        with Session(self.owner, expire_on_commit=False) as s:
            return list(
                s.execute(
                    select(AuditRecord)
                    .where(AuditRecord.action == action)
                    .order_by(AuditRecord.seq)
                ).scalars()
            )

    def scalar(self, query: str, **params: object) -> object:
        with Session(self.owner) as s:
            return s.execute(text(query), params).scalar()


def _now(s: Session) -> datetime:
    value = s.execute(text("SELECT now()")).scalar_one()
    assert isinstance(value, datetime)
    return value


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


def compiled_without_gp009() -> CompiledRbac:
    return compile_rbac(without_gp009())
