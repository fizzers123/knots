"""The world of the activation tests (CN-021): a throwaway database, a content repository
and helpers that write, as the owner, what the life cycle (CN-020) and the audit writer
would write. The runtime under test runs as ``app_rw``."""

import json
import os
import subprocess
import uuid
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from secrets import token_hex

import httpx
import psycopg
import pytest
from psycopg import sql
from sqlalchemy import Engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from vibesoar_audit.writer import append_all
from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.content import read_folder
from vibesoar_connector_sdk.http import HttpPolicy
from vibesoar_contracts.connector_content import (
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_ROLLED_BACK,
    ConnectorActivationKind,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_db import models as db
from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_worker.connectors.activation import ActivationRuntime, ActivationSettings
from vibesoar_worker.connectors.replay import FileSettings, content_sha256
from vibesoar_worker.connectors.shadow import ShadowSettings

from .support import EGRESS, WORLD_URL

ROOT = Path(__file__).resolve().parents[4]
CONNECTORS = ROOT / "connectors"
AUTHOR = "admin1"
PROMOTER = "admin2"
JUSTIFICATION = "Map the native Graph alert shape for the SOC (test)"
TABLES = (
    "connector_loads",
    "connector_activations",
    "connector_shadow_runs",
    "connector_test_runs",
    "connector_scenario_runs",
    "connector_checks",
    "connector_versions",
    "outbox",
    "audit_log",
)
IDS = ("defender-xdr", "defender-endpoint")
IN_PROCESS = HttpPolicy(timeout_seconds=60.0, max_retries=0)
"""The product is the mock world in this process: it never hangs, it is only slow when the
machine is loaded. The default 5 s per attempt then times out and the read is sent again,
one more request than the poll asked for (BD-003). No retry: every request the product
sees is one the code under test sent, and a real failure fails the test loudly."""
SHADOW_TIMEOUT = 60.0
"""The candidate's whole read (the default 20 s is a production bound, not under test)."""


def baseline_files(connector_id: str) -> dict[str, bytes]:
    folder = CONNECTORS / connector_id
    return {
        p.relative_to(folder).as_posix(): p.read_bytes()
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }


def compile_files(connector_id: str, files: Mapping[str, bytes]) -> tuple[bytes, str]:
    folder = read_folder(connector_id, files)
    compilation = folder.compile()
    return compilation.canonical_json, compilation.sha256


def database() -> Iterator[str]:
    server = os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )
    name = f"vibesoar_test_cn021_{token_hex(4)}"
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


@dataclass
class Repo:
    path: Path

    def git(self, *args: str) -> str:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.path),
            "GIT_AUTHOR_NAME": AUTHOR,
            "GIT_AUTHOR_EMAIL": f"{AUTHOR}@privatbank.example",
            "GIT_COMMITTER_NAME": AUTHOR,
            "GIT_COMMITTER_EMAIL": f"{AUTHOR}@privatbank.example",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        done = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(self.path), *args],  # noqa: S607 - git from the test runner's PATH
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    def commit(self, connector_id: str, files: Mapping[str, bytes]) -> str:
        folder = self.path / "connectors" / connector_id
        if folder.exists():
            for entry in sorted(folder.rglob("*"), reverse=True):
                entry.unlink() if entry.is_file() else entry.rmdir()
        for name, data in files.items():
            target = folder / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", f"{connector_id} {uuid.uuid4().hex}")
        return self.git("rev-parse", "HEAD")


@dataclass
class World:
    owner: Engine
    database_url: str
    repo: Repo
    engines: list[AsyncEngine] = field(default_factory=list)

    def sessions(self) -> Callable[[], AbstractAsyncContextManager[AsyncSession]]:
        """Sessions as ``app_rw``, like the worker."""
        engine = create_async_engine(sqlalchemy_url(self.database_url), poolclass=NullPool)
        self.engines.append(engine)

        @asynccontextmanager
        async def open_session() -> AsyncIterator[AsyncSession]:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await session.execute(text("SET ROLE app_rw"))
                yield session

        return open_session

    def files(self) -> FileSettings:
        return FileSettings(self.repo.path, "main", CONNECTORS)

    def runtime(
        self,
        secrets_file: Path,
        transport: httpx.AsyncBaseTransport,
        *,
        instance: str = "worker:test:1",
        grace: float = 0.0,
        shadow: ShadowSettings | None = None,
        replay: bool = True,
    ) -> ActivationRuntime:
        shadows = shadow if shadow is not None else ShadowSettings()
        if "timeout_seconds" not in shadows.model_fields_set:
            shadows = shadows.model_copy(update={"timeout_seconds": SHADOW_TIMEOUT})
        return ActivationRuntime(
            sessions=self.sessions(),
            secrets=DevFileSecretsProvider(secrets_file),
            base_url=WORLD_URL,
            egress=EGRESS,
            policy=IN_PROCESS,
            transport=transport,
            files=self.files(),
            settings=ActivationSettings(
                poll_seconds=0.2, record_grace_seconds=grace, first_load_seconds=30
            ),
            shadow_settings=shadows,
            connector_ids=IDS,
            instance=instance,
            replay=replay,
        )

    def _now(self, s: Session) -> datetime:
        found: datetime = s.execute(text("SELECT now()")).scalar_one()
        return found

    def _chain(self, s: Session) -> None:
        s.flush()
        append_all(s, role=None)

    def baseline(self, connector_id: str, *, record: bool = True) -> db.ConnectorVersion:
        files = baseline_files(connector_id)
        canonical, digest = compile_files(connector_id, files)
        with Session(self.owner, expire_on_commit=False) as s:
            now = self._now(s)
            row = db.ConnectorVersion(
                id=uuid.uuid4(),
                connector_id=connector_id,
                version=1,
                origin=ConnectorVersionOrigin.BASELINE,
                commit_sha=None,
                content_sha256=content_sha256(connector_id, files),
                compiled=json.loads(canonical),
                compiled_sha256=digest,
                script_hashes=[],
                schema_version=1,
                reads_changed=False,
                actions_changed=False,
                owner_approval_required=False,
                status=ConnectorVersionStatus.IN_PROD,
                author_id="knots",
                contributor_ids=[],
                committed_at=now,
                synced_at=now,
            )
            s.add(row)
            s.flush()
            activation_id = uuid.uuid4()
            s.add(
                db.ConnectorActivation(
                    id=activation_id,
                    connector_id=connector_id,
                    version_id=row.id,
                    kind=ConnectorActivationKind.BASELINE,
                    activated_by="knots",
                    activated_at=now,
                )
            )
            if record:
                self._record(s, AUDIT_BASELINE_ACTIVATED, row, activation_id)
            s.commit()
        return row

    def _record(
        self, s: Session, event_type: str, row: db.ConnectorVersion, activation_id: uuid.UUID
    ) -> None:
        s.add(
            db.OutboxEvent(
                event_type=event_type,
                aggregate_type="connector_version",
                aggregate_id=f"{row.connector_id}:{row.version}",
                actor_id="knots",
                payload={
                    "connectorId": row.connector_id,
                    "compiledSha256": row.compiled_sha256,
                    "activationId": str(activation_id),
                },
            )
        )
        self._chain(s)

    def candidate(
        self, connector_id: str, number: int, files: Mapping[str, bytes]
    ) -> db.ConnectorVersion:
        """A committed version, deployed to TEST (``in_test``) with a justification."""
        commit = self.repo.commit(connector_id, files)
        canonical, digest = compile_files(connector_id, files)
        with Session(self.owner, expire_on_commit=False) as s:
            now = self._now(s)
            row = db.ConnectorVersion(
                id=uuid.uuid4(),
                connector_id=connector_id,
                version=number,
                origin=ConnectorVersionOrigin.COMMIT,
                commit_sha=commit,
                content_sha256=content_sha256(connector_id, files),
                compiled=json.loads(canonical),
                compiled_sha256=digest,
                script_hashes=[],
                schema_version=1,
                reads_changed=False,
                actions_changed=False,
                owner_approval_required=False,
                status=ConnectorVersionStatus.VALIDATED,
                author_id=AUTHOR,
                contributor_ids=[],
                committed_at=now,
                synced_at=now,
            )
            s.add(row)
            s.flush()
            row.status = ConnectorVersionStatus.IN_TEST
            row.deployed_by = AUTHOR
            row.deployed_at = now
            row.justification = JUSTIFICATION
            s.commit()
        return row

    def passed_replay(self, row: db.ConnectorVersion) -> None:
        """The validation's replay run on the version's compiled hash (CN-022)."""
        with Session(self.owner) as s:
            now = self._now(s)
            s.add(
                db.ConnectorTestRun(
                    id=uuid.uuid4(),
                    version_id=row.id,
                    environment="TEST",
                    status="passed",
                    compiled_sha256=row.compiled_sha256 or "",
                    requested_by=AUTHOR,
                    tests_total=1,
                    tests_passed=1,
                    started_at=now,
                    finished_at=now,
                )
            )
            s.commit()

    def shadow(
        self, row: db.ConnectorVersion, prod: db.ConnectorVersion, kind: ConnectorShadowKind
    ) -> uuid.UUID:
        run_id = uuid.uuid4()
        with Session(self.owner) as s:
            s.add(
                db.ConnectorShadowRun(
                    id=run_id,
                    version_id=row.id,
                    prod_version_id=prod.id,
                    kind=kind,
                    status=ConnectorShadowStatus.RUNNING,
                    started_at=self._now(s) - timedelta(seconds=1),
                )
            )
            s.commit()
        return run_id

    def promote(
        self, row: db.ConnectorVersion, prod: db.ConnectorVersion, *, record: bool = True
    ) -> None:
        """``in_test`` to ``in_prod``, PROD retired, one ``promote`` activation and its
        audit record (with the compiled hash)."""
        with Session(self.owner) as s:
            now = self._now(s)
            current = s.get(db.ConnectorVersion, prod.id)
            target = s.get(db.ConnectorVersion, row.id)
            assert current is not None
            assert target is not None
            current.status = ConnectorVersionStatus.RETIRED
            s.flush()
            target.status = ConnectorVersionStatus.IN_PROD
            target.promoted_by = PROMOTER
            target.promoted_at = now
            s.flush()
            activation_id = uuid.uuid4()
            s.add(
                db.ConnectorActivation(
                    id=activation_id,
                    connector_id=row.connector_id,
                    version_id=row.id,
                    from_version_id=prod.id,
                    kind=ConnectorActivationKind.PROMOTE,
                    activated_by=PROMOTER,
                    activated_at=now,
                )
            )
            if record:
                self._record(s, AUDIT_PROMOTED_TO_PROD, target, activation_id)
            s.commit()

    def rollback(
        self, row: db.ConnectorVersion, prod: db.ConnectorVersion, *, pending: bool = False
    ) -> uuid.UUID:
        """``prod`` back to ``row`` as the API's rollback writes it: one ``rollback``
        activation, and its ``connector.rolled_back`` record on the version it leaves, with
        the target's hash as ``toCompiledSha256`` (LY-040). ``pending`` leaves the record in
        the outbox."""
        activation_id = uuid.uuid4()
        with Session(self.owner) as s:
            current = s.get(db.ConnectorVersion, prod.id)
            target = s.get(db.ConnectorVersion, row.id)
            assert current is not None
            assert target is not None
            current.status = ConnectorVersionStatus.RETIRED
            s.flush()
            target.status = ConnectorVersionStatus.IN_PROD
            s.flush()
            s.add(
                db.ConnectorActivation(
                    id=activation_id,
                    connector_id=row.connector_id,
                    version_id=row.id,
                    from_version_id=prod.id,
                    kind=ConnectorActivationKind.ROLLBACK,
                    activated_by=PROMOTER,
                    activated_at=self._now(s),
                )
            )
            s.add(
                db.OutboxEvent(
                    event_type=AUDIT_ROLLED_BACK,
                    aggregate_type="connector_version",
                    aggregate_id=f"{prod.connector_id}:{prod.version}",
                    actor_id=PROMOTER,
                    payload={
                        "connectorId": prod.connector_id,
                        "version": prod.version,
                        "compiledSha256": prod.compiled_sha256,
                        "activationId": str(activation_id),
                        "fromVersion": prod.version,
                        "toVersion": target.version,
                        "toCompiledSha256": target.compiled_sha256,
                    },
                )
            )
            if not pending:
                self._chain(s)
            s.commit()
        return activation_id

    def switch_without_record(
        self, row: db.ConnectorVersion, prod: db.ConnectorVersion
    ) -> uuid.UUID:
        """A bare ``rollback`` activation to ``row``, written as ``app_rw`` could, with no
        audit record of its own (an earlier switch of ``row`` has one); the statuses as the
        state machine allows (``in_prod`` to ``retired``, ``retired`` to ``in_prod``)."""
        activation_id = uuid.uuid4()
        with Session(self.owner) as s:
            current = s.get(db.ConnectorVersion, prod.id)
            target = s.get(db.ConnectorVersion, row.id)
            assert current is not None
            assert target is not None
            current.status = ConnectorVersionStatus.RETIRED
            s.flush()
            target.status = ConnectorVersionStatus.IN_PROD
            s.flush()
            s.add(
                db.ConnectorActivation(
                    id=activation_id,
                    connector_id=row.connector_id,
                    version_id=row.id,
                    from_version_id=prod.id,
                    kind=ConnectorActivationKind.ROLLBACK,
                    activated_by=PROMOTER,
                    activated_at=self._now(s),
                )
            )
            s.commit()
        return activation_id

    def pending_record(self, event_type: str, row: db.ConnectorVersion) -> None:
        """The audit record of the newest switch of ``row``, in the outbox, not chained."""
        with Session(self.owner) as s:
            activation_id = s.execute(
                select(db.ConnectorActivation.id)
                .where(db.ConnectorActivation.version_id == row.id)
                .order_by(db.ConnectorActivation.activated_at.desc())
                .limit(1)
            ).scalar_one()
            s.add(
                db.OutboxEvent(
                    event_type=event_type,
                    aggregate_type="connector_version",
                    aggregate_id=f"{row.connector_id}:{row.version}",
                    actor_id="knots",
                    payload={
                        "connectorId": row.connector_id,
                        "compiledSha256": row.compiled_sha256,
                        "activationId": str(activation_id),
                    },
                )
            )
            s.commit()

    def chain(self) -> None:
        """The audit writer's next round."""
        with Session(self.owner) as s:
            self._chain(s)
            s.commit()

    def stop(self, connector_id: str, version: db.ConnectorVersion) -> uuid.UUID:
        stop_id = uuid.uuid4()
        with Session(self.owner) as s:
            s.add(
                db.ConnectorActivation(
                    id=stop_id,
                    connector_id=connector_id,
                    version_id=version.id,
                    kind=ConnectorActivationKind.STOP,
                    activated_by="soclead1",
                    activated_at=self._now(s),
                    reason="Suspicious traffic to the product (test)",
                )
            )
            s.commit()
        return stop_id

    def resume(self, connector_id: str, version: db.ConnectorVersion, stop_id: uuid.UUID) -> None:
        with Session(self.owner) as s:
            s.add(
                db.ConnectorActivation(
                    id=uuid.uuid4(),
                    connector_id=connector_id,
                    version_id=version.id,
                    kind=ConnectorActivationKind.RESUME,
                    ends_activation_id=stop_id,
                    activated_by="admin2",
                    activated_at=self._now(s),
                    reason="Traffic explained (test)",
                )
            )
            s.commit()

    def tamper(self, row: db.ConnectorVersion) -> None:
        """SQL as the owner: change the stored compiled value behind the triggers."""
        with self.owner.begin() as conn:
            conn.execute(text("ALTER TABLE connector_versions DISABLE TRIGGER USER"))
            conn.execute(
                text(
                    "UPDATE connector_versions SET compiled = jsonb_set(compiled, '{product}', "
                    "'\"Tampered\"') WHERE id = :id"
                ),
                {"id": row.id},
            )
            conn.execute(text("ALTER TABLE connector_versions ENABLE TRIGGER USER"))

    def get(self, row_id: uuid.UUID) -> db.ConnectorVersion:
        with Session(self.owner, expire_on_commit=False) as s:
            found = s.get(db.ConnectorVersion, row_id)
            assert found is not None
            return found

    def loads(self) -> list[db.ConnectorLoad]:
        with Session(self.owner, expire_on_commit=False) as s:
            return list(s.execute(select(db.ConnectorLoad)).scalars())

    def test_runs(self) -> list[db.ConnectorTestRun]:
        with Session(self.owner, expire_on_commit=False) as s:
            return list(s.execute(select(db.ConnectorTestRun)).scalars())

    def shadow_runs(self) -> list[db.ConnectorShadowRun]:
        with Session(self.owner, expire_on_commit=False) as s:
            return list(
                s.execute(
                    select(db.ConnectorShadowRun).order_by(db.ConnectorShadowRun.started_at)
                ).scalars()
            )

    def events(self, event_type: str) -> list[db.OutboxEvent]:
        with Session(self.owner, expire_on_commit=False) as s:
            return list(
                s.execute(select(db.OutboxEvent).where(db.OutboxEvent.event_type == event_type))
                .scalars()
                .all()
            )


def reset(owner: Engine) -> None:
    with owner.begin() as conn:
        for table in TABLES:
            conn.execute(text(f"ALTER TABLE {table} DISABLE TRIGGER USER"))
        conn.execute(text(f"TRUNCATE {', '.join(TABLES)} CASCADE"))
        for table in TABLES:
            conn.execute(text(f"ALTER TABLE {table} ENABLE TRIGGER USER"))


def owner_engine(url: str) -> Engine:
    return sync_engine(url)


def utc() -> datetime:
    return datetime.now(UTC)
