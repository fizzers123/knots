"""CN-021: the API loads the active versions (definitions only, K4), verifies them in the
process, swaps them, refuses (and degrades) what does not verify, and reports what it
cannot call in ``/readyz``. FT-062: a promoted ``connectors`` version, polled from the
database by the configuration loader, moves the loaded broker to its instance."""

import dataclasses
import json
import os
import uuid
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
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

from vibesoar_api import health
from vibesoar_api.config_runtime.core.loader import ConfigLoader
from vibesoar_api.config_runtime.core.settings import ConfigRuntimeSettings
from vibesoar_api.connector_runtime import activation, instances
from vibesoar_api.connector_runtime.activation import ActivationSettings, ApiActivationRuntime
from vibesoar_audit.writer import append_all
from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import BrokerRefusedError, EgressPolicy
from vibesoar_connector_sdk.content import read_folder
from vibesoar_connector_sdk.kinds import action_kind
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS
from vibesoar_contracts.config import AUDIT_BASELINE_ACTIVATED as CONFIG_BASELINE_ACTIVATED
from vibesoar_contracts.config import AUDIT_PROMOTED_TO_PROD as CONFIG_PROMOTED_TO_PROD
from vibesoar_contracts.config import (
    ConfigActivationKind,
    ConfigDomainId,
    ConfigProcessKind,
    ConfigVersionOrigin,
    ConfigVersionStatus,
)
from vibesoar_contracts.connector_content import (
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_LOAD_REFUSED,
    AUDIT_LOADED,
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_ROLLED_BACK,
    ConnectorActivationKind,
    ConnectorLoadRefusal,
    ConnectorLoadStatus,
    ConnectorProcessKind,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_db import models as db
from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.config.connectors.compiled import CompiledConnectors, Endpoint
from vibesoar_policy.config.domains import spec_for

WORLD_URL = "http://mock-world"
EGRESS = EgressPolicy(["mock-world"])
IDS = ("defender-endpoint",)
JUSTIFICATION = "Isolate in two steps, looked up first (API test)"
TABLES = (
    "config_loads",
    "access_test_runs",
    "config_activations",
    "config_versions",
    "connector_loads",
    "connector_activations",
    "connector_test_runs",
    "connector_versions",
    "outbox",
    "audit_log",
)


@pytest.fixture(scope="module")
def database_url() -> Iterator[str]:
    server = os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )
    name = f"vibesoar_test_cn021a_{token_hex(4)}"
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


@pytest.fixture(scope="module")
def owner(database_url: str) -> Iterator[Engine]:
    engine = sync_engine(database_url)
    yield engine
    engine.dispose()


class Product(httpx.AsyncBaseTransport):
    """Defender for Endpoint's health answer; counts what reached the product."""

    def __init__(self) -> None:
        self.requests: list[str] = []
        self.hosts: list[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request.url.path)
        self.hosts.append(request.url.host)
        if request.url.path.endswith("/health"):
            return httpx.Response(200, json={"state": "ok", "message": "fine"})
        return httpx.Response(503)


class World:
    def __init__(self, owner: Engine, database_url: str) -> None:
        self.owner = owner
        self.database_url = database_url
        self.engines: list[AsyncEngine] = []

    def sessions(self) -> Callable[[], AbstractAsyncContextManager[AsyncSession]]:
        engine = create_async_engine(sqlalchemy_url(self.database_url), poolclass=NullPool)
        self.engines.append(engine)

        @asynccontextmanager
        async def open_session() -> AsyncIterator[AsyncSession]:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await session.execute(text("SET ROLE app_rw"))
                yield session

        return open_session

    def runtime(
        self, secrets_file: Path, product: Product, egress: EgressPolicy = EGRESS
    ) -> ApiActivationRuntime:
        return ApiActivationRuntime(
            sessions=self.sessions(),
            secrets=DevFileSecretsProvider(secrets_file),
            base_url=WORLD_URL,
            egress=egress,
            transport=product,
            settings=ActivationSettings(poll_seconds=0.2, record_grace_seconds=0),
            connector_ids=IDS,
            instance="api:test:1",
        )

    def _version(
        self,
        connector_id: str,
        number: int,
        files: Mapping[str, bytes],
        *,
        baseline: bool,
        chain: bool = True,
    ) -> db.ConnectorVersion:
        compilation = read_folder(connector_id, files).compile()
        folder = read_folder(connector_id, files)
        with Session(self.owner, expire_on_commit=False) as s:
            now = s.execute(text("SELECT now()")).scalar_one()
            row = db.ConnectorVersion(
                id=uuid.uuid4(),
                connector_id=connector_id,
                version=number,
                origin=ConnectorVersionOrigin.BASELINE
                if baseline
                else ConnectorVersionOrigin.COMMIT,
                commit_sha=None if baseline else uuid.uuid4().hex + "0" * 8,
                content_sha256=folder.content_sha256,
                compiled=json.loads(compilation.canonical_json),
                compiled_sha256=compilation.sha256,
                script_hashes=[],
                schema_version=1,
                reads_changed=False,
                actions_changed=False,
                owner_approval_required=False,
                status=ConnectorVersionStatus.IN_PROD
                if baseline
                else ConnectorVersionStatus.VALIDATED,
                author_id="knots" if baseline else "admin1",
                contributor_ids=[],
                committed_at=now,
                synced_at=now,
            )
            s.add(row)
            s.flush()
            if baseline:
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
                self._record(s, AUDIT_BASELINE_ACTIVATED, row, activation_id, chain=chain)
            s.commit()
        return row

    def _record(
        self,
        s: Session,
        event_type: str,
        row: db.ConnectorVersion,
        activation_id: uuid.UUID,
        *,
        chain: bool = True,
    ) -> None:
        s.add(
            db.OutboxEvent(
                event_type=event_type,
                aggregate_type="connector_version",
                aggregate_id=f"{row.connector_id}:{row.version}",
                actor_id="knots",
                payload={
                    "compiledSha256": row.compiled_sha256,
                    "activationId": str(activation_id),
                },
            )
        )
        s.flush()
        if chain:
            append_all(s, role=None)

    def baseline(
        self, connector_id: str, files: Mapping[str, bytes], *, chain: bool = True
    ) -> db.ConnectorVersion:
        return self._version(connector_id, 1, files, baseline=True, chain=chain)

    def chain(self) -> None:
        """The audit writer's next round."""
        with Session(self.owner) as s:
            append_all(s, role=None)
            s.commit()

    def promoted(
        self,
        prod: db.ConnectorVersion,
        files: Mapping[str, bytes],
        *,
        replay_passed: bool,
        tamper: bool = False,
    ) -> db.ConnectorVersion:
        row = self._version(prod.connector_id, prod.version + 1, files, baseline=False)
        with Session(self.owner) as s:
            now = s.execute(text("SELECT now()")).scalar_one()
            target = s.get(db.ConnectorVersion, row.id)
            current = s.get(db.ConnectorVersion, prod.id)
            assert target is not None
            assert current is not None
            target.status = ConnectorVersionStatus.IN_TEST
            target.deployed_by = "admin1"
            target.deployed_at = now
            target.justification = JUSTIFICATION
            s.flush()
            if replay_passed:
                s.add(
                    db.ConnectorTestRun(
                        id=uuid.uuid4(),
                        version_id=row.id,
                        environment="TEST",
                        status="passed",
                        compiled_sha256=row.compiled_sha256 or "",
                        requested_by="admin1",
                        tests_total=1,
                        tests_passed=1,
                        started_at=now,
                        finished_at=now,
                    )
                )
            current.status = ConnectorVersionStatus.RETIRED
            s.flush()
            target.status = ConnectorVersionStatus.IN_PROD
            target.promoted_by = "admin2"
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
                    activated_by="admin2",
                    activated_at=now,
                )
            )
            self._record(s, AUDIT_PROMOTED_TO_PROD, row, activation_id)
            s.commit()
        if tamper:
            with self.owner.begin() as conn:
                conn.execute(text("ALTER TABLE connector_versions DISABLE TRIGGER USER"))
                conn.execute(
                    text(
                        "UPDATE connector_versions SET compiled = jsonb_set(compiled, "
                        "'{product}', '\"Tampered\"') WHERE id = :id"
                    ),
                    {"id": row.id},
                )
                conn.execute(text("ALTER TABLE connector_versions ENABLE TRIGGER USER"))
        return row

    def rolled_back(self, row: db.ConnectorVersion, prod: db.ConnectorVersion) -> None:
        """``prod`` back to ``row`` as the API's rollback writes it: the record is on the
        version it leaves, with the restored version's hash as ``toCompiledSha256``."""
        with Session(self.owner) as s:
            now = s.execute(text("SELECT now()")).scalar_one()
            current = s.get(db.ConnectorVersion, prod.id)
            target = s.get(db.ConnectorVersion, row.id)
            assert current is not None
            assert target is not None
            current.status = ConnectorVersionStatus.RETIRED
            s.flush()
            target.status = ConnectorVersionStatus.IN_PROD
            s.flush()
            activation_id = uuid.uuid4()
            s.add(
                db.ConnectorActivation(
                    id=activation_id,
                    connector_id=row.connector_id,
                    version_id=row.id,
                    from_version_id=prod.id,
                    kind=ConnectorActivationKind.ROLLBACK,
                    activated_by="admin1",
                    activated_at=now,
                )
            )
            s.add(
                db.OutboxEvent(
                    event_type=AUDIT_ROLLED_BACK,
                    aggregate_type="connector_version",
                    aggregate_id=f"{prod.connector_id}:{prod.version}",
                    actor_id="admin1",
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
            s.flush()
            append_all(s, role=None)
            s.commit()

    def status(self, row: db.ConnectorVersion) -> ConnectorVersionStatus:
        with Session(self.owner) as s:
            found = s.get(db.ConnectorVersion, row.id)
            assert found is not None
            return found.status

    def loads(self) -> list[db.ConnectorLoad]:
        with Session(self.owner, expire_on_commit=False) as s:
            return list(s.execute(select(db.ConnectorLoad)).scalars())

    def events(self, event_type: str) -> list[db.OutboxEvent]:
        with Session(self.owner, expire_on_commit=False) as s:
            return list(
                s.execute(select(db.OutboxEvent).where(db.OutboxEvent.event_type == event_type))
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
    found = World(owner, database_url)
    yield found
    for engine in found.engines:
        await engine.dispose()


@pytest.fixture(autouse=True)
def no_process_runtime() -> Iterator[None]:
    activation.install(None)
    yield
    activation.install(None)


def files_of(root: Path, connector_id: str) -> dict[str, bytes]:
    folder = root / connector_id
    return {
        p.relative_to(folder).as_posix(): p.read_bytes()
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }


def isolate_params() -> object:
    return action_kind("endpoint.isolate").params_model.model_validate(
        EXAMPLE_ACTION_PARAMS["endpoint.isolate"]
    )


async def test_the_api_loads_the_baseline_and_reports_ready(
    world: World, secrets_file: Path, baseline_dir: Path
) -> None:
    world.baseline("defender-endpoint", files_of(baseline_dir, "defender-endpoint"))
    product = Product()
    runtime = world.runtime(secrets_file, product)
    activation.install(runtime)
    try:
        endpoint = runtime.connector("defender-endpoint")
        description = await endpoint.describe()
        assert "endpoint.isolate" in {s.id for s in description.actions}
        assert (await endpoint.health()).state.value == "ok"
        assert runtime.version_of("defender-endpoint") is not None
        assert health.connector_checks() == {"connectors": "ok"}
    finally:
        await runtime.aclose()
    [load] = world.loads()
    assert (load.status, load.process_kind) == (
        ConnectorLoadStatus.LOADED,
        ConnectorProcessKind.API,
    )
    assert len(world.events(AUDIT_LOADED)) == 1


async def test_a_record_still_in_the_outbox_waits_and_degrades_nothing(
    world: World, secrets_file: Path, baseline_dir: Path
) -> None:
    """CN-040 (the start-up race of the demo reset): the record of the baseline activation
    is older than the grace but not chained yet; the API waits, refuses nothing."""
    row = world.baseline(
        "defender-endpoint", files_of(baseline_dir, "defender-endpoint"), chain=False
    )
    runtime = world.runtime(secrets_file, Product())
    try:
        await runtime.poll()
        assert runtime.version_of("defender-endpoint") is None
        assert world.events(AUDIT_LOAD_REFUSED) == []
        assert world.status(row) is ConnectorVersionStatus.IN_PROD
        world.chain()
        await runtime.poll()
        assert runtime.version_of("defender-endpoint") is not None
    finally:
        await runtime.aclose()
    assert world.events(AUDIT_LOAD_REFUSED) == []


async def test_a_rollback_loads_the_version_it_restores(
    world: World, secrets_file: Path, baseline_dir: Path, scripted_dir: Path
) -> None:
    """LY-040 (found by the e2e run): the rollback's own record is on the version it leaves;
    the API loads the restored version by ``toCompiledSha256`` instead of refusing it."""
    v1 = world.baseline("defender-endpoint", files_of(baseline_dir, "defender-endpoint"))
    runtime = world.runtime(secrets_file, Product())
    try:
        await runtime.ensure_started()
        v2 = world.promoted(v1, files_of(scripted_dir, "defender-endpoint"), replay_passed=True)
        await runtime.poll()
        assert runtime.loaded_versions() == {"defender-endpoint": 2}
        world.rolled_back(v1, v2)
        await runtime.poll()
        assert runtime.loaded_versions() == {"defender-endpoint": 1}
    finally:
        await runtime.aclose()
    assert world.events(AUDIT_LOAD_REFUSED) == []


async def test_a_version_without_a_passed_replay_is_refused_and_degraded(
    world: World, secrets_file: Path, baseline_dir: Path, scripted_dir: Path
) -> None:
    v1 = world.baseline("defender-endpoint", files_of(baseline_dir, "defender-endpoint"))
    runtime = world.runtime(secrets_file, Product())
    try:
        await runtime.ensure_started()
        v2 = world.promoted(v1, files_of(scripted_dir, "defender-endpoint"), replay_passed=False)
        await runtime.poll()
        assert runtime.loaded_versions() == {"defender-endpoint": 1}
    finally:
        await runtime.aclose()
    assert world.status(v2) is ConnectorVersionStatus.DEGRADED
    refused = [r for r in world.loads() if r.version_id == v2.id]
    assert [r.refusal for r in refused] == [ConnectorLoadRefusal.REPLAY_FAILED]
    [event] = world.events(AUDIT_LOAD_REFUSED)
    assert event.payload["justification"] == JUSTIFICATION


async def test_a_script_version_loads_but_the_api_never_runs_its_script(
    world: World, secrets_file: Path, baseline_dir: Path, scripted_dir: Path
) -> None:
    v1 = world.baseline("defender-endpoint", files_of(baseline_dir, "defender-endpoint"))
    product = Product()
    runtime = world.runtime(secrets_file, product)
    try:
        await runtime.ensure_started()
        world.promoted(v1, files_of(scripted_dir, "defender-endpoint"), replay_passed=True)
        await runtime.poll()
        assert runtime.loaded_versions() == {"defender-endpoint": 2}
        endpoint = runtime.connector("defender-endpoint")
        params = isolate_params()
        assert isinstance(params, action_kind("endpoint.isolate").params_model)
        with pytest.raises(BrokerRefusedError, match="definition_unsupported"):
            await endpoint.execute(
                "endpoint.isolate", params, dry_run=True, idempotency_key="cn021-api-1"
            )
    finally:
        await runtime.aclose()
    assert not [p for p in product.requests if "/actions/" in p]


async def test_a_tampered_value_is_refused_and_the_api_reports_it_unavailable(
    world: World, secrets_file: Path, baseline_dir: Path
) -> None:
    """The runtime is initialised, but nothing is loadable: no actions."""
    files = files_of(baseline_dir, "defender-endpoint")
    v1 = world.baseline("defender-endpoint", files)
    edited = dict(files)
    edited["connector.yaml"] = files["connector.yaml"] + b"# reviewed again (test)\n"
    v2 = world.promoted(v1, edited, replay_passed=True, tamper=True)
    runtime = world.runtime(secrets_file, Product())
    activation.install(runtime)
    try:
        endpoint = runtime.connector("defender-endpoint")
        description = await endpoint.describe()
        assert description.actions == []
        assert health.connector_checks() == {
            "connectors": "connector_unavailable:defender-endpoint"
        }
    finally:
        await runtime.aclose()
    assert world.status(v2) is ConnectorVersionStatus.DEGRADED
    [load] = world.loads()
    assert load.refusal is ConnectorLoadRefusal.HASH_MISMATCH


def test_readyz_names_no_connectors_without_a_content_runtime() -> None:
    assert health.connector_checks() == {}


CONNECTORS = spec_for(ConfigDomainId.CONNECTORS)
SUITES = Path(__file__).resolve().parents[4] / "config" / "connectors" / "tests"
NEW_URL = "https://edr.bank.example"
ON_WORLD = b"instance: defender-endpoint\n    endpoint: deployment:mock-world\n"
ON_BANK = b"instance: defender-endpoint\n    endpoint: edr.bank.example\n"


class Suites:
    """The content repository at version 2's commit: the shipped suite, with Defender for
    Endpoint's case on its new endpoint (what the bank commits with the change)."""

    def documents(self, commit: str, folder: str) -> dict[str, bytes]:
        assert folder == "config/connectors/tests"
        files = {p.stem: p.read_bytes() for p in sorted(SUITES.glob("*.yaml"))}
        assert ON_WORLD in files["instances"]
        files["instances"] = files["instances"].replace(ON_WORLD, ON_BANK)
        return files


def connectors_version(
    world: World, compiled: CompiledConnectors, number: int, *, baseline: bool
) -> None:
    """A ``connectors`` version as the life cycle writes it: the baseline activated by KNOTS,
    or a commit deployed to TEST by ``admin1`` and promoted by ``admin2``; with the
    activation's audit record, chained."""
    with Session(world.owner, expire_on_commit=False) as s:
        now = s.execute(text("SELECT now()")).scalar_one()
        row = db.ConfigVersion(
            id=uuid.uuid4(),
            domain=ConfigDomainId.CONNECTORS,
            version=number,
            origin=ConfigVersionOrigin.BASELINE if baseline else ConfigVersionOrigin.COMMIT,
            commit_sha=None if baseline else token_hex(20),
            content_sha256="c" * 64,
            compiled=json.loads(compiled.to_json()),
            compiled_sha256=compiled.sha256(),
            schema_version=1,
            status=ConfigVersionStatus.IN_PROD if baseline else ConfigVersionStatus.VALIDATED,
            author_id="vibesoar" if baseline else "admin1",
            committed_at=now,
            synced_at=now,
        )
        s.add(row)
        s.commit()
        previous = None
        if not baseline:
            previous = s.execute(
                select(db.ConfigVersion.id).where(
                    db.ConfigVersion.domain == ConfigDomainId.CONNECTORS,
                    db.ConfigVersion.status == ConfigVersionStatus.IN_PROD,
                )
            ).scalar_one()
            s.execute(
                text(
                    "UPDATE config_versions SET status = 'in_test', deployed_by = 'admin1', "
                    "deployed_at = now(), justification = :why WHERE id = :id"
                ),
                {"id": row.id, "why": JUSTIFICATION},
            )
            s.execute(
                text("UPDATE config_versions SET status = 'retired' WHERE id = :id"),
                {"id": previous},
            )
            s.execute(
                text(
                    "UPDATE config_versions SET status = 'in_prod', promoted_by = 'admin2', "
                    "promoted_at = now(), restore_previous = 'allowed' WHERE id = :id"
                ),
                {"id": row.id},
            )
        activation_id = uuid.uuid4()
        s.add(
            db.ConfigActivation(
                id=activation_id,
                domain=ConfigDomainId.CONNECTORS,
                version_id=row.id,
                from_version_id=previous,
                kind=ConfigActivationKind.BASELINE if baseline else ConfigActivationKind.PROMOTE,
                activated_by="vibesoar" if baseline else "admin2",
            )
        )
        s.flush()
        s.add(
            db.OutboxEvent(
                event_type=CONFIG_BASELINE_ACTIVATED if baseline else CONFIG_PROMOTED_TO_PROD,
                aggregate_type="config_version",
                aggregate_id=str(row.id),
                actor_id="vibesoar" if baseline else "admin2",
                payload={
                    "domain": ConfigDomainId.CONNECTORS.value,
                    "version": number,
                    "activationId": str(activation_id),
                    "compiledSha256": compiled.sha256(),
                },
            )
        )
        s.flush()
        append_all(s, role=None)
        s.commit()


async def test_a_promoted_connectors_version_moves_the_loaded_broker(
    world: World, secrets_file: Path, baseline_dir: Path
) -> None:
    """The acceptance of FT-062 against a database: the configuration loader polls version 2
    (a new base URL for Defender for Endpoint), the activation runtime's next poll loads
    the same definition again on it, and the product is reached there. Before the
    configuration is polled nothing moves; once the instance in force is the loaded one, a
    poll is a heartbeat."""
    v1 = CONNECTORS.baseline()
    assert isinstance(v1, CompiledConnectors)
    old = v1.instances["defender-endpoint"]
    v2 = dataclasses.replace(
        v1,
        instances={
            **v1.instances,
            "defender-endpoint": dataclasses.replace(old, endpoint=Endpoint(url=NEW_URL)),
        },
    )
    world.baseline("defender-endpoint", files_of(baseline_dir, "defender-endpoint"))
    connectors_version(world, v1, 1, baseline=True)
    loader = ConfigLoader(
        sessions=world.sessions(),
        kind=ConfigProcessKind.API,
        settings=ConfigRuntimeSettings(config_promotion_record_grace_seconds=0),
        content=Suites(),
        instance="api:test-ft062:1",
        spec=CONNECTORS,
        others=(),
    )
    instances.install(lambda: instances.loaded_connectors(loader.own_snapshot()))
    product = Product()
    runtime = world.runtime(secrets_file, product, EgressPolicy(["mock-world", "edr.bank.example"]))
    try:
        await loader.start()
        assert instances.process_connectors() == v1
        endpoint = runtime.connector("defender-endpoint")
        assert (await endpoint.health()).state.value == "ok"
        assert product.hosts == ["mock-world"]

        connectors_version(world, v2, 2, baseline=False)
        await runtime.poll()
        assert len(world.events(AUDIT_LOADED)) == 1
        await loader.poll()
        assert instances.process_connectors() == v2, "version 2 verified and loaded"
        await runtime.poll()
        assert runtime.loaded_versions() == {"defender-endpoint": 1}, "the same definition"
        assert (await endpoint.health()).state.value == "ok"
        assert product.hosts[-1] == "edr.bank.example"
        await runtime.poll()
    finally:
        await runtime.aclose()
        instances.install(None)
    loaded = world.events(AUDIT_LOADED)
    assert len(loaded) == 2, "loaded again, verified, on the new instance"
    assert [e.payload["fromVersion"] for e in loaded] == [None, 1]
    assert world.events(AUDIT_LOAD_REFUSED) == []
    assert {load.status for load in world.loads()} == {ConnectorLoadStatus.LOADED}
