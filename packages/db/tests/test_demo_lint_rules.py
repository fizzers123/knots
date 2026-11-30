"""The demo scripts' promotions read the bank's lint rules (AN-098).

Since AN-071 every content promotion gate lints with the ``lint`` version in PROD, which
the API binds per request. ``scripts/demo_capabilities.py`` and
``scripts/demo_connectors.py`` call the gates in their own process. On a scratch database
seeded with ``vs-db seed demo`` (dropped afterwards):

- while no ``lint`` version is in PROD, nothing is bound: the gate of a live flow notebook
  (``ueba/decide-sample-score``) and of the optional connector ``taxii-cti`` refuses
  ``lint_config_unavailable`` and only that, and each script names the step that brings
  the rules;
- once the step ``capabilities`` activated version 1 of every configuration domain, each
  script loads ``lint`` v1 with the configuration runtime's loader (a ``config_loads`` row
  of its process) and the same notebook and connector version are promoted to PROD.

The worker's checks of ``taxii-cti`` run in process here, as its jobs would (the in-process
mock world, no network). The notebook's checks need the flow sandbox (Landlock).
"""

import importlib.util
import os
import secrets
import sys
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import psycopg
import pytest
from knots.sandbox import landlock_abi
from psycopg import sql
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_api.connector_content import activation as connector_activation
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.notebooks import baseline
from vibesoar_contracts.config import ConfigDomainId, ConfigLoadStatus
from vibesoar_contracts.connector_content import ConnectorRunStatus, ConnectorVersionStatus
from vibesoar_contracts.enums import Role
from vibesoar_contracts.notebooks import NotebookGateRefusal
from vibesoar_db import cli
from vibesoar_db import models as db
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings
from vibesoar_worker.connectors import replay, scenarios

ROOT = Path(__file__).resolve().parents[3]
NOTEBOOK = "ueba/decide-sample-score"
CONNECTOR = "taxii-cti"
LINT_REFUSED = "lint:lint_config_unavailable"


def _sandbox() -> bool:
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture
def demo_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_demolint_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        admin.execute(
            sql.SQL("COMMENT ON DATABASE {} IS 'knots-demo'").format(sql.Identifier(name))
        )
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("VIBESOAR_DATABASE_URL", url)
            cli.main(["seed", "demo"])
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _sync_engine_url(url: str) -> str:
    return make_url(url).set(drivername="postgresql+psycopg").render_as_string(hide_password=False)


def _connector_rows(url: str, connector_id: str = CONNECTOR) -> list[db.ConnectorVersion]:
    engine = create_engine(_sync_engine_url(url))
    try:
        with Session(engine) as session:
            return list(
                session.scalars(
                    select(db.ConnectorVersion)
                    .where(db.ConnectorVersion.connector_id == connector_id)
                    .order_by(db.ConnectorVersion.version)
                )
            )
    finally:
        engine.dispose()


def _running(
    url: str,
    connector_id: str,
    table: type[db.ConnectorTestRun] | type[db.ConnectorScenarioRun],
) -> list[uuid.UUID]:
    [row] = _connector_rows(url, connector_id)
    engine = create_engine(_sync_engine_url(url))
    try:
        with Session(engine) as session:
            return list(
                session.scalars(
                    select(table.id).where(
                        table.version_id == row.id, table.status == ConnectorRunStatus.RUNNING
                    )
                )
            )
    finally:
        engine.dispose()


def _lint_loads(url: str) -> dict[str, ConfigLoadStatus]:
    engine = create_engine(_sync_engine_url(url))
    try:
        with Session(engine) as session:
            rows = session.scalars(
                select(db.ConfigLoad).where(db.ConfigLoad.domain == ConfigDomainId.LINT)
            )
            return {r.process_instance.rsplit(":", 1)[0]: r.status for r in rows}
    finally:
        engine.dispose()


async def _connectors_in_test(
    connectors: ModuleType,
    sessions: async_sessionmaker[AsyncSession],
    system: async_sessionmaker[AsyncSession],
    repo: Path,
    url: str,
) -> None:
    """``taxii-cti`` and ``taxii-cti-publish`` v1 synced and deployed by admin1, the worker's
    tests and checks run in process as its jobs would: the gate is left."""
    setup = connectors.Setup(
        sessions=sessions,
        flows=FlowApiSettings(repository=repo),
        settings=ConnectorContentSettings(),
        author=await connectors.principal_of(sessions, connectors.AUTHOR_ID, Role.PLATFORM_ADMIN),
    )
    await setup.sync()
    for connector_id in connectors.OPTIONAL_CTI:
        await replay.execute_test_runs(system, _running(url, connector_id, db.ConnectorTestRun))
        version = await setup.newest(connector_id)
        assert version is not None
        assert version.status is ConnectorVersionStatus.VALIDATED, (connector_id, version.status)
        await setup.deploy_first(version)
        runs = _running(url, connector_id, db.ConnectorScenarioRun)
        done = await scenarios.execute_scenario_runs(system, runs)
        assert done, f"{connector_id}: no check or scenario ran"
        assert all(o.status is ConnectorRunStatus.PASSED for o in done), (connector_id, done)


@pytest.mark.skipif(not _sandbox(), reason="the notebook checks need the sandbox")
async def test_the_scripts_gates_lint_with_the_prod_version_and_refuse_without_one(
    demo_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for name in ("KNOTS_CTI_TAXII_URL", "KNOTS_CTI_READ_COLLECTION", "KNOTS_CTI_INSTANCE_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("DEMO_CONTENT_PUSH", raising=False)
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", demo_url)
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "mock")
    monkeypatch.setenv("VIBESOAR_SCENARIOS_SERVER_URL", demo_url)
    monkeypatch.setenv("VIBESOAR_SCENARIOS_LOCAL_SHARED_SERVER", "true")
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "local")
    caps = _load("demo_capabilities")
    connectors = _load("demo_connectors")
    repo = tmp_path / "flows-repo"
    monkeypatch.setenv("VIBESOAR_FLOWS_REPOSITORY", str(repo))
    caps.build_repository(repo)
    caps.commit_content(repo, caps.folder_files(ROOT / "capabilities"))
    connectors.commit_optional(repo, connectors.optional_files(ROOT / "connectors"))
    settings = ConnectorContentSettings()

    setup, close = await caps._setup(demo_url, repo)
    try:
        async with setup.sessions() as session, session.begin():
            await baseline.ensure_baseline(session, datetime.now(UTC), setup.settings.baseline_dir)
        async with setup.sessions() as session, session.begin():
            await connector_activation.ensure_baseline(
                session, datetime.now(UTC), setup.content.baseline_dir
            )
        await setup.sync()
        await setup.unit_tests([NOTEBOOK])
        await _connectors_in_test(connectors, setup.sessions, setup.jobs.sessions, repo, demo_url)

        async with setup.bank_lint(caps.LINT_FROM_CONFIG) as unbound:
            refused = await setup.release_live(NOTEBOOK)
        assert unbound.loaded is None
        assert refused == "gate refused"
        assert f"{NOTEBOOK} v1: gate ['{LINT_REFUSED}']" in setup.problems, setup.problems
        assert (
            "lint: no lint version is in PROD; every promotion gate refuses "
            f"lint_config_unavailable; {caps.LINT_FROM_CONFIG}"
        ) in setup.problems
        with pytest.raises(connectors.SetupError, match=f"{CONNECTOR} v1: gate {LINT_REFUSED}$"):
            await connectors.run_optional(demo_url, repo, settings, 0.0)
        assert connectors.LINT_FROM_CONFIG in capsys.readouterr().err
        assert _lint_loads(demo_url) == {}

        setup.problems.clear()
        await setup.configuration(demo_url)
        async with setup.bank_lint(caps.LINT_FROM_THIS_STEP) as bound:
            promoted = await setup.release_live(NOTEBOOK)
        assert bound.loaded is not None
        assert bound.loaded.label == "lint:1"
        assert promoted == "PROD v1", setup.problems
        assert setup.problems == []
    finally:
        await close()

    assert await connectors.run_optional(demo_url, repo, settings, 0.0) == 0
    out = capsys.readouterr().out
    assert "The bank's lint rules: lint:1 in PROD, loaded and bound" in out
    assert f"{CONNECTOR} v1 promoted to PROD by admin2" in out
    assert "taxii-cti-publish v1 in TEST, waiting for the owner approval of sbrunner" in out
    assert _connector_rows(demo_url)[0].status is ConnectorVersionStatus.IN_PROD
    assert _lint_loads(demo_url) == {
        caps.LINT_PROCESS: ConfigLoadStatus.LOADED,
        connectors.LINT_PROCESS: ConfigLoadStatus.LOADED,
    }


def test_a_refusal_waiting_cannot_lift_ends_the_wait_at_once() -> None:
    """Gold on knots-test: the wait was spent on ``lint_config_unavailable``, so the later
    gates reported the worker's checks as missing (AN-098)."""
    caps = _load("demo_capabilities")
    assert caps.refused_for_good(NotebookGateRefusal.LINT_CONFIG_UNAVAILABLE)
    assert caps.refused_for_good(NotebookGateRefusal.LINT_CONFIG_UNAVAILABLE, ("_failed",))
    assert not caps.refused_for_good(NotebookGateRefusal.TEST_RUN_MISSING)
    assert not caps.refused_for_good(NotebookGateRefusal.SCENARIOS_MISSING)
    assert not caps.refused_for_good(None)
