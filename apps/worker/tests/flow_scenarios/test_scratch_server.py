"""The scenario server after the security review (LR-8): no default, never the PROD
database server, a login role per run, and a sweep of what a killed worker left."""

import json
import os
import secrets
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from pydantic import SecretStr
from sqlalchemy.engine import make_url

from vibesoar_contracts.content_tests import ScenarioRunStatus
from vibesoar_worker.flows import scenarios
from vibesoar_worker.flows.runner import RepositorySettings
from vibesoar_worker.flows.scenarios import (
    ScenarioRunError,
    ScenarioSettings,
    resolve_server,
    same_server,
    scratch_database,
    scratch_name,
    sweep_scratch,
)

from .conftest import Repo, Sessions, _server_url, register
from .test_scenario_runs import XDR, running

PROD = "postgresql://vibesoar_app:pw@db.bank.example:5432/vibesoar"


@pytest.mark.parametrize(
    ("server", "same"),
    [
        ("postgresql://other@db.bank.example:5432/postgres", True),
        ("postgresql+psycopg://other@DB.bank.example/postgres", True),
        ("postgresql://other@scratch.bank.example:5432/postgres?host=db.bank.example", True),
        ("postgresql://other@db.bank.example:5433/postgres", False),
        ("postgresql://other@scratch.bank.example:5432/postgres", False),
    ],
)
def test_a_server_at_the_prod_host_and_port_is_the_prod_server(server: str, same: bool) -> None:
    assert same_server(server, PROD) is same


def test_loopback_names_are_one_host() -> None:
    assert same_server("postgresql://a@localhost:5432/x", "postgresql://b@127.0.0.1:5432/vibesoar")
    assert not same_server("postgresql://a@localhost:55432/x", "postgresql://b@127.0.0.1/v")


async def test_there_is_no_default_scenario_server(monkeypatch: pytest.MonkeyPatch) -> None:
    """Before LR-8 the scratch databases went to ``VIBESOAR_DATABASE_URL``, the PROD
    server, with the worker's login."""
    monkeypatch.delenv("VIBESOAR_SCENARIOS_SERVER_URL", raising=False)
    with pytest.raises(ScenarioRunError) as refused:
        await resolve_server(ScenarioSettings())
    assert refused.value.summary == "ScratchUnavailable: NoScenarioServer"


async def test_the_prod_database_server_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only local development may share the one local server, and only when it says so."""
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", PROD)
    for server in (
        "postgresql://vibesoar_scenarios@db.bank.example:5432/postgres",
        "postgresql://x@elsewhere.example/postgres?host=db.bank.example&port=5432",
    ):
        with pytest.raises(ScenarioRunError) as refused:
            await resolve_server(ScenarioSettings(server_url=SecretStr(server)))
        assert refused.value.summary == "ScratchUnavailable: ProdServer"
    local = "postgresql://vibesoar@127.0.0.1:5432/postgres"
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", "postgresql://vibesoar@localhost:5432/vibesoar")
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "production")
    shared = ScenarioSettings(server_url=SecretStr(local), local_shared_server=True)
    with pytest.raises(ScenarioRunError):
        await resolve_server(shared)
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "local")
    assert await resolve_server(shared) == local
    with pytest.raises(ScenarioRunError):
        await resolve_server(ScenarioSettings(server_url=SecretStr(local)))


async def test_execute_runs_without_a_server_ends_every_run_as_an_error(
    owner: Sessions, repo: Repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo.copy_flow(XDR)
    commit = repo.commit("Defender XDR flow")
    await register(owner, repo, XDR, commit, source_id=XDR)
    monkeypatch.delenv("VIBESOAR_SCENARIOS_SERVER_URL", raising=False)
    ids = [await running(owner, 1, commit, f"s-{i}", "0" * 64) for i in (1, 2)]
    results = await scenarios.execute_runs(
        owner, RepositorySettings(repository=repo.path), ids, settings=ScenarioSettings()
    )
    assert [(r.status, r.error_summary) for r in results] == [
        (ScenarioRunStatus.ERROR, "ScratchUnavailable: NoScenarioServer")
    ] * 2


async def test_the_password_comes_from_the_secrets_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In compose the URL carries no password; the worker resolves the generated one
    (``vs`` dev secrets, ``scenario-db/password``) through the secrets provider. A second
    run keeps the passwords as they are."""
    assert scenarios.cli(["db-secrets", "--dir", str(tmp_path / "scenario-db")]) == 0
    folder = tmp_path / "scenario-db"
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    for name in ("secrets.json", "password", "superuser-password"):
        assert stat.S_IMODE((folder / name).stat().st_mode) == 0o600
    values = json.loads((folder / "secrets.json").read_text())
    assert values["scenario-db/password"] == (folder / "password").read_text()
    assert values["scenario-db/password"] != values["scenario-db/superuser-password"]
    assert scenarios.cli(["db-secrets", "--dir", str(folder)]) == 0
    assert json.loads((folder / "secrets.json").read_text()) == values
    resolved = await resolve_server(
        ScenarioSettings(
            server_url=SecretStr("postgresql://vibesoar_scenarios@scenario-db:5432/postgres"),
            password_ref="scenario-db/password",  # noqa: S106 - a reference name
            secrets_file=folder / "secrets.json",
        )
    )
    assert make_url(resolved).password == values["scenario-db/password"]
    with pytest.raises(ScenarioRunError) as missing:
        await resolve_server(
            ScenarioSettings(
                server_url=SecretStr("postgresql://x@scenario-db/postgres"),
                password_ref="scenario-db/nothing",  # noqa: S106 - a reference name
                secrets_file=folder / "secrets.json",
            )
        )
    assert missing.value.summary == "ScratchUnavailable: NoScenarioPassword"


def _role(url: str) -> tuple[str, bool, bool, bool]:
    with psycopg.connect(url) as conn:
        row = conn.execute(
            "SELECT current_user, r.rolsuper, r.rolcreatedb,"
            " pg_has_role(current_user, 'app_rw', 'MEMBER')"
            " FROM pg_roles r WHERE r.rolname = current_user"
        ).fetchone()
    assert row is not None
    return str(row[0]), bool(row[1]), bool(row[2]), bool(row[3])


def _exists(server: str, name: str) -> tuple[bool, bool]:
    with psycopg.connect(server, autocommit=True) as admin:
        database = admin.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,))
        found_db = database.fetchone() is not None
        role = admin.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (name,))
        return found_db, role.fetchone() is not None


async def test_each_run_has_a_login_role_of_its_own() -> None:
    """The child gets a role of its own (``app_rw`` like the worker, no ``CREATEDB``,
    no superuser) that reaches its own database only; both are dropped afterwards."""
    server = _server_url()
    config = ScenarioSettings(database_prefix="vibesoar_scenario_t_")
    async with scratch_database(server, config) as one, scratch_database(server, config) as two:
        name = make_url(one).database
        assert name is not None
        assert make_url(one).username == name
        assert _role(one) == (name, False, False, True)
        other = make_url(one).set(database=make_url(two).database)
        with pytest.raises(psycopg.OperationalError):
            psycopg.connect(other.render_as_string(hide_password=False)).close()
    assert _exists(server, name) == (False, False)


async def test_the_sweep_drops_stale_scratch_databases_only() -> None:
    """The test uses a prefix of its own run: two test runs on one server (merge checks
    while agents run theirs) would otherwise sweep each other's databases (GAPS run)."""
    server = _server_url()
    prefix = f"vibesoar_sweep_t_{secrets.token_hex(4)}_"
    config = ScenarioSettings(database_prefix=prefix, max_age_minutes=60)
    now = datetime.now(UTC)
    stale = scratch_name(prefix, now - timedelta(hours=2))
    fresh = scratch_name(prefix, now - timedelta(minutes=5))
    legacy = f"{prefix}{os.urandom(6).hex()}"
    with psycopg.connect(server, autocommit=True) as admin:
        for name in (stale, fresh, legacy):
            admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        admin.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(stale)))
    try:
        dropped = await sweep_scratch(now, config, server=server)
        assert sorted(dropped) == sorted([stale, legacy])
        assert _exists(server, stale) == (False, False)
        assert _exists(server, legacy) == (False, False)
        assert _exists(server, fresh) == (True, False)
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            for name in (stale, fresh, legacy):
                admin.execute(
                    sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
                )
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(stale)))
