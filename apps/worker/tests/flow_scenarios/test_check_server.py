"""The check commands' scenario server (AN-133): ``make flows-scenarios`` on a fresh
clone finds the server the way the README says, ``VIBESOAR_TEST_DATABASE_URL``, else the
scenario server, else ``.env``'s ``VIBESOAR_DATABASE_URL``, the last one only for local
development; the worker's own scenario runs keep no default (LR-8)."""

import os
from pathlib import Path

import psycopg
import pytest

from vibesoar_worker.flows import scenarios
from vibesoar_worker.flows.scenarios import (
    LOCAL_FALLBACK_LINE,
    NOT_LOCAL,
    CheckServer,
    ScenarioRunError,
    ScenarioSettings,
    check_server,
    loopback_only,
    resolve_server,
)

from .conftest import Repo
from .test_scenario_runs import XDR

LOCAL = "postgresql://vibesoar:local-dev-only@127.0.0.1:5432/vibesoar"
SCENARIO_SERVER = "postgresql://vibesoar_scenarios@scratch.bank.example:5432/postgres"
TEST_SERVER = "postgresql://vibesoar@ci-postgres.example:5432/vibesoar"
NO_SERVER = "ScratchUnavailable: NoScenarioServer"
LOOPBACK_ONLY = (
    "the .env fallback accepts loopback servers only; this test server is not one"
    " (CI's `postgres` service), so the resolution tests above prove the order there"
)


def fresh_clone(monkeypatch: pytest.MonkeyPatch, folder: Path, env_file: str = "") -> None:
    """No ``VIBESOAR_*`` variable in the environment and ``folder`` as the working
    directory, holding ``env_file`` as its ``.env``: ``env -i`` after ``cp .env.example
    .env``."""
    for name in [n for n in os.environ if n.startswith("VIBESOAR_")]:
        monkeypatch.delenv(name)
    (folder / ".env").write_text(env_file, encoding="utf-8")
    monkeypatch.chdir(folder)


async def test_a_fresh_clone_takes_the_loopback_database_of_its_env_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fresh_clone(monkeypatch, tmp_path, f"VIBESOAR_DATABASE_URL={LOCAL}\n")
    assert await check_server() == CheckServer(url=LOCAL, source="VIBESOAR_DATABASE_URL")


async def test_the_test_server_comes_first_then_the_scenario_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fresh_clone(
        monkeypatch,
        tmp_path,
        f"VIBESOAR_DATABASE_URL={LOCAL}\nVIBESOAR_SCENARIOS_SERVER_URL={SCENARIO_SERVER}\n",
    )
    assert await check_server() == CheckServer(
        url=SCENARIO_SERVER, source="VIBESOAR_SCENARIOS_SERVER_URL"
    )
    monkeypatch.setenv("VIBESOAR_TEST_DATABASE_URL", TEST_SERVER)
    assert await check_server() == CheckServer(url=TEST_SERVER, source="VIBESOAR_TEST_DATABASE_URL")


async def test_a_refused_scenario_server_never_falls_back_to_the_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scenario server at the database's host and port stays refused (LR-8)."""
    shared = "postgresql://vibesoar_scenarios@127.0.0.1:5432/postgres"
    fresh_clone(
        monkeypatch,
        tmp_path,
        f"VIBESOAR_DATABASE_URL={LOCAL}\nVIBESOAR_SCENARIOS_SERVER_URL={shared}\n",
    )
    with pytest.raises(ScenarioRunError) as refused:
        await check_server()
    assert refused.value.summary == "ScratchUnavailable: ProdServer"


@pytest.mark.parametrize(
    ("env_file", "summary"),
    [
        ("", NO_SERVER),
        ("VIBESOAR_DB_PASSWORD=local-dev-only\n", NO_SERVER),
        ("VIBESOAR_DATABASE_URL=postgresql://vibesoar@db.bank.example:5432/vibesoar\n", NOT_LOCAL),
        (
            "VIBESOAR_DATABASE_URL=postgresql://vibesoar@127.0.0.1:5432/vibesoar"
            "?host=db.bank.example\n",
            NOT_LOCAL,
        ),
        (f"VIBESOAR_DATABASE_URL={LOCAL}\nVIBESOAR_ENVIRONMENT=production\n", NOT_LOCAL),
        (
            f"VIBESOAR_DATABASE_URL={LOCAL}\n"
            "VIBESOAR_AUTH_WEB_BASE_URL=https://knots.bank.example\n",
            NOT_LOCAL,
        ),
    ],
    ids=["no-env", "no-database-url", "remote-host", "query-host", "production", "remote-web"],
)
async def test_without_a_local_database_there_is_no_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, env_file: str, summary: str
) -> None:
    """The built-in default database URL never counts; a database that is not local
    development (another host, the production profile) is refused by name."""
    fresh_clone(monkeypatch, tmp_path, env_file)
    with pytest.raises(ScenarioRunError) as refused:
        await check_server()
    assert refused.value.summary == summary


async def test_production_in_the_environment_beats_a_local_env_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fresh_clone(monkeypatch, tmp_path, f"VIBESOAR_DATABASE_URL={LOCAL}\n")
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "production")
    with pytest.raises(ScenarioRunError) as refused:
        await check_server()
    assert refused.value.summary == NOT_LOCAL


async def test_the_workers_scenario_runs_keep_no_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LR-8: ``resolve_server``, which ``execute_runs`` and the worker's job use, never
    takes the database of ``.env``, even a local one."""
    fresh_clone(
        monkeypatch, tmp_path, f"VIBESOAR_DATABASE_URL={LOCAL}\nVIBESOAR_ENVIRONMENT=local\n"
    )
    with pytest.raises(ScenarioRunError) as refused:
        await resolve_server(ScenarioSettings())
    assert refused.value.summary == NO_SERVER


def test_the_cli_refuses_a_database_that_is_not_local_with_a_clear_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fresh_clone(
        monkeypatch,
        tmp_path,
        "VIBESOAR_DATABASE_URL=postgresql://vibesoar:not-shown@db.bank.example:5432/vibesoar\n",
    )
    assert scenarios.cli(["run", "--root", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert out == f"FAIL scenarios: {NOT_LOCAL}\n"
    assert "VIBESOAR_DATABASE_URL is not local development" in out


def test_the_cli_names_the_local_fallback_without_its_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """One line names the variable, never the URL, host, user or password; a filter
    that matches nothing reaches no database."""
    fresh_clone(monkeypatch, tmp_path, f"VIBESOAR_DATABASE_URL={LOCAL}\n")
    (tmp_path / "flows").mkdir()
    assert scenarios.cli(["run", "--root", str(tmp_path), "no-such-flow"]) == 1
    out = capsys.readouterr().out
    assert out.splitlines() == [LOCAL_FALLBACK_LINE, "0 of 0 scenarios passed (environment CI)"]
    for value in ("127.0.0.1", "local-dev-only", "vibesoar:", "5432"):
        assert value not in out


def loopback_server_or_skip(server: str) -> None:
    """The end-to-end tests need the test server on a loopback host (the fallback's
    rule) and reachable; ``VIBESOAR_REQUIRE_DB=1`` turns an unreachable one into a
    failure, never a skip."""
    if not loopback_only(server):
        pytest.skip(LOOPBACK_ONLY)
    try:
        psycopg.connect(server, connect_timeout=3).close()
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")


def test_a_fresh_clone_runs_its_scenarios_on_the_database_of_its_env_file(
    tmp_path: Path,
    repo: Repo,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A copy of one shipped flow in a repository of its own (never the real working
    tree); its scratch databases are created and dropped on the test server."""
    server = os.environ["VIBESOAR_TEST_DATABASE_URL"]
    loopback_server_or_skip(server)
    repo.copy_flow(XDR)
    clone = tmp_path / "clone"
    clone.mkdir()
    fresh_clone(monkeypatch, clone, f"VIBESOAR_DATABASE_URL={server}\n")
    assert scenarios.cli(["run", "--root", str(repo.path), XDR]) == 0, capsys.readouterr().out
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == LOCAL_FALLBACK_LINE
    assert NO_SERVER not in "\n".join(lines)
    assert lines[-1].endswith("scenarios passed (environment CI)")
    passed, _of, total = lines[-1].split()[:3]
    assert passed == total != "0"
