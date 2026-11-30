"""AN-084: no line of ``vs-signals`` or ``vs-inventory`` carries a part of the database URL.

Each command runs as installed (the console script), in a subprocess, with a database URL
whose user, password, host name and database name hold a marker:

- against a scratch database the marker's login may use (the host name is the marker,
  ``hostaddr`` reaches the server): the command does its work;
- against a refused port, an unknown host, a refused login, a missing database and a
  mistyped URL: the command fails.

The console scripts are ``vibesoar_worker.commands``: importing it loads no settings and no
feature package, so the logs are set up before the worker's modules read the database URL;
the worker's discovery never takes it for a task module.

Every line of both streams is read. stdout is the command's own output (counts, as
before); stderr holds the logs, each one JSON line of AN-080's formatter. The marker
appears in no line, and a refusal is named by its reason code.

The database tests skip without a server (``VIBESOAR_REQUIRE_DB=1`` makes them fail).
"""

import json
import os
import re
import secrets
import socket
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from sqlalchemy.engine import make_url

import vibesoar_worker
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings
from vibesoar_worker.discovery import discover_task_modules

RUN_SECONDS = 180
BIN = Path(sys.executable).parent
COMMANDS: dict[str, list[str]] = {
    "vs-signals": ["backfill", "--days", "1"],
    "vs-inventory": ["sync"],
}
OUTPUT: dict[str, re.Pattern[str]] = {
    "vs-signals": re.compile(
        r"[a-z0-9-]+\tstored \d+\talready there \d+\tduplicates \d+\trejected \d+"
        r"|\d{4}-\d\d-\d\dT[0-9:.+]+ to \d{4}-\d\d-\d\dT[0-9:.+]+: \d+"
    ),
    "vs-inventory": re.compile(
        r"inventory sync: [a-z]+\tservices \d+\tinstances \d+\thosts \d+\trejected \d+"
        r"|[A-Za-z0-9 _.:;-]+"
    ),
}
DRIVER_TEXT = (
    "Traceback",
    'File "',
    "password authentication failed",
    "does not exist",
    "Connection refused",
    "failed to resolve host",
    "invalid literal",
    "127.0.0.1",
)


@dataclass(frozen=True)
class Run:
    stdout: list[str]
    stderr: list[str]
    returncode: int

    @property
    def lines(self) -> list[str]:
        return [*self.stdout, *self.stderr]

    def logs(self) -> list[dict[str, object]]:
        found: list[dict[str, object]] = []
        for raw in self.stderr:
            parsed = json.loads(raw)
            assert isinstance(parsed, dict), raw
            found.append(parsed)
        return found

    def reasons(self) -> set[object]:
        return {line.get("reason") for line in self.logs()}


@dataclass(frozen=True)
class Scratch:
    """A migrated scratch database and a login, both named after the marker."""

    marker: str
    address: str
    port: int
    login: str
    database: str

    def url(
        self,
        *,
        login: str | None = None,
        database: str | None = None,
        port: int | None = None,
        hostaddr: str | None = None,
    ) -> str:
        return (
            f"postgresql://{login or self.login}:{self.marker}@h-{self.marker}.example"
            f":{port or self.port}/{database or self.database}"
            f"?hostaddr={hostaddr or self.address}"
        )


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


def _marker() -> str:
    return f"cid{secrets.token_hex(8)}"


def _run(command: str, database_url: str) -> Run:
    env = {
        **os.environ,
        "VIBESOAR_DATABASE_URL": database_url,
        "VIBESOAR_ENVIRONMENT": "local",
        "VIBESOAR_DEMO_CONNECTORS": "mock",
        "PYTHONUNBUFFERED": "1",
    }
    completed = subprocess.run(  # noqa: S603 - the installed console script
        [str(BIN / command), *COMMANDS[command]],
        env=env,
        capture_output=True,
        text=True,
        timeout=RUN_SECONDS,
        check=False,
    )
    return Run(
        stdout=completed.stdout.splitlines(),
        stderr=completed.stderr.splitlines(),
        returncode=completed.returncode,
    )


def _assert_value_free(run: Run, marker: str) -> None:
    assert [line for line in run.lines if marker in line] == []
    for leak in DRIVER_TEXT:
        assert [line for line in run.lines if leak in line] == [], leak
    assert len(run.logs()) == len(run.stderr)


@pytest.fixture(scope="module")
def scratch() -> Iterator[Scratch]:
    server = _server_url()
    marker = _marker()
    database = f"vibesoar_test_an084_{marker}"
    login = f"vibesoar_test_an084_{marker}_login"
    try:
        admin = psycopg.connect(_libpq(server), autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
    parsed = make_url(server)
    try:
        upgrade(parsed.set(database=database).render_as_string(hide_password=False))
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(login), sql.Literal(marker)
                )
            )
            admin.execute(sql.SQL("GRANT app_rw TO {}").format(sql.Identifier(login)))
        yield Scratch(
            marker=marker,
            address=socket.gethostbyname(parsed.host or "127.0.0.1"),
            port=parsed.port or 5432,
            login=login,
            database=database,
        )
    finally:
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(database))
            )
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(login)))


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_against_a_scratch_database_the_command_works_and_logs_no_value(
    scratch: Scratch, command: str
) -> None:
    run = _run(command, scratch.url())
    assert run.returncode == 0, run.lines
    assert run.stdout, "the command printed nothing"
    for line in run.stdout:
        assert OUTPUT[command].fullmatch(line), line
    _assert_value_free(run, scratch.marker)


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_a_refused_port_names_database_unreachable(scratch: Scratch, command: str) -> None:
    run = _run(command, scratch.url(port=_free_port(), hostaddr="127.0.0.1"))
    assert run.returncode != 0, run.lines
    _assert_value_free(run, scratch.marker)
    if command == "vs-signals":
        assert "database_unreachable" in run.reasons(), run.stderr


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_an_unknown_host_names_database_unreachable(command: str) -> None:
    marker = _marker()
    run = _run(command, f"postgresql://user_{marker}:{marker}@h-{marker}.example/db_{marker}")
    assert run.returncode != 0, run.lines
    _assert_value_free(run, marker)
    if command == "vs-signals":
        assert "database_unreachable" in run.reasons(), run.stderr


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_a_refused_login_names_database_authentication_failed(
    scratch: Scratch, command: str
) -> None:
    run = _run(command, scratch.url(login=f"user_{scratch.marker}"))
    assert run.returncode != 0, run.lines
    _assert_value_free(run, scratch.marker)
    if command == "vs-signals":
        assert "database_authentication_failed" in run.reasons(), run.stderr


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_a_missing_database_names_database_missing(scratch: Scratch, command: str) -> None:
    run = _run(command, scratch.url(database=f"db_{scratch.marker}"))
    assert run.returncode != 0, run.lines
    _assert_value_free(run, scratch.marker)
    if command == "vs-signals":
        assert "database_missing" in run.reasons(), run.stderr


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_a_mistyped_url_starts_nothing_and_names_the_part(command: str) -> None:
    """The host part is missing: SQLAlchemy would read the password as the port."""
    marker = _marker()
    run = _run(command, f"postgresql://user_{marker}:{marker}/db_{marker}")
    assert run.returncode != 0, run.lines
    assert run.stdout == []
    _assert_value_free(run, marker)
    first = json.loads(run.stderr[0])
    assert isinstance(first, dict)
    assert set(first) >= {"timestamp", "level", "logger", "event"}
    refusals = [line for line in run.logs() if line.get("error") == "DatabaseUrlError"]
    assert len(refusals) == 1, run.stderr
    assert refusals[0]["reason"] == "database_url_host"


def test_importing_the_commands_loads_no_settings_and_no_feature_package() -> None:
    marker = _marker()
    probe = (
        "import sys, vibesoar_worker.commands; "
        "print(','.join(sorted(m for m in sys.modules if m.startswith('vibesoar_worker'))))"
    )
    completed = subprocess.run(  # noqa: S603 - the test's own interpreter
        [sys.executable, "-P", "-c", probe],
        env={**os.environ, "VIBESOAR_DATABASE_URL": f"postgresql://user_{marker}:{marker}/db"},
        capture_output=True,
        text=True,
        timeout=RUN_SECONDS,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    assert completed.stdout.strip() == "vibesoar_worker,vibesoar_worker.commands"


def test_the_worker_discovery_does_not_take_the_commands_for_a_task_module() -> None:
    modules = discover_task_modules(vibesoar_worker)
    assert "vibesoar_worker.signals" in modules
    assert "vibesoar_worker.commands" not in modules


@pytest.mark.parametrize(
    ("command", "target"),
    [
        ("vs-signals", "vibesoar_worker.commands:signals"),
        ("vs-inventory", "vibesoar_worker.commands:inventory"),
    ],
)
def test_the_console_script_enters_through_the_commands(command: str, target: str) -> None:
    module, function = target.split(":")
    script = (BIN / command).read_text()
    assert f"from {module} import {function}" in script
