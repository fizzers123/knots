"""AN-080: no line of the worker process carries a value.

- A real procrastinate worker (``run_failing_worker.py``) against a scratch database runs a
  job that fails with a database error whose DETAIL and arguments hold a marker: the
  failure is exactly one line, with the task name, the job id, the class chain and the
  SQLSTATE, and the marker appears in no line of the process.
- ``python -m vibesoar_worker`` with a mistyped database URL holding a marker password
  starts nothing; the refusal names the part of the URL that is wrong.
- The same with a server that refuses the connection: the lines name the reason code, no
  host, user or database name.

The database tests skip without a server (``VIBESOAR_REQUIRE_DB=1`` makes them fail).
"""

import asyncio
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import procrastinate
import psycopg
import pytest
from psycopg import sql
from sqlalchemy.engine import make_url

from vibesoar_db.settings import DbSettings

HARNESS = Path(__file__).with_name("run_failing_worker.py")
RUN_SECONDS = 120
REFUSED_RUN_SECONDS = 8.0
ALLOWED_JOB_KEYS = {
    "timestamp",
    "level",
    "logger",
    "event",
    "at",
    "job_id",
    "task",
    "error",
    "chain",
    "frames",
    "sqlstate",
    "reason",
}


@dataclass(frozen=True)
class Run:
    lines: list[str]
    returncode: int

    def json(self) -> list[dict[str, object]]:
        found: list[dict[str, object]] = []
        for raw in self.lines:
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                found.append(parsed)
        return found

    def naming(self, needle: str) -> list[str]:
        return [line for line in self.lines if needle in line]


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


def _environment(database_url: str, marker: str) -> dict[str, str]:
    return {
        **os.environ,
        "VIBESOAR_DATABASE_URL": database_url,
        "VIBESOAR_ENVIRONMENT": "local",
        "VIBESOAR_SECURITY_DB_ROLE_CHECK": "off",
        "VIBESOAR_WORKER_HEALTH_HOST": "127.0.0.1",
        "VIBESOAR_WORKER_HEALTH_PORT": str(_free_port()),
        "VIBESOAR_DEMO_CONNECTORS": "none",
        "PYTHONUNBUFFERED": "1",
        "AN080_MARKER": marker,
    }


def _completed(argv: list[str], env: dict[str, str], timeout: float) -> Run:
    completed = subprocess.run(  # noqa: S603 - the test's own interpreter and script
        argv,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    return Run(lines=completed.stdout.splitlines(), returncode=completed.returncode)


async def _apply_queue_schema(conninfo: str) -> None:
    schema = procrastinate.App(connector=procrastinate.PsycopgConnector(conninfo=conninfo))
    async with schema.open_async():
        await schema.schema_manager.apply_schema_async()


@pytest.fixture(scope="module")
def scratch() -> Iterator[str]:
    """A scratch database with procrastinate's schema and the marker table only."""
    server = _server_url()
    name = f"vibesoar_test_an080_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(_libpq(server), autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name, drivername="postgresql")
    rendered = url.render_as_string(hide_password=False)
    try:
        asyncio.run(_apply_queue_schema(rendered))
        with psycopg.connect(rendered, autocommit=True) as owner:
            owner.execute("CREATE TABLE an080_marker (k text UNIQUE)")
        yield rendered
    finally:
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@dataclass(frozen=True)
class Worked:
    marker: str
    run: Run
    failing: int
    loose: int


@pytest.fixture(scope="module")
def worked(scratch: str) -> Worked:
    """The harness runs with ``-P``: the script's folder must not shadow an installed
    package."""
    marker = f"cid-{secrets.token_hex(8)}"
    run = _completed(
        [sys.executable, "-P", str(HARNESS)], _environment(scratch, marker), RUN_SECONDS
    )
    assert run.returncode == 0, run.lines
    (deferred,) = [line for line in run.json() if line.get("event") == "an080 jobs deferred"]
    failing, loose = deferred["failing"], deferred["loose"]
    assert isinstance(failing, int)
    assert isinstance(loose, int)
    return Worked(marker, run, failing, loose)


def test_the_marker_appears_in_no_line_of_the_worker(worked: Worked) -> None:
    assert worked.run.lines, "the worker wrote nothing"
    assert worked.run.naming(worked.marker) == []
    for leak in ("DETAIL", "INSERT", "an080_marker", "Traceback", 'File "', "call_string"):
        assert worked.run.naming(leak) == [], leak


def test_a_failed_job_is_exactly_one_line_with_task_name_and_job_id(worked: Worked) -> None:
    lines = worked.run.json()
    failures = [line for line in lines if line.get("job_id") == worked.failing]
    errors = [line for line in failures if line["level"] == "error"]
    assert len(errors) == 1, worked.run.lines
    (line,) = errors
    assert line["event"] == "job_error"
    assert line["task"] == "vibesoar.an080.fails"
    assert line["sqlstate"] == "23505"
    assert set(line) <= ALLOWED_JOB_KEYS
    chain = line["chain"]
    assert isinstance(chain, list)
    assert "psycopg.errors.UniqueViolation" in chain
    assert len(worked.run.naming("UniqueViolation")) == 1, worked.run.lines


def test_every_procrastinate_line_carries_ids_only(worked: Worked) -> None:
    lines = [line for line in worked.run.json() if str(line["logger"]).startswith("procrastinate")]
    assert lines
    for line in lines:
        assert set(line) <= ALLOWED_JOB_KEYS, line


def test_a_loose_task_in_a_job_logs_its_class_and_no_message(worked: Worked) -> None:
    lines = [line for line in worked.run.json() if line.get("event") == "background task failed"]
    assert len(lines) == 1, worked.run.lines
    (line,) = lines
    assert (line["kind"], line["error"]) == ("task", "ValueError")


def test_every_line_of_the_worker_is_one_json_object(worked: Worked) -> None:
    assert len(worked.run.json()) == len(worked.run.lines), worked.run.lines


def test_a_mistyped_database_url_starts_no_worker_and_names_the_part() -> None:
    marker = f"cid-{secrets.token_hex(8)}"
    run = _completed(
        [sys.executable, "-P", "-m", "vibesoar_worker"],
        _environment(f"postgresql://vibesoar:{marker}/vibesoar", marker),
        RUN_SECONDS,
    )
    assert run.returncode != 0, run.lines
    assert run.naming(marker) == []
    assert run.naming("worker started") == []
    for banner in ("Traceback", 'File "', "failed to resolve host"):
        assert run.naming(banner) == [], banner
    (line,) = run.naming("DatabaseUrlError")
    assert '"reason":"database_url_host"' in line


def test_a_refused_connection_names_its_reason_and_no_host_user_or_database() -> None:
    marker = f"cid{secrets.token_hex(8)}"
    user, database = f"user_{marker}", f"db_{marker}"
    url = f"postgresql://{user}:{marker}@127.0.0.1:{_free_port()}/{database}"
    process = subprocess.Popen(
        [sys.executable, "-P", "-m", "vibesoar_worker"],
        env=_environment(url, marker),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    time.sleep(REFUSED_RUN_SECONDS)
    process.send_signal(signal.SIGINT)
    try:
        output, _ = process.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        process.kill()
        output, _ = process.communicate()
    run = Run(lines=output.splitlines(), returncode=process.returncode)
    assert run.lines, "the refused connection was not logged"
    for leak in (marker, "127.0.0.1", "Connection refused", "Traceback"):
        assert run.naming(leak) == [], leak
    reasons = {line.get("reason") for line in run.json()}
    assert "database_unreachable" in reasons, run.lines
