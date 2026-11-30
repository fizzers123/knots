"""AN-069: an unhandled error leaves no database text in the server log.

The real API runs in a subprocess, started by ``vibesoar_api.__main__`` as compose and the
homelab start it, against a throwaway database. Every line the process writes (stdout and
stderr, every logger) is read: a value that only the database errors carry appears in
none of them, and each failed request is named by exactly one line, KNOTS' own.
"""

import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

import httpx
import psycopg
import pytest

from .conftest import libpq

SERVER = Path(__file__).with_name("serve_failing_api.py")
GENERIC = {"code": "internal", "message": "Internal server error", "details": {}}
CLASS = "IntegrityError"
CONSTRAINT = "an069_marker_unique"
DEFERRED_CONSTRAINT = "an069_marker_deferred_unique"
STARTUP_WAIT_SECONDS = 60.0


@dataclass(frozen=True)
class Run:
    lines: list[str]
    returncode: int


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


def _environment(database_url: str, port: int, marker: str, **extra: str) -> dict[str, str]:
    env = {
        **os.environ,
        "VIBESOAR_DATABASE_URL": database_url,
        "VIBESOAR_ENVIRONMENT": "local",
        "VIBESOAR_SECURITY_DB_ROLE_CHECK": "off",
        "VIBESOAR_API_HOST": "127.0.0.1",
        "VIBESOAR_API_PORT": str(port),
        "VIBESOAR_API_RELOAD": "false",
        "VIBESOAR_DEMO_CONNECTORS": "none",
        "PYTHONUNBUFFERED": "1",
        "AN069_MARKER": marker,
        "AN069_STARTUP_REASON": "",
    }
    env.update(extra)
    return env


def _start(env: dict[str, str]) -> subprocess.Popen[str]:
    """``-P``: the script's folder holds a test package named knots, which must not shadow
    the real one."""
    return subprocess.Popen(  # noqa: S603 - the test's own interpreter and script
        [sys.executable, "-P", str(SERVER)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def _serving(process: subprocess.Popen[str], base: str) -> bool:
    """True once ``/healthz`` answers, False when the process ended first."""
    deadline = time.monotonic() + STARTUP_WAIT_SECONDS
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            if httpx.get(f"{base}/healthz", timeout=1.0).status_code == 200:
                return True
        except httpx.TransportError:
            time.sleep(0.2)
    process.kill()
    pytest.fail("the API did not start")


def _stop(process: subprocess.Popen[str]) -> Run:
    if process.poll() is None:
        process.send_signal(signal.SIGINT)
    try:
        output, _ = process.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        process.kill()
        output, _ = process.communicate()
    return Run(lines=output.splitlines(), returncode=process.returncode)


@pytest.fixture(scope="module")
def marked_database(database_url: str) -> str:
    """Two tables a second insert of the marker violates: at once, and at ``COMMIT``."""
    with psycopg.connect(libpq(database_url), autocommit=True) as owner:
        owner.execute(f"CREATE TABLE an069_marker (k text, CONSTRAINT {CONSTRAINT} UNIQUE (k))")
        owner.execute(
            "CREATE TABLE an069_marker_deferred (k text,"
            f" CONSTRAINT {DEFERRED_CONSTRAINT} UNIQUE (k) DEFERRABLE INITIALLY DEFERRED)"
        )
    return database_url


@dataclass(frozen=True)
class Served:
    marker: str
    in_route: httpx.Response
    at_commit: httpx.Response
    streamed: bytes
    run: Run


@pytest.fixture(scope="module")
def served(marked_database: str) -> Served:
    """The server closing the streaming connection mid-answer is the expected end."""
    marker = f"cid-{secrets.token_hex(8)}"
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    process = _start(_environment(marked_database, port, marker))
    try:
        if not _serving(process, base):
            pytest.fail("\n".join(_stop(process).lines))
        in_route = httpx.get(f"{base}/api/v1/an069/in-route", timeout=10.0)
        at_commit = httpx.get(f"{base}/api/v1/an069/at-commit", timeout=10.0)
        streamed = b""
        try:
            with httpx.stream("GET", f"{base}/api/v1/an069/streaming", timeout=10.0) as stream:
                for chunk in stream.iter_raw():
                    streamed += chunk
        except httpx.HTTPError:
            pass
    finally:
        run = _stop(process)
    return Served(marker, in_route, at_commit, streamed, run)


def _lines_naming(run: Run, needle: str) -> list[str]:
    return [line for line in run.lines if needle in line]


def test_the_marker_appears_in_no_line(served: Served) -> None:
    assert served.run.lines, "the server wrote nothing at all"
    leaks = [line for line in served.run.lines if served.marker in line]
    assert leaks == [], leaks


@pytest.mark.parametrize("leak", [CONSTRAINT, DEFERRED_CONSTRAINT, "INSERT", "DETAIL"])
def test_no_line_carries_sql_or_the_constraint(served: Served, leak: str) -> None:
    assert _lines_naming(served.run, leak) == []


def test_uvicorn_repeats_no_traceback(served: Served) -> None:
    for banner in ("Traceback", "Exception in ASGI application", 'File "'):
        assert _lines_naming(served.run, banner) == [], banner


@pytest.mark.parametrize("name", ["in_route", "at_commit"])
def test_the_500_is_generic_and_names_its_request_id(served: Served, name: str) -> None:
    response: httpx.Response = getattr(served, name)
    assert response.status_code == 500
    assert response.json() == GENERIC
    request_id = response.headers.get("x-request-id")
    assert request_id is not None
    assert str(uuid.UUID(request_id, version=4)) == request_id


@pytest.mark.parametrize(
    ("name", "route"),
    [("in_route", "/api/v1/an069/in-route"), ("at_commit", "/api/v1/an069/at-commit")],
)
def test_exactly_one_line_names_each_failed_answer(served: Served, name: str, route: str) -> None:
    response: httpx.Response = getattr(served, name)
    request_id = response.headers["x-request-id"]
    lines = _lines_naming(served.run, request_id)
    assert len(lines) == 1, served.run.lines
    (line,) = lines
    assert "unhandled error" in line
    assert CLASS in line
    assert "UniqueViolation" in line, "the class chain reaches the driver's error"
    assert route in line, "the route template"
    assert re.search(r"sqlalchemy\.[a-z_.]+:\d+", line), "module and line of the frames"


def test_a_failure_after_the_answer_started_is_logged_once(served: Served) -> None:
    assert served.streamed.startswith(b"[")
    lines = _lines_naming(served.run, "/api/v1/an069/streaming")
    assert len(lines) == 1, served.run.lines
    assert CLASS in lines[0]
    assert "request_id" in lines[0]


def test_exactly_one_line_per_failure_names_the_class(served: Served) -> None:
    assert len(_lines_naming(served.run, CLASS)) == 3, served.run.lines


@pytest.mark.parametrize(
    ("mode", "error", "code"),
    [
        ("startup", "StartupRefusedError", "an069_startup_refused"),
        ("config", "ContentUnavailableError", "config_unavailable"),
    ],
)
def test_a_failed_startup_is_still_logged_by_class_and_reason_code(
    database_url: str, mode: str, error: str, code: str
) -> None:
    """AN-080: the start failure is named by its class and reason code; its text (which may
    hold a value, here a marker) appears in no line, not even in uvicorn's own."""
    text = f"startup refused cid-{secrets.token_hex(8)}"
    port = _free_port()
    process = _start(
        _environment(database_url, port, "unused", AN069_MODE=mode, AN069_STARTUP_REASON=text)
    )
    assert not _serving(process, f"http://127.0.0.1:{port}"), "the API served"
    run = _stop(process)
    assert run.returncode != 0
    assert _lines_naming(run, "Application startup failed"), run.lines
    assert _lines_naming(run, text) == [], run.lines
    (line,) = _lines_naming(run, '"startup failed"')
    assert error in line
    assert f'"reason":"{code}"' in line
    for banner in ("Traceback", 'File "'):
        assert _lines_naming(run, banner) == [], banner
