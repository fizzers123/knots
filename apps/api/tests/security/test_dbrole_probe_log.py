"""AN-084: the API's role-probe line at startup names its reason code, no part of the URL.

The real API (``python -m vibesoar_api``) starts in a subprocess with AN-080's harness and
a database URL whose user, password, host name and database name hold a marker. The probe
fails at startup (a refused port, a refused login); its one line carries the reason code
and the marker appears in no line of the process.
"""

import json
import secrets
import socket
import subprocess
import sys
from dataclasses import dataclass

import pytest
from sqlalchemy.engine import make_url

from .conftest import server_url
from .test_unhandled_log import Run, _environment, _free_port, _serving, _stop

PROBE_EVENTS = {
    "warn": "unsafe database role (allowed in the local profile only)",
    "strict": "database role could not be checked; /readyz stays unready",
}


@dataclass(frozen=True)
class Started:
    marker: str
    run: Run

    def probe_lines(self, mode: str) -> list[dict[str, object]]:
        found: list[dict[str, object]] = []
        for raw in self.run.lines:
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict) and parsed.get("event") == PROBE_EVENTS[mode]:
                found.append(parsed)
        return found


def _marked_url(marker: str, port: int, address: str) -> str:
    return (
        f"postgresql://user_{marker}:{marker}@h-{marker}.example:{port}/db_{marker}"
        f"?hostaddr={address}"
    )


def _server_address() -> tuple[str, int]:
    url = make_url(server_url())
    return socket.gethostbyname(url.host or "127.0.0.1"), url.port or 5432


def _start_api(database_url: str, marker: str, mode: str) -> Run:
    port = _free_port()
    env = _environment(database_url, port, marker, VIBESOAR_SECURITY_DB_ROLE_CHECK=mode)
    process = subprocess.Popen(
        [sys.executable, "-P", "-m", "vibesoar_api"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    _serving(process, f"http://127.0.0.1:{port}")
    return _stop(process)


@pytest.fixture(scope="module")
def refused_port() -> Started:
    marker = f"cid{secrets.token_hex(8)}"
    return Started(
        marker, _start_api(_marked_url(marker, _free_port(), "127.0.0.1"), marker, "warn")
    )


@pytest.fixture(scope="module")
def refused_login() -> Started:
    marker = f"cid{secrets.token_hex(8)}"
    address, port = _server_address()
    return Started(marker, _start_api(_marked_url(marker, port, address), marker, "strict"))


def test_the_marker_appears_in_no_line_of_a_refused_port(refused_port: Started) -> None:
    assert refused_port.run.lines, "the API wrote nothing"
    assert [line for line in refused_port.run.lines if refused_port.marker in line] == []


def test_the_marker_appears_in_no_line_of_a_refused_login(refused_login: Started) -> None:
    assert refused_login.run.lines, "the API wrote nothing"
    assert [line for line in refused_login.run.lines if refused_login.marker in line] == []


def test_the_probe_line_names_database_unreachable(refused_port: Started) -> None:
    (line,) = refused_port.probe_lines("warn")
    assert line["status"] == "unknown"
    assert line["error"] == "OperationalError"
    assert line["reason"] == "database_unreachable"


def test_the_probe_line_names_database_authentication_failed(refused_login: Started) -> None:
    (line,) = refused_login.probe_lines("strict")
    assert line["status"] == "unknown"
    assert line["reason"] == "database_authentication_failed"


@pytest.mark.parametrize("leak", ["Traceback", "password authentication failed", "127.0.0.1"])
def test_no_line_repeats_the_driver_text(
    refused_port: Started, refused_login: Started, leak: str
) -> None:
    for started in (refused_port, refused_login):
        assert [line for line in started.run.lines if leak in line] == [], leak
