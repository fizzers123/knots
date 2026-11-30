"""AN-084: with ``VIBESOAR_API_RELOAD=true`` every line of the reloader and of its child is
one value-free JSON line.

``python -m vibesoar_api`` runs in a subprocess as ``make dev`` starts it, with a database
URL whose user, password, host name and database name hold a marker, and a role check that
fails on a refused port. Uvicorn's reloader starts a child process that serves the app;
both write to the same stream, which is read whole. The child's role-probe line names its
reason code; the reloader's own lines are ``withheld`` templates without arguments; the
marker appears in no line.
"""

import json
import secrets
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from .test_unhandled_log import Run, _environment, _free_port, _serving, _stop

PROBE_EVENT = "unsafe database role (allowed in the local profile only)"
BASE_KEYS = {"timestamp", "level", "logger", "event", "at"}
RELOADER_LOGGERS = {"uvicorn.error", "watchfiles.main"}


@dataclass(frozen=True)
class Reloaded:
    marker: str
    run: Run

    def json(self) -> list[dict[str, object]]:
        found: list[dict[str, object]] = []
        for raw in self.run.lines:
            parsed = json.loads(raw)
            assert isinstance(parsed, dict), raw
            found.append(parsed)
        return found


@pytest.fixture(scope="module")
def reloaded(tmp_path_factory: pytest.TempPathFactory) -> Reloaded:
    marker = f"cid{secrets.token_hex(8)}"
    url = (
        f"postgresql://user_{marker}:{marker}@h-{marker}.example:{_free_port()}/db_{marker}"
        "?hostaddr=127.0.0.1"
    )
    port = _free_port()
    env = _environment(
        url,
        port,
        marker,
        VIBESOAR_API_RELOAD="true",
        VIBESOAR_SECURITY_DB_ROLE_CHECK="warn",
    )
    watched: Path = tmp_path_factory.mktemp("an084_reload")
    process = subprocess.Popen(
        [sys.executable, "-P", "-m", "vibesoar_api"],
        env=env,
        cwd=watched,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    assert _serving(process, f"http://127.0.0.1:{port}"), "the reload child did not serve"
    return Reloaded(marker, _stop(process))


def test_the_marker_appears_in_no_line(reloaded: Reloaded) -> None:
    assert reloaded.run.lines, "the API wrote nothing"
    assert [line for line in reloaded.run.lines if reloaded.marker in line] == []


def test_every_line_of_the_reloader_and_the_child_is_one_json_object(
    reloaded: Reloaded,
) -> None:
    assert len(reloaded.json()) == len(reloaded.run.lines)


def test_the_child_serves_and_its_probe_line_names_the_reason(reloaded: Reloaded) -> None:
    lines = reloaded.json()
    assert any(line["event"] == "Started server process [%d]" for line in lines)
    (probe,) = [line for line in lines if line["event"] == PROBE_EVENT]
    assert probe["status"] == "unknown"
    assert probe["reason"] == "database_unreachable"


def test_the_reloader_lines_are_withheld_templates(reloaded: Reloaded) -> None:
    withheld = [line for line in reloaded.json() if line["event"] == "withheld"]
    assert withheld, "the reloader logged nothing of its own"
    for line in withheld:
        assert line["logger"] in RELOADER_LOGGERS, line
        assert set(line) == BASE_KEYS, line


@pytest.mark.parametrize("leak", ["Traceback", "127.0.0.1", "Will watch", "an084_reload"])
def test_no_line_repeats_an_argument(reloaded: Reloaded, leak: str) -> None:
    assert [line for line in reloaded.run.lines if leak in line] == [], leak
