"""AN-080: no line of the API process carries a value, also outside the request path.

The real API runs in a subprocess as in AN-069 (``test_unhandled_log.py``'s harness), and
every line it writes is read: a mistyped database URL with a marker password starts
nothing and is named by its part; a failing fire-and-forget task and callback are named
by their class. In process: a failed startup or shutdown of the lifespan is logged once,
by class and reason code, and uvicorn is handed no traceback text to print.
"""

import asyncio
import json
import secrets
import subprocess
import sys
from enum import StrEnum

import httpx
import pytest
import structlog
from starlette.types import Message

from vibesoar_api.security.unhandled import UnhandledErrorMiddleware

from .test_unhandled_log import (
    Run,
    _environment,
    _free_port,
    _lines_naming,
    _serving,
    _start,
    _stop,
)

API_START_SECONDS = 60


def _json_lines(run: Run) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    for raw in run.lines:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            found.append(parsed)
    return found


def test_a_mistyped_database_url_starts_nothing_and_names_the_part() -> None:
    """The host part is missing: SQLAlchemy would read the password as the port and print
    it in ``invalid literal for int()`` (AN-069's finding)."""
    marker = f"cid-{secrets.token_hex(8)}"
    port = _free_port()
    env = _environment(f"postgresql://vibesoar:{marker}/vibesoar", port, marker)
    env["VIBESOAR_SECURITY_DB_ROLE_CHECK"] = "warn"
    completed = subprocess.run(
        [sys.executable, "-P", "-m", "vibesoar_api"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=API_START_SECONDS,
        check=False,
    )
    run = Run(lines=completed.stdout.splitlines(), returncode=completed.returncode)
    assert run.returncode != 0, run.lines
    assert run.lines, "the refusal was not logged"
    assert [line for line in run.lines if marker in line] == []
    assert _lines_naming(run, "Started server process") == [], "uvicorn started"
    for banner in ("Traceback", 'File "', "invalid literal"):
        assert _lines_naming(run, banner) == [], banner
    (line,) = _lines_naming(run, "DatabaseUrlError")
    assert '"reason":"database_url_host"' in line
    assert '"event":"uncaught error"' in line


@pytest.fixture(scope="module")
def loop_failures(database_url: str) -> tuple[str, Run]:
    marker = f"cid-{secrets.token_hex(8)}"
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    process = _start(_environment(database_url, port, marker))
    try:
        if not _serving(process, base):
            pytest.fail("\n".join(_stop(process).lines))
        answer = httpx.get(f"{base}/api/v1/an080/fire-and-forget", timeout=10.0)
        assert answer.status_code == 200
    finally:
        run = _stop(process)
    return marker, run


def test_the_marker_of_a_loose_task_appears_in_no_line(loop_failures: tuple[str, Run]) -> None:
    marker, run = loop_failures
    assert [line for line in run.lines if marker in line] == []
    for banner in ("Traceback", 'File "', "Task exception was never retrieved"):
        assert _lines_naming(run, banner) == [], banner


def test_a_loose_task_and_callback_log_their_class_and_no_message(
    loop_failures: tuple[str, Run],
) -> None:
    _, run = loop_failures
    failed = [line for line in _json_lines(run) if line.get("event") == "background task failed"]
    assert sorted(str(line["kind"]) for line in failed) == ["callback", "task"], run.lines
    for line in failed:
        assert line["error"] == "ValueError"
        assert line["chain"] == ["builtins.ValueError"]


def test_every_line_of_the_served_api_is_one_json_object(loop_failures: tuple[str, Run]) -> None:
    _, run = loop_failures
    assert len(_json_lines(run)) == len(run.lines), run.lines


class _Refusal(StrEnum):
    DOWN = "an080_down"


class _ShutdownRefusedError(RuntimeError):
    def __init__(self, text: str) -> None:
        self.reason = _Refusal.DOWN
        super().__init__(text)


def _lifespan(fail_at: str, text: str) -> tuple[list[Message], list[dict[str, object]]]:
    """Runs a lifespan through the middleware like Starlette's router: on failure it sends
    ``lifespan.<phase>.failed`` with the traceback text, then re-raises."""

    async def app(scope: object, receive: object, send: object) -> None:
        assert callable(receive)
        assert callable(send)
        await receive()
        if fail_at == "startup":
            await send({"type": "lifespan.startup.failed", "message": f"Traceback {text}"})
            raise _ShutdownRefusedError(text)
        await send({"type": "lifespan.startup.complete"})
        await receive()
        await send({"type": "lifespan.shutdown.failed", "message": f"Traceback {text}"})
        raise _ShutdownRefusedError(text)

    incoming = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])
    sent: list[Message] = []

    async def receive() -> Message:
        return next(incoming)

    async def send(message: Message) -> None:
        sent.append(message)

    with structlog.testing.capture_logs() as logs, pytest.raises(_ShutdownRefusedError):
        asyncio.run(UnhandledErrorMiddleware(app)({"type": "lifespan"}, receive, send))
    return sent, [dict(line) for line in logs]


@pytest.mark.parametrize("phase", ["startup", "shutdown"])
def test_a_failed_lifespan_phase_is_logged_once_by_class_and_reason(phase: str) -> None:
    text = f"cid-{secrets.token_hex(8)}"
    sent, logs = _lifespan(phase, text)
    failed = [message for message in sent if message["type"] == f"lifespan.{phase}.failed"]
    assert failed == [{"type": f"lifespan.{phase}.failed", "message": ""}]
    (line,) = [line for line in logs if line.get("event") == f"{phase} failed"]
    assert line["error"] == "_ShutdownRefusedError"
    assert line["reason"] == "an080_down"
    assert text not in repr(logs)
