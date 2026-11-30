"""The notebook calls on the channel (NB-010): the kernel loop of ``knots.kernel`` and an
Act notebook in the action runner, each against a scripted host over a socket pair. The
confinement is not tested here (``knots.sandbox`` mode ``kernel`` is NB-014's)."""

import json
import os
import socket
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from knots import _backend
from knots._backend import Declared, NotebookCalls, NotebookRefused
from knots.connector import _runner
from knots.items import Tick
from knots.kernel import serve
from knots.protocol import MAX_OP_BYTES, RUN_TOKEN_ENV, Op

MARKER = "ZH-MARKER-4711"
TOKEN = "t0k3n"  # noqa: S105 - a test's run token
type Json = bool | int | float | str | list[Json] | dict[str, Json] | None
type Message = dict[str, Json]
type Reply = Callable[[Message], Message | None]


class Host:
    """The worker's end: reads one message, checks its op, sends the scripted answer."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.file = sock.makefile("rb")
        self.seen: list[Message] = []

    def expect(self, op: str, answer: Message | None) -> Message:
        line = self.file.readline()
        assert line, f"the kernel closed before {op}"
        message = json.loads(line)
        assert isinstance(message, dict)
        assert message.get("op") == op, message.get("op")
        self.seen.append(message)
        if answer is not None:
            self.sock.sendall(json.dumps(answer).encode() + b"\n")
        return message

    def closed(self) -> bool:
        return self.file.readline() == b""


@pytest.fixture(autouse=True)
def environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The loop empties the environment: give it a copy, and put the backend back."""
    monkeypatch.setattr(os, "environ", {RUN_TOKEN_ENV: TOKEN})
    previous = _backend.install(None)
    yield
    _backend.install(previous)


def notebook(path: Path, meta: object, *sources: str) -> None:
    cells = [{"cell_type": "code", "source": s, "metadata": {}, "outputs": []} for s in sources]
    path.write_text(json.dumps({"cells": cells, "metadata": {"knots": meta}, "nbformat": 4}))


def start(target: Callable[[int], int]) -> tuple[Host, list[int], threading.Thread]:
    host_end, kernel_end = socket.socketpair()
    result: list[int] = []
    thread = threading.Thread(target=lambda: result.append(target(kernel_end.detach())))
    thread.start()
    return Host(host_end), result, thread


INTAKE = {
    "kind": "bronze_intake",
    "capability": "detection",
    "source": "defender-xdr",
    "outputs": ["bronze.defender-xdr"],
    "requests": {"alerts": {"effect": "read", "method": "GET", "path": "/alerts"}},
}
HELLO: Message = {
    "ok": True,
    "parameters": {},
    "kind": "bronze_intake",
    "requests": ["alerts"],
    "inputs": [],
    "outputs": ["bronze.defender-xdr"],
}
CODE = """import knots

tick = knots.tick()
if tick.number == 3:
    raise ValueError(SECRET)
try:
    items = knots.fetch("alerts", since=knots.cursor())
except Exception:
    items = []
for item in items:
    try:
        item["data"]["severity"] = "low"
    except TypeError:
        pass
    else:
        raise AssertionError("an item changed")
if items:
    knots.advance(items[-1]["record"]["occurredAt"])
"""


def sealed(number: int) -> Json:
    return {
        "id": f"00000000-0000-4000-8000-00000000000{number}",
        "sha256": "a" * 64,
        "request": "alerts",
        "data": {"severity": "high", "title": MARKER},
        "record": {"occurredAt": f"2026-11-06T09:0{number}:00+00:00"},
    }


def test_the_kernel_serves_ticks_until_stop(tmp_path: Path) -> None:
    notebook(tmp_path / "bronze-defender-xdr.ipynb", INTAKE, f"SECRET = {MARKER!r}\n", CODE)
    host, result, thread = start(lambda fd: serve(tmp_path, "bronze-defender-xdr.ipynb", fd))
    hello = host.expect("hello", HELLO)
    assert hello["token"] == TOKEN
    assert os.environ == {}
    since = "2026-11-06T09:00:00+00:00"
    host.expect("next", {"ok": True, "tick": {"number": 1, "operation": "events", "since": since}})
    fetch = host.expect(
        "fetch",
        {"ok": True, "handle": 7, "count": 3, "items": [sealed(1), sealed(2)], "next": 2},
    )
    assert fetch["name"] == "alerts"
    assert fetch["params"] == {"since": since}
    page = host.expect("page", {"ok": True, "items": [sealed(3)], "next": None})
    assert (page["handle"], page["offset"]) == (7, 2)
    advance = host.expect("advance", {"ok": True})
    assert advance["to"] == "2026-11-06T09:03:00+00:00"
    done = host.expect("next", {"ok": True, "tick": {"number": 2, "operation": "events"}})
    assert done["done"] == {"tick": 1, "error": None}
    host.expect("fetch", {"ok": False, "error": "seal_failed"})
    done = host.expect("next", {"ok": True, "tick": {"number": 3, "operation": "events"}})
    assert done["done"] == {
        "tick": 2,
        "error": {"type": "NotebookRefused", "cell": 1, "line": 7, "code": "seal_failed"},
    }
    done = host.expect("next", {"ok": True, "stop": True})
    assert done["done"] == {
        "tick": 3,
        "error": {"type": "ValueError", "cell": 1, "line": 5, "code": "notebook_error"},
    }
    thread.join(5)
    assert result == [0]
    assert MARKER not in json.dumps(host.seen)


def test_a_requests_tick_without_an_answer_fails(tmp_path: Path) -> None:
    meta = {**INTAKE, "kind": "bronze_requests", "queryKinds": ["alerts"]}
    notebook(
        tmp_path / "bronze-defender-xdr-requests.ipynb", meta, "import knots\nknots.request()\n"
    )
    host, result, thread = start(
        lambda fd: serve(tmp_path, "bronze-defender-xdr-requests.ipynb", fd)
    )
    host.expect("hello", {**HELLO, "kind": "bronze_requests"})
    query: Message = {"kind": "alerts", "params": {"since": "2026-11-06T09:00:00+00:00"}}
    host.expect("next", {"ok": True, "tick": {"number": 1, "operation": "query", "query": query}})
    done = host.expect("next", {"ok": True, "stop": True})
    assert done["done"] == {
        "tick": 1,
        "error": {"type": "Error", "cell": None, "line": None, "code": "answer_missing"},
    }
    thread.join(5)
    assert result == [0]


@pytest.mark.parametrize(
    ("meta", "hello", "source"),
    [
        (INTAKE, HELLO, "import knots\nname = 'alerts'\nknots.fetch(name)\n"),
        (
            {**INTAKE, "kind": "act", "action": "endpoint.isolate"},
            {**HELLO, "kind": "act"},
            "x = 1\n",
        ),
    ],
)
def test_the_kernel_refuses_a_notebook_it_cannot_serve(
    tmp_path: Path, meta: dict[str, object], hello: Message, source: str
) -> None:
    notebook(tmp_path / "bronze-defender-xdr.ipynb", meta, source)
    host, result, thread = start(lambda fd: serve(tmp_path, "bronze-defender-xdr.ipynb", fd))
    host.expect("hello", hello)
    done = host.expect("next", {"ok": True, "stop": True})
    assert done["done"] == {
        "tick": None,
        "error": {"type": "Error", "cell": None, "line": None, "code": "notebook_invalid"},
    }
    thread.join(5)
    assert result == [65]


def test_a_closed_channel_ends_the_kernel(tmp_path: Path) -> None:
    notebook(tmp_path / "bronze-defender-xdr.ipynb", INTAKE, "x = 1\n")
    host, result, thread = start(lambda fd: serve(tmp_path, "bronze-defender-xdr.ipynb", fd))
    host.expect("hello", HELLO)
    host.expect("next", None)
    host.sock.shutdown(socket.SHUT_RDWR)
    thread.join(5)
    assert result == [70]


def test_a_malformed_tick_ends_the_kernel(tmp_path: Path) -> None:
    notebook(tmp_path / "bronze-defender-xdr.ipynb", INTAKE, "x = 1\n")
    host, result, thread = start(lambda fd: serve(tmp_path, "bronze-defender-xdr.ipynb", fd))
    host.expect("hello", HELLO)
    host.expect("next", {"ok": True, "tick": {"number": 1, "operation": "sideways"}})
    thread.join(5)
    assert result == [70]


def calls(kind: str = "bronze_intake") -> NotebookCalls:
    declared = Declared.from_json({**HELLO, "kind": kind})
    found = NotebookCalls(declared)
    found.begin(Tick(number=1, operation="events"))
    return found


def test_the_sdk_checks_before_it_sends() -> None:
    with pytest.raises(NotebookRefused, match="request_undeclared"):
        calls().fetch("machines", {})
    with pytest.raises(NotebookRefused, match="message_too_long"):
        NotebookCalls.limit(Op.FETCH, {"x": "y" * MAX_OP_BYTES})
    with pytest.raises(TypeError, match="param since is not a string"):
        calls().fetch("alerts", json.loads('{"since": 1.5}'))
    with pytest.raises(TypeError, match="too long"):
        calls().fetch("alerts", {"since": "x" * 1001})
    outside = NotebookCalls(Declared.from_json(HELLO))
    with pytest.raises(NotebookRefused, match="no_tick"):
        outside.tick()
    assert Declared.from_json(Declared.from_json(HELLO).to_json()) == Declared.from_json(HELLO)
    assert Declared.from_json({"kind": "nonsense"}).kind is None
    assert NotebookRefused(f"{MARKER} x").code == "refused"


ACT = {
    "kind": "act",
    "capability": "detection",
    "source": "defender-endpoint",
    "action": "endpoint.isolate",
    "requests": {"machines_by_name": {"effect": "read", "method": "GET", "path": "/m"}},
}


@pytest.mark.parametrize(
    ("source", "last"),
    [
        (
            "from knots.act import action\nctx = action()\n"
            "found = ctx.request('machines_by_name', name='laptop-zh-0412')\n"
            "ctx.result(targets=ctx.params['deviceIds'], message='isolated')\n",
            {
                "op": "result",
                "targets": ["device:laptop-zh-0412"],
                "message": "isolated",
                "data": {},
            },
        ),
        (
            "import knots\nimport os\n",
            {"op": "error", "type": "Error", "line": None, "code": "script_error"},
        ),
        (
            "from knots.act import action\nctx = action()\nimport knots\n"
            "knots.emit_signal({}, item='x')\n",
            {"op": "error", "type": "Error", "line": 4, "code": "script_error"},
        ),
    ],
)
def test_an_act_notebook_runs_in_the_action_runner(
    tmp_path: Path, source: str, last: Message
) -> None:
    stem = "act-defender-endpoint-endpoint-isolate"
    notebook(tmp_path / f"{stem}.ipynb", ACT, source)
    host, result, thread = start(lambda fd: _runner.run_action(tmp_path, f"{stem}.ipynb", fd))
    params: Message = {"deviceIds": ["device:laptop-zh-0412"]}
    host.expect("hello", {"ok": True, "params": params, "dryRun": False, "timeoutSeconds": 30})
    if last["op"] == "result":
        host.expect("request", {"ok": True, "items": [{"id": "0a1b2c3d"}], "body": None})
        host.expect("result", {"ok": True})
    else:
        message = host.expect(str(last["op"]), None)
        assert message == last
    thread.join(5)
    assert result == [0]
