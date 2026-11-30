"""Gold on the channel at bank volume (NB-035): a host that announces ``emit_records``
gets a tick's records in one message, each accepted on its own (``knots.flush``); a host
that does not gets one message per record, as before; ``knots.gold_records`` reads the
capability's own stored Gold by key where the host announced it, and is refused
elsewhere. Against a scripted host over a socket pair, and in ``knots.testing``."""

import json
import os
import socket
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from knots import _backend
from knots.kernel import serve
from knots.notebook import Notebook
from knots.protocol import MAX_EMIT_BATCH, RUN_TOKEN_ENV
from knots.testing import Flow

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


GOLD = {
    "kind": "gold",
    "capability": "detection",
    "inputs": [{"dataset": "silver.signals", "read": "changes"}],
    "outputs": ["gold.detection.alerts"],
}
HELLO: Message = {
    "ok": True,
    "parameters": {},
    "kind": "gold",
    "requests": [],
    "inputs": [{"dataset": "silver.signals", "source": None}],
    "outputs": ["gold.detection.alerts"],
}
BATCHING: Message = {**HELLO, "features": ["emit_records", "gold_records"]}
EMIT = """import knots

for n in range(COUNT):
    assert knots.emit("gold.detection.alerts", {"n": n, "title": SECRET}) is True
FLAGS = knots.flush() if FLUSH else ()
if FLUSH and FLAGS != tuple(n % 2 == 0 for n in range(COUNT)):
    raise ValueError("the flags are the host's")
"""


def run_gold(tmp_path: Path, *cells: str) -> str:
    notebook(tmp_path / "gold.ipynb", GOLD, f"SECRET = {MARKER!r}\n", *cells)
    return "gold.ipynb"


def test_a_batching_host_gets_the_ticks_records_in_one_message(tmp_path: Path) -> None:
    name = run_gold(tmp_path, "COUNT = 5\nFLUSH = False\n", EMIT)
    host, result, thread = start(lambda fd: serve(tmp_path, name, fd))
    host.expect("hello", BATCHING)
    host.expect("next", {"ok": True, "tick": {"number": 1, "operation": "schedule"}})
    batch = host.expect("emit_records", {"ok": True, "accepted": [True] * 5})
    records = batch["records"]
    assert isinstance(records, list)
    assert [
        r["record"]["n"] for r in records if isinstance(r, dict) and isinstance(r["record"], dict)
    ] == list(range(5))
    done = host.expect("next", {"ok": True, "stop": True})
    assert done["done"] == {"tick": 1, "error": None}
    thread.join(5)
    assert result == [0]


def test_flush_reports_each_records_acceptance(tmp_path: Path) -> None:
    name = run_gold(tmp_path, "COUNT = 4\nFLUSH = True\n", EMIT)
    host, result, thread = start(lambda fd: serve(tmp_path, name, fd))
    host.expect("hello", BATCHING)
    host.expect("next", {"ok": True, "tick": {"number": 1, "operation": "schedule"}})
    host.expect("emit_records", {"ok": True, "accepted": [True, False, True, False]})
    done = host.expect("next", {"ok": True, "stop": True})
    assert done["done"] == {"tick": 1, "error": None}
    thread.join(5)
    assert result == [0]


def test_a_large_tick_is_sent_in_messages_of_at_most_the_batch_size(tmp_path: Path) -> None:
    count = MAX_EMIT_BATCH + 10
    name = run_gold(tmp_path, f"COUNT = {count}\nFLUSH = False\n", EMIT)
    host, result, thread = start(lambda fd: serve(tmp_path, name, fd))
    host.expect("hello", BATCHING)
    host.expect("next", {"ok": True, "tick": {"number": 1, "operation": "schedule"}})
    first = host.expect("emit_records", {"ok": True, "accepted": [True] * MAX_EMIT_BATCH})
    second = host.expect("emit_records", {"ok": True, "accepted": [True] * 10})
    assert isinstance(first["records"], list)
    assert len(first["records"]) == MAX_EMIT_BATCH
    assert isinstance(second["records"], list)
    assert len(second["records"]) == 10
    host.expect("next", {"ok": True, "stop": True})
    thread.join(5)
    assert result == [0]


def test_a_host_that_does_not_batch_gets_one_message_per_record(tmp_path: Path) -> None:
    name = run_gold(tmp_path, "COUNT = 2\nFLUSH = False\n", EMIT)
    host, result, thread = start(lambda fd: serve(tmp_path, name, fd))
    host.expect("hello", HELLO)
    host.expect("next", {"ok": True, "tick": {"number": 1, "operation": "schedule"}})
    host.expect("emit_record", {"ok": True, "accepted": True})
    host.expect("emit_record", {"ok": True, "accepted": True})
    host.expect("next", {"ok": True, "stop": True})
    thread.join(5)
    assert result == [0]


def test_a_failed_tick_sends_none_of_its_queued_records(tmp_path: Path) -> None:
    name = run_gold(tmp_path, "COUNT = 3\nFLUSH = False\n", EMIT, "raise ValueError(SECRET)\n")
    host, result, thread = start(lambda fd: serve(tmp_path, name, fd))
    host.expect("hello", BATCHING)
    host.expect("next", {"ok": True, "tick": {"number": 1, "operation": "schedule"}})
    done = host.expect("next", {"ok": True, "stop": True})
    error = done["done"]
    assert isinstance(error, dict)
    assert isinstance(error["error"], dict)
    assert error["error"]["code"] == "notebook_error"
    thread.join(5)
    assert result == [0]
    assert MARKER not in json.dumps(host.seen)


LOOKUP = """import knots

found = knots.gold_records(
    "gold.detection.alerts",
    [{"provider": "sentinel", "externalId": "sig-1"}, {"provider": "sentinel", "externalId": "x"}],
)
if found[0] is None or found[0]["title"] != "Known" or found[1] is not None:
    raise ValueError("lookup")
one = knots.gold_record("gold.detection.alerts", {"provider": "sentinel", "externalId": "sig-1"})
if one is None:
    raise ValueError("one")
"""


def test_gold_reads_its_own_records_by_key(tmp_path: Path) -> None:
    name = run_gold(tmp_path, LOOKUP)
    host, result, thread = start(lambda fd: serve(tmp_path, name, fd))
    host.expect("hello", BATCHING)
    host.expect("next", {"ok": True, "tick": {"number": 1, "operation": "schedule"}})
    known: Message = {"provider": "sentinel", "externalId": "sig-1", "title": "Known"}
    asked = host.expect("gold_records", {"ok": True, "records": [known, None]})
    assert asked["dataset"] == "gold.detection.alerts"
    host.expect("gold_records", {"ok": True, "records": [known]})
    done = host.expect("next", {"ok": True, "stop": True})
    assert done["done"] == {"tick": 1, "error": None}
    thread.join(5)
    assert result == [0]


def test_reading_own_gold_is_refused_where_the_host_does_not_serve_it(tmp_path: Path) -> None:
    name = run_gold(tmp_path, LOOKUP)
    host, result, thread = start(lambda fd: serve(tmp_path, name, fd))
    host.expect("hello", HELLO)
    host.expect("next", {"ok": True, "tick": {"number": 1, "operation": "schedule"}})
    done = host.expect("next", {"ok": True, "stop": True})
    found = done["done"]
    assert isinstance(found, dict)
    assert isinstance(found["error"], dict)
    assert found["error"]["code"] == "not_in_this_kind"
    thread.join(5)
    assert result == [0]


def test_knots_testing_serves_own_gold_and_flush() -> None:
    cells = [
        {"cell_type": "code", "source": LOOKUP, "metadata": {}, "outputs": []},
        {
            "cell_type": "code",
            "source": "ok = knots.emit('gold.detection.alerts', {'provider': 'sentinel', "
            "'externalId': 'sig-2', 'via': 'sentinel', 'title': 'T', 'severity': 'high', "
            "'occurredAt': '2026-11-06T09:00:00Z'})\nassert knots.flush() == (True,)\n",
            "metadata": {},
            "outputs": [],
        },
    ]
    data = json.dumps({"cells": cells, "metadata": {"knots": GOLD}, "nbformat": 4}).encode()
    flow = Flow(Notebook.parse(data), stem="gold")
    known = {"provider": "sentinel", "externalId": "sig-1", "title": "Known"}
    result = flow.run(gold={"gold.detection.alerts": [known]})
    assert [w.record["externalId"] for w in result.written] == ["sig-2"]
    with pytest.raises(ValueError, match="lookup"):
        flow.run()
