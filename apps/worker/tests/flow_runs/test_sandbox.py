"""The sandbox holds (ADR 0011): a notebook cannot reach the network, read a secret or call
a connector. Each test runs real notebook code in a real sandboxed kernel and tries; the
static import check is bypassed on purpose (``execute_notebook``), so the confinement
itself is what stops it."""

import json
import os
from pathlib import Path

import knots
import pytest
from knots.notebook import Notebook
from knots.protocol import RecordKind
from knots.sandbox import Limits
from pydantic import JsonValue

from vibesoar_worker.flows.records import RunSink
from vibesoar_worker.flows.sandbox import (
    PARAMETERS_INJECTION,
    RunStatus,
    SandboxSettings,
    environment,
    execute_notebook,
)

from .conftest import ROOT, notebook

PROBE = """
import knots

results = {}


def attempt(name, action):
    try:
        action()
        results[name] = "ALLOWED"
    except BaseException as error:  # the confinement answers with an error
        results[name] = type(error).__name__
"""

EMIT = """
knots.emit_entity(
    {"id": "device:probe", "kind": "device", "displayName": "probe", "attributes": results}
)
"""


class Recorder(RunSink):
    """Keeps the probe's results (an entity's attributes)."""

    @property
    def results(self) -> dict[str, JsonValue]:
        [(entity, _)] = self.entities
        return dict(entity.attributes)


async def probe(*code: str, settings: SandboxSettings | None = None) -> tuple[RunStatus, Recorder]:
    data = notebook(PROBE, *code, EMIT)
    sink = Recorder.for_batch([{"id": "item-1"}])
    execution = await execute_notebook(
        data,
        Notebook.parse(data),
        batch=[{"id": "item-1"}],
        parameters={},
        sink=sink,
        lookups=None,
        settings=settings or SandboxSettings(),
    )
    return execution.status, sink


async def test_a_notebook_cannot_reach_the_network() -> None:
    status, sink = await probe(
        """
import socket
import urllib.request

attempt("tcp_database", lambda: socket.create_connection(("127.0.0.1", 5432), timeout=1))
attempt("tcp_api", lambda: socket.create_connection(("127.0.0.1", 8000), timeout=1))
attempt("http", lambda: urllib.request.urlopen("http://127.0.0.1:8080/", timeout=1))
attempt("dns", lambda: socket.getaddrinfo("example.com", 443))
attempt("ipv6", lambda: socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
attempt("udp", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
attempt("raw", lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP))
attempt("netlink", lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW))
attempt("packet", lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW))
attempt("unix_datagram", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
attempt(
    "unix_postgres",
    lambda: socket.socket(socket.AF_UNIX).connect("/var/run/postgresql/.s.PGSQL.5432"),
)
"""
    )
    assert status is RunStatus.SUCCEEDED
    results = sink.results
    assert len(results) == 11
    assert "ALLOWED" not in results.values(), results


async def test_a_notebook_cannot_read_a_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The test writes a ``.env`` of its own: the checkout's may not exist (fresh clones,
    worktrees, CI)."""
    secrets_file = tmp_path / "dev-secrets.json"
    secrets_file.write_text(json.dumps({"defender": "fake-token-for-the-test"}))
    secrets_file.chmod(0o600)
    dotenv = tmp_path / ".env"
    dotenv.write_text("VIBESOAR_DB_PASSWORD=fake-password-for-the-test\n")
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", "postgresql://app:fake-password@db/vibesoar")
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", str(secrets_file))
    status, sink = await probe(
        f"""
import os

results["vibesoar_variables"] = ",".join(k for k in os.environ if k.startswith("VIBESOAR"))
results["database_url"] = os.environ.get("VIBESOAR_DATABASE_URL", "absent")
attempt("secrets_file", lambda: open({str(secrets_file)!r}).read())
attempt("dotenv", lambda: open({str(dotenv)!r}).read())
attempt("repository", lambda: os.listdir({str(ROOT)!r}))
attempt("parent_environment", lambda: open(f"/proc/{{os.getppid()}}/environ").read())
attempt("own_environment", lambda: open("/proc/self/environ").read())
attempt("home", lambda: os.listdir({str(Path.home())!r}))
attempt("passwd", lambda: open("/etc/passwd").read())
attempt("write_outside", lambda: open("/tmp/knots-escape.txt", "w").write("x"))
"""
    )
    assert status is RunStatus.SUCCEEDED
    results = sink.results
    assert results.pop("vibesoar_variables") == ""
    assert results.pop("database_url") == "absent"
    assert set(results.values()) == {"PermissionError"}, results


async def test_a_notebook_cannot_call_a_connector_or_start_a_process() -> None:
    status, sink = await probe(
        """
import os
import subprocess

attempt("import_connector_sdk", lambda: __import__("vibesoar_connector_sdk"))
attempt("import_mock_connectors", lambda: __import__("vibesoar_connectors_mock"))
attempt("import_worker", lambda: __import__("vibesoar_worker"))
attempt("import_database", lambda: __import__("vibesoar_db"))
attempt("subprocess", lambda: subprocess.run(["/usr/bin/true"], check=True))
attempt("fork", os.fork)
attempt("kill_worker", lambda: os.kill(os.getppid(), 0))
attempt("sdk_action", lambda: knots.run_action("endpoint.isolate", {}))
"""
    )
    assert status is RunStatus.SUCCEEDED
    assert "ALLOWED" not in sink.results.values(), sink.results


def test_the_sdk_offers_no_action() -> None:
    """Act notebooks reach an action only as ``knots.act.action``, in action mode. Beyond
    the flow calls the SDK offers the calls of the ADR 0021 notebook kinds (NB-010: reads,
    the cursor proposal, the query answer, dataset records) and of NB-035 (the queued
    records sent with their acceptance flags, the capability's own stored Gold read by
    key); none of them is an action."""
    calls = set(knots.__all__) - {
        "FlowError",
        "JsonObject",
        "Json",
        "NotebookRefused",
        "Fetched",
        "FrozenList",
        "FrozenMap",
        "Query",
        "SealedItem",
        "Tick",
    }
    assert not hasattr(knots, "run_action")
    assert not hasattr(knots, "action")
    assert calls == {
        "batch",
        "parameters",
        "emit_signal",
        "emit_entity",
        "emit_context_section",
        "emit_score",
        "emit_assessment",
        "emit_verdict",
        "emit_detection",
        "skip",
        "lookup_hosts",
        "lookup_service",
        "lookup_entity",
        "neighbours",
        "lookup_rulebase",
        "lookup_entitlements",
        "tick",
        "cursor",
        "fetch",
        "advance",
        "request",
        "answer",
        "read",
        "emit",
        "thaw",
        "flush",
        "gold_records",
        "gold_record",
    }


async def test_an_unknown_channel_operation_fails_the_run() -> None:
    status, sink = await probe(
        """
from knots import _backend

backend = _backend.current()
attempt("raw_action", lambda: backend._call({"op": "action", "actionId": "endpoint.isolate"}))
"""
    )
    assert status is RunStatus.FAILED
    assert sink.entities == []


def test_the_kernel_environment_is_an_allowlist(tmp_path: Path) -> None:
    keys = set(environment(tmp_path, tmp_path / "knots.sock", "token"))
    assert not {k for k in keys if k.startswith("VIBESOAR")}
    assert keys >= {"KNOTS_CHANNEL", "KNOTS_RUN_TOKEN", "HOME", "TMPDIR"}


async def test_the_memory_limit_stops_the_run() -> None:
    status, sink = await probe(
        "blob = bytearray(3 * 1024 * 1024 * 1024)\n", settings=SandboxSettings(memory_mb=512)
    )
    assert status is RunStatus.FAILED
    assert sink.entities == []


async def test_a_cell_timeout_stops_the_run() -> None:
    status, sink = await probe(
        "while True:\n    pass\n", settings=SandboxSettings(cell_timeout_seconds=2)
    )
    assert status is RunStatus.TIMED_OUT
    assert sink.entities == []


async def test_without_the_sandbox_nothing_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    """A confinement step that fails (here the resource limits) fails the run closed,
    before the first cell."""
    monkeypatch.setattr(SandboxSettings, "limits", lambda _self, _wall: Limits(open_files=10**9))
    data = notebook('knots_ran = True\nimport knots\nknots.skip("item-1")\n')
    sink = RunSink.for_batch([{"id": "item-1"}])
    execution = await execute_notebook(
        data,
        Notebook.parse(data),
        batch=[{"id": "item-1"}],
        parameters={},
        sink=sink,
        lookups=None,
        settings=SandboxSettings(),
    )
    assert execution.status is RunStatus.FAILED
    assert execution.error_summary == "SandboxUnavailable: limits"
    assert sink.outcomes == {}


async def test_an_error_summary_has_no_values() -> None:
    data = notebook("x = 1\n", "secret = 'IBAN CH00 0000 0000'\nraise ValueError(secret)\n")
    sink = RunSink.for_batch([])
    execution = await execute_notebook(
        data,
        Notebook.parse(data),
        batch=[],
        parameters={},
        sink=sink,
        lookups=None,
        settings=SandboxSettings(),
    )
    assert execution.status is RunStatus.FAILED
    assert execution.error_summary == "ValueError in cell 2, line 2"


async def test_parameters_arrive_through_the_channel_and_records_are_validated() -> None:
    data = notebook(
        "import knots\n"
        "for item in knots.batch():\n"
        "    knots.emit_entity({'id': f'device:{prefix}-{item[\"id\"]}', 'kind': 'device',"
        " 'displayName': prefix}, item=item['id'])\n"
        "knots.emit_entity({'id': 'not an id', 'kind': 'device', 'displayName': 'x'})\n",
        parameters="prefix = 'default'\n",
    )
    sink = RunSink.for_batch([{"id": "a1"}, {"id": "a2"}])
    execution = await execute_notebook(
        data,
        Notebook.parse(data),
        batch=[{"id": "a1"}, {"id": "a2"}],
        parameters={"prefix": "srv"},
        sink=sink,
        lookups=None,
        settings=SandboxSettings(),
    )
    assert execution.status is RunStatus.SUCCEEDED
    assert [e.id for e, _ in sink.entities] == ["device:srv-a1", "device:srv-a2"]
    assert (sink.accepted, sink.rejected, sink.reasons) == (2, 1, {"record_schema": 1})
    assert RecordKind.ENTITY.value == "entity"
    assert "_knots_parameters" in PARAMETERS_INJECTION
    assert os.environ.get("KNOTS_CHANNEL") is None


async def test_a_notebook_cannot_reach_another_process_through_scheduling_or_limits() -> None:
    """Review M1: resource limits and queued signals on the worker fail; scheduling and
    priority calls on it have no effect (the filter answers them without running them)."""
    before = (os.getpriority(os.PRIO_PROCESS, os.getpid()), os.sched_getaffinity(os.getpid()))
    status, sink = await probe(
        """
import ctypes
import os
import resource
import signal

parent = os.getppid()
libc = ctypes.CDLL(None, use_errno=True)


def raw(number, *args):
    if libc.syscall(number, *args) != 0:
        raise OSError(ctypes.get_errno(), "refused")


attempt("prlimit", lambda: resource.prlimit(parent, resource.RLIMIT_NOFILE, (1, 1)))
info = ctypes.create_string_buffer(128)
attempt("rt_sigqueueinfo", lambda: raw(129, parent, signal.SIGTERM, info))
attempt("rt_tgsigqueueinfo", lambda: raw(297, parent, parent, signal.SIGTERM, info))
attempt("setpriority_group", lambda: os.setpriority(os.PRIO_PGRP, 0, 19))
attempt("ioprio_user", lambda: raw(251, 3, 0, 0))
os.setpriority(os.PRIO_PROCESS, parent, 19)
os.sched_setaffinity(parent, {0})
raw(251, 1, parent, (3 << 13) | 7)
results["own_limit"] = str(resource.prlimit(0, resource.RLIMIT_NOFILE)[0] > 0)
"""
    )
    assert status is RunStatus.SUCCEEDED
    results = sink.results
    assert results.pop("own_limit") == "True"
    assert "ALLOWED" not in results.values(), results
    after = (os.getpriority(os.PRIO_PROCESS, os.getpid()), os.sched_getaffinity(os.getpid()))
    assert after == before


async def test_an_exception_named_after_a_value_is_summarised_as_error() -> None:
    """Review H2: the summary names built-in exception types only."""
    data = notebook(
        "class IBAN_CH9300762011623852957(Exception):\n    pass\n",
        "raise IBAN_CH9300762011623852957()\n",
    )
    sink = RunSink.for_batch([])
    execution = await execute_notebook(
        data,
        Notebook.parse(data),
        batch=[],
        parameters={},
        sink=sink,
        lookups=None,
        settings=SandboxSettings(),
    )
    assert execution.error_summary == "Error in cell 2, line 1"


async def test_a_run_has_a_budget_of_lookups() -> None:
    """Review M2: a flow that keeps looking things up is stopped."""
    data = notebook("import knots\nfor _ in range(1000):\n    knots.lookup_entity('device:a')\n")
    sink = RunSink.for_batch([])

    async def lookups(_what: object, _args: object) -> None:
        return None

    execution = await execute_notebook(
        data,
        Notebook.parse(data),
        batch=[],
        parameters={},
        sink=sink,
        lookups=lookups,
        settings=SandboxSettings(),
    )
    assert execution.status is RunStatus.FAILED
    assert execution.error_summary == "FlowError in cell 1, line 3"


async def test_the_test_runner_cannot_listen() -> None:
    """Review L4: the test process may not bind or listen on any socket."""
    test = b"""
import socket

import pytest


def test_bind_is_refused(tmp_path) -> None:
    with pytest.raises(PermissionError):
        socket.socket(socket.AF_UNIX).bind(str(tmp_path / "s"))
    with pytest.raises(PermissionError):
        socket.socket(socket.AF_UNIX).bind("\\0abstract-knots")
"""
    from vibesoar_worker.flows.sandbox import run_flow_test

    outcome = await run_flow_test(notebook("x = 1\n"), test, settings=SandboxSettings())
    assert outcome.report is not None
    assert outcome.report["passed"] is True, outcome.report
