"""Measure long-lived sandboxed kernels (NB-003, ADR 0021 section 4).

Each kernel is started exactly as ``vibesoar_worker.flows.sandbox`` starts a flow's
kernel: ``python -I -m knots.sandbox run <config>`` through the same kernel manager (zmq
over Unix sockets, the process's one zmq context, no heartbeat channel), with the same
``environment`` (empty plus the allowlist), the same ``Config`` (``RLIMIT_AS``, CPU, file
size, open files; Landlock on the default read paths; seccomp) and the same release of
every descriptor at the end. Nothing of the worker is changed: this module imports what
exists and adds a keep-alive loop of its own.

**The keep-alive loop** is one notebook cell, executed once through nbclient (output
discarded, no cell timeout). It greets the host over the kernel's SDK channel (one Unix
socket per kernel, connected by the sandbox launcher before any notebook code) and then
answers ticks until the host says ``stop``:

- host -> kernel ``{"op": "tick", "n": <n>, "request": null | "alerts_v2"}``;
- with a request, kernel -> host ``{"op": "request", "name": "alerts_v2"}`` and the host
  answers with one sealed page (500 items of 3 KiB, already shaped as ``ConnectorEvent``
  with its SHA-256, ND2 and ND3);
- kernel -> host ``{"op": "done", "n": <n>, "events": [...]}``: id, kind, time and entity
  ids of every item, what the intake needs to commit the batch (ND5).

The kernel asks and the host answers, strictly in turn, as in ``knots.protocol``. A tick's
round trip is measured on the host from writing the tick to reading ``done``.

**Today's fetch** of the same page: ``DeclarativeConnector.fetch_events`` on the shipped
``defender-xdr`` definition (page size 500), against a local HTTP server in a separate
process that answers with the same 500 items in the product's wire format.

Modes (``python kernel_bench.py <mode>``; the result is one JSON object on stdout, the
progress goes to stderr; counts, sizes and times only, never a record):

- ``measure``: 35 kernels (17 intake, 12 requests, 6 Gold), cold starts, memory idle and
  after 1,000 ticks, idle CPU, tick latencies, today's fetch, the leftover check;
- ``growth``: 35 kernels ticked every 5 s for ``--seconds`` (3600), RSS, PSS and open
  descriptors sampled every minute, the leftover check;
- ``quick``: three kernels and short series, for the ``benchmark`` test.
"""

import argparse
import asyncio
import contextlib
import gc
import hashlib
import json
import math
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import nbformat
import zmq
from knots.protocol import Mode
from knots.sandbox import Config, default_read_paths, landlock_abi
from nbformat import NotebookNode

from vibesoar_worker.flows.metrics import open_fds
from vibesoar_worker.flows.sandbox import (
    SandboxSettings,
    _DiscardingClient,
    _kernel_manager,
    _kernel_pid,
    _KernelManager,
    _release,
    environment,
    kernel_context,
    private_directory,
)

KINDS: Final = (("intake", 17), ("requests", 12), ("gold", 6))
"""ADR 0021 section 4 and its amendment: 17 intake kernels, at most 12 request kernels,
one Gold kernel per capability with data (6)."""
PAGE_ITEMS: Final = 500
ITEM_BYTES: Final = 3 * 1024
REQUEST: Final = "alerts_v2"
LINE_LIMIT: Final = 8 * 1024 * 1024
TICK_TIMEOUT: Final = 10.0
"""Today's fetch timeout of the signal intake (the runner's call timeout)."""
WARM_UP: Final = 5
"""The first samples of every latency series are not counted."""
MiB: Final = 1024 * 1024
AT: Final = datetime(2026, 11, 5, 9, 0, tzinfo=UTC)

LOOP_CELL: Final = """\
import json as _json
import os as _os
import socket as _socket

_channel = _socket.socket(fileno=int(_os.environ["KNOTS_CHANNEL_FD"]))
_channel.setblocking(True)
_lines = _channel.makefile("rb")


def _call(message):
    _channel.sendall(_json.dumps(message, separators=(",", ":")).encode() + b"\\n")
    line = _lines.readline(8 * 1024 * 1024)
    if not line.endswith(b"\\n"):
        raise RuntimeError("channel")
    return _json.loads(line)


_command = _call({"op": "hello", "token": _os.environ["KNOTS_RUN_TOKEN"]})
while _command.get("op") == "tick":
    _events = []
    if _command.get("request"):
        _page = _call({"op": "request", "name": _command["request"]})
        for _item in _page["items"]:
            _events.append(
                {
                    "id": _item["id"],
                    "kind": _item["kind"],
                    "occurredAt": _item["occurredAt"],
                    "entityIds": _item["entityIds"],
                }
            )
        del _page
    _command = _call({"op": "done", "n": _command["n"], "events": _events})
"""


def log(message: str) -> None:
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] {message}\n")
    sys.stderr.flush()


def _alert(number: int) -> dict[str, object]:
    """A fictional Defender XDR alert: documentation addresses, ``.example`` names."""
    return {
        "id": f"da-bench-{number:06d}",
        "title": "Suspicious sign-in followed by mailbox rule creation",
        "severity": "medium",
        "status": "new",
        "category": "InitialAccess",
        "createdDateTime": (AT - timedelta(seconds=number)).isoformat(),
        "evidence": [
            {"type": "device", "deviceDnsName": "laptop-zh-0412.corp.example"},
            {"type": "ip", "ipAddress": f"203.0.113.{number % 250 + 1}"},
            {"type": "user", "userPrincipalName": "user.bench@privatbank.example"},
        ],
        "pad": "",
    }


def padded(payload: dict[str, object], size: int) -> dict[str, object]:
    filler = size - len(json.dumps(payload, separators=(",", ":")).encode())
    return {**payload, "pad": "x" * max(0, filler)}


def event_annotation(number: int) -> dict[str, object]:
    return {
        "id": f"defender-xdr:da-bench-{number:06d}",
        "kind": "alert",
        "occurredAt": (AT - timedelta(seconds=number)).isoformat(),
        "entityIds": ["device:LAPTOP-ZH-0412", f"ip:203.0.113.{number % 250 + 1}"],
    }


def sealed_items(count: int = PAGE_ITEMS, size: int = ITEM_BYTES) -> list[dict[str, object]]:
    """The page as the broker hands it to a kernel after sealing (ND2, ND3): the mapped
    event with its payload and the payload's SHA-256; each item about ``size`` bytes."""
    items: list[dict[str, object]] = []
    for number in range(count):
        head = event_annotation(number)
        payload = padded(_alert(number), size - 300)
        raw = json.dumps(payload, separators=(",", ":")).encode()
        items.append({**head, "sha256": hashlib.sha256(raw).hexdigest(), "payload": payload})
    return items


def page_line(items: Sequence[dict[str, object]]) -> bytes:
    return json.dumps({"ok": True, "items": list(items)}, separators=(",", ":")).encode() + b"\n"


def wire_page(count: int = PAGE_ITEMS, size: int = ITEM_BYTES) -> bytes:
    """The same items in Defender XDR's wire format, as the mock world serves them."""
    value = [
        {**padded(_alert(n), size - 260), "@knots.event": event_annotation(n)} for n in range(count)
    ]
    return json.dumps({"value": value}, separators=(",", ":")).encode()


def percentile(values: Sequence[float], share: float) -> float:
    """Nearest rank."""
    ordered = sorted(values)
    rank = max(1, math.ceil(share * len(ordered)))
    return ordered[rank - 1]


def summary_ms(values: Sequence[float]) -> dict[str, float | int]:
    return {
        "n": len(values),
        "p50": round(percentile(values, 0.50) * 1000, 2),
        "p95": round(percentile(values, 0.95) * 1000, 2),
        "p99": round(percentile(values, 0.99) * 1000, 2),
        "max": round(max(values) * 1000, 2),
    }


CLOCK_TICKS: Final = os.sysconf("SC_CLK_TCK")


@dataclass(frozen=True)
class ProcSample:
    rss_bytes: int
    pss_bytes: int
    swap_bytes: int
    anon_bytes: int
    """``RssAnon``: the private heap. RSS also counts shared library pages in full, which
    the host may reclaim under pressure; a leak shows here and in PSS."""
    fds: int
    threads: int
    cpu_seconds: float


def _kib(text: str, key: str) -> int:
    for line in text.splitlines():
        if line.startswith(key):
            return int(line.split()[1]) * 1024
    return 0


def proc_sample(pid: int) -> ProcSample:
    base = Path(f"/proc/{pid}")
    status = (base / "status").read_text()
    rollup = (base / "smaps_rollup").read_text()
    fields = (base / "stat").read_text().rsplit(")", 1)[1].split()
    threads = next(int(x.split()[1]) for x in status.splitlines() if x.startswith("Threads:"))
    return ProcSample(
        rss_bytes=_kib(status, "VmRSS:"),
        swap_bytes=_kib(status, "VmSwap:"),
        anon_bytes=_kib(status, "RssAnon:"),
        pss_bytes=_kib(rollup, "Pss:"),
        fds=len(os.listdir(base / "fd")),
        threads=threads,
        cpu_seconds=(int(fields[11]) + int(fields[12])) / CLOCK_TICKS,
    )


def alive(pid: int) -> bool:
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except OSError:
        return False
    return state != "Z"


class BenchError(RuntimeError):
    """The kernel did not follow the loop's protocol."""


type Stream = tuple[asyncio.StreamReader, asyncio.StreamWriter]


@dataclass
class Kernel:
    name: str
    kind: str
    settings: SandboxSettings
    pid: int | None = None
    workdir: Path | None = None
    landlock_abi: int | None = None
    ticks: int = 0
    _stack: contextlib.AsyncExitStack = field(default_factory=contextlib.AsyncExitStack)
    _stream: Stream | None = None
    _cell: "asyncio.Task[NotebookNode] | None" = None

    async def start(self) -> float:
        """Start the kernel and answer its first (empty) tick; the seconds it took."""
        started = time.perf_counter()
        stack = self._stack
        workdir = await stack.enter_async_context(private_directory())
        self.workdir = workdir
        socket_path = workdir / "knots.sock"
        connected: asyncio.Future[Stream] = asyncio.get_running_loop().create_future()

        async def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            """Exactly one client, as the worker's Channel."""
            already_has_its_one_client = connected.done()
            if already_has_its_one_client:
                writer.close()
                return
            connected.set_result((reader, writer))

        server = await asyncio.start_unix_server(accept, path=str(socket_path), limit=LINE_LIMIT)
        socket_path.chmod(0o600)
        stack.push_async_callback(self._close, server)
        config = Config(
            mode=Mode.RUN,
            workdir=str(workdir),
            read_paths=tuple(default_read_paths()),
            limits=self.settings.limits(self.settings.run_timeout_seconds),
            connection_file=str(workdir / "kernel.json"),
        )
        config_path = workdir / "sandbox.json"
        config_path.write_text(config.to_json(), encoding="utf-8")
        km: _KernelManager = _kernel_manager(
            workdir, [sys.executable, "-I", "-m", "knots.sandbox", "run", str(config_path)]
        )
        nb: NotebookNode = getattr(nbformat.v4, "new_notebook")()  # noqa: B009 - untyped
        nb.cells = [getattr(nbformat.v4, "new_code_cell")(LOOP_CELL)]  # noqa: B009 - untyped
        client = _DiscardingClient(
            nb,
            km=km,
            timeout=None,
            startup_timeout=int(self.settings.startup_timeout_seconds),
            allow_errors=False,
            interrupt_on_timeout=False,
            record_timing=False,
            store_widget_state=False,
            shutdown_kernel="immediate",
        )
        stack.push_async_callback(_release, km, client)
        token = secrets.token_urlsafe(32)
        await stack.enter_async_context(
            client.async_setup_kernel(
                env=environment(workdir, socket_path, token),
                cwd=str(workdir),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        )
        self.pid = _kernel_pid(km)
        self._stream = await asyncio.wait_for(connected, 5.0)
        ready = await self._read()
        if ready.get("op") != "sandbox" or ready.get("status") != "ready":
            raise BenchError("sandbox_unavailable")
        abi = ready.get("landlockAbi")
        self.landlock_abi = abi if isinstance(abi, int) else None
        self._cell = asyncio.create_task(client.async_execute_cell(nb.cells[0], 0))
        hello = await self._read()
        if hello.get("op") != "hello" or hello.get("token") != token:
            raise BenchError("hello")
        await self.tick(None, 0)
        return time.perf_counter() - started

    async def _close(self, server: asyncio.Server) -> None:
        if self._stream is not None:
            writer = self._stream[1]
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        server.close()
        with contextlib.suppress(Exception):
            await server.wait_closed()

    async def _read(self) -> dict[str, object]:
        if self._stream is None:
            raise BenchError("not_connected")
        line = await asyncio.wait_for(self._stream[0].readline(), TICK_TIMEOUT)
        if not line.endswith(b"\n"):
            raise BenchError("channel_closed")
        message = json.loads(line)
        if not isinstance(message, dict):
            raise BenchError("not_an_object")
        return {str(k): v for k, v in message.items()}

    async def _write(self, data: bytes) -> None:
        if self._stream is None:
            raise BenchError("not_connected")
        writer = self._stream[1]
        writer.write(data)
        await writer.drain()

    async def tick(self, page: bytes | None, expected: int) -> float:
        """One tick; with ``page`` the kernel requests it and maps every item."""
        self.ticks += 1
        number = self.ticks
        started = time.perf_counter()
        command = {"op": "tick", "n": number, "request": REQUEST if page is not None else None}
        await self._write(json.dumps(command).encode() + b"\n")
        message = await self._read()
        if page is not None:
            if message.get("op") != "request" or message.get("name") != REQUEST:
                raise BenchError("request")
            await self._write(page)
            message = await self._read()
        events = message.get("events")
        if message.get("op") != "done" or message.get("n") != number:
            raise BenchError("done")
        if not isinstance(events, list) or len(events) != expected:
            raise BenchError("events")
        return time.perf_counter() - started

    def sample(self) -> ProcSample:
        if self.pid is None:
            raise BenchError("no_pid")
        return proc_sample(self.pid)

    async def stop(self) -> None:
        with contextlib.suppress(Exception):
            if self._stream is not None and self._cell is not None and not self._cell.done():
                await self._write(b'{"op":"stop"}\n')
                await asyncio.wait_for(asyncio.shield(self._cell), 5.0)
        if self._cell is not None and not self._cell.done():
            self._cell.cancel()
            with contextlib.suppress(BaseException):
                await self._cell
        await self._stack.aclose()


@dataclass
class Pool:
    kernels: list[Kernel] = field(default_factory=list)
    cold_starts: list[float] = field(default_factory=list)
    stopped_pids: list[int] = field(default_factory=list)
    workdirs: list[Path] = field(default_factory=list)

    async def start(self, kinds: Sequence[tuple[str, int]], settings: SandboxSettings) -> None:
        for kind, count in kinds:
            for index in range(count):
                kernel = Kernel(f"{kind}-{index + 1:02d}", kind, settings)
                self.kernels.append(kernel)
                self.cold_starts.append(await kernel.start())
                if kernel.workdir is not None:
                    self.workdirs.append(kernel.workdir)
        log(f"{len(self.kernels)} kernels started")

    async def stop(self) -> None:
        for kernel in self.kernels:
            if kernel.pid is not None:
                self.stopped_pids.append(kernel.pid)
            await kernel.stop()
        self.kernels = []

    def memory(self) -> dict[str, object]:
        samples = {k.name: k.sample() for k in self.kernels}
        by_kind: dict[str, dict[str, float]] = {}
        for kind, _count in KINDS:
            of_kind = [
                s for k, s in zip(self.kernels, samples.values(), strict=True) if k.kind == kind
            ]
            if of_kind:
                by_kind[kind] = {
                    "kernels": len(of_kind),
                    "pssMiBMean": round(sum(s.pss_bytes for s in of_kind) / len(of_kind) / MiB, 1),
                    "rssMiBMean": round(sum(s.rss_bytes for s in of_kind) / len(of_kind) / MiB, 1),
                }
        values = list(samples.values())
        return {
            "kernels": len(values),
            "pssMiBTotal": round(sum(s.pss_bytes for s in values) / MiB, 1),
            "rssMiBTotal": round(sum(s.rss_bytes for s in values) / MiB, 1),
            "pssMiBMax": round(max(s.pss_bytes for s in values) / MiB, 1),
            "rssMiBMax": round(max(s.rss_bytes for s in values) / MiB, 1),
            "pssMiBMin": round(min(s.pss_bytes for s in values) / MiB, 1),
            "rssMiBMin": round(min(s.rss_bytes for s in values) / MiB, 1),
            "swapMiBTotal": round(sum(s.swap_bytes for s in values) / MiB, 1),
            "fdsPerKernel": sorted({s.fds for s in values}),
            "threadsPerKernel": sorted({s.threads for s in values}),
            "cpuSecondsMax": round(max(s.cpu_seconds for s in values), 2),
            "byKind": by_kind,
            "perKernel": {
                name: {
                    "pssMiB": round(s.pss_bytes / MiB, 1),
                    "rssMiB": round(s.rss_bytes / MiB, 1),
                }
                for name, s in samples.items()
            },
        }

    def cpu_seconds(self) -> float:
        return sum(k.sample().cpu_seconds for k in self.kernels)


def leftovers(pool: Pool, host_fds_before: int | None) -> list[str]:
    """What the run left behind: a live kernel process, a private directory (with its
    sockets), descriptors of this process; empty when everything was given back."""
    gc.collect()
    found = [f"process:{pid}" for pid in pool.stopped_pids if alive(pid)]
    found += [f"directory:{path.name}" for path in pool.workdirs if path.exists()]
    after = open_fds()
    if host_fds_before is not None and after is not None and after > host_fds_before:
        found.append(f"host_fds:+{after - host_fds_before}")
    return found


SERVER: Final = """\
import http.server, sys
body = open(sys.argv[1], "rb").read()
health = b'{"status":"ok"}'
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        data = health if self.path.split("?")[0].endswith("/health") else body
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, *args):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
print(server.server_address[1], flush=True)
server.serve_forever()
"""


def connectors_dir() -> Path:
    configured = os.environ.get("VIBESOAR_CONNECTOR_BASELINE_DIR")
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[2] / "connectors"


async def fetch_baseline(samples: int) -> dict[str, object]:
    """``DeclarativeConnector.fetch_events`` of one 500-item page, as the signal intake
    calls it today, against a local server in its own process."""
    from vibesoar_connector_sdk import DevFileSecretsProvider
    from vibesoar_connector_sdk.broker import (
        ConnectorInstance,
        DeclarativeConnector,
        EgressPolicy,
        RequestBroker,
    )
    from vibesoar_connector_sdk.content import read_directory
    from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
    from vibesoar_contracts.connector_content import ConnectorRole

    scratch = Path(tempfile.mkdtemp(prefix="knots-bench-fetch-"))
    process: asyncio.subprocess.Process | None = None
    transports: list[HttpTransport] = []
    try:
        body = scratch / "page.json"
        body.write_bytes(wire_page())
        secrets_file = scratch / "secrets.json"
        fd = os.open(secrets_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"defender-xdr/api-token": secrets.token_urlsafe(24)}, handle)
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-c",
            SERVER,
            str(body),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )
        if process.stdout is None:
            raise BenchError("server")
        port = int(await asyncio.wait_for(process.stdout.readline(), 10.0))
        base_url = f"http://127.0.0.1:{port}"
        compiled = read_directory(connectors_dir() / "defender-xdr").compile().compiled
        provider = DevFileSecretsProvider(secrets_file)
        http = HttpTransport(
            base_url,
            provider,
            service="defender-xdr",
            policy=HttpPolicy(max_retries=0, timeout_seconds=TICK_TIMEOUT),
            egress=EgressPolicy(["127.0.0.0/8"]),
        )
        transports.append(http)
        instance = ConnectorInstance(
            connector_id="defender-xdr",
            base_url=base_url,
            attributes={"tenant": "prod"},
            secret_refs={"api-token": "defender-xdr/api-token"},
        )
        broker = RequestBroker(instance, compiled, provider, http)
        connector = DeclarativeConnector(compiled, broker, role=ConnectorRole.SOURCE)
        times: list[float] = []
        for _ in range(samples + WARM_UP):
            started = time.perf_counter()
            events = await connector.fetch_events(AT - timedelta(hours=1))
            times.append(time.perf_counter() - started)
            if len(events) != PAGE_ITEMS:
                raise BenchError("fetch")
        return {"pageBytes": body.stat().st_size, "fetch": summary_ms(times[WARM_UP:])}
    finally:
        for transport in transports:
            await transport.aclose()
        if process is not None:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
        shutil.rmtree(scratch, ignore_errors=True)


async def series(
    kernels: Sequence[Kernel], ticks: int, page: bytes | None, expected: int
) -> list[float]:
    """``ticks`` ticks on each kernel in turn (the others idle), warm-up not counted."""
    times: list[float] = []
    for kernel in kernels:
        for index in range(ticks + WARM_UP):
            elapsed = await kernel.tick(page, expected)
            if index >= WARM_UP:
                times.append(elapsed)
    return times


async def ticks_each(kernels: Sequence[Kernel], ticks: int, page: bytes, parallel: int) -> float:
    gate = asyncio.Semaphore(parallel)

    async def run(kernel: Kernel) -> None:
        async with gate:
            for _ in range(ticks):
                await kernel.tick(page, PAGE_ITEMS)

    started = time.perf_counter()
    await asyncio.gather(*(run(k) for k in kernels))
    return time.perf_counter() - started


async def burst(kernels: Sequence[Kernel], rounds: int, page: bytes) -> list[float]:
    """Every kernel ticks at the same moment (aligned polls), ``rounds`` times."""
    times: list[float] = []
    for _ in range(rounds):
        times += await asyncio.gather(*(k.tick(page, PAGE_ITEMS) for k in kernels))
        await asyncio.sleep(0.5)
    return times


def machine() -> dict[str, object]:
    cpu_max = Path("/sys/fs/cgroup/cpu.max")
    memory_max = Path("/sys/fs/cgroup/memory.max")
    model = next(
        (
            line.split(":", 1)[1].strip()
            for line in Path("/proc/cpuinfo").read_text().splitlines()
            if line.startswith("model name")
        ),
        "unknown",
    )
    return {
        "kernelRelease": os.uname().release,
        "cpuModel": model,
        "onlineCpus": os.cpu_count(),
        "cgroupCpuMax": cpu_max.read_text().strip() if cpu_max.exists() else None,
        "cgroupMemoryMax": memory_max.read_text().strip() if memory_max.exists() else None,
        "loadAverage": [round(x, 2) for x in os.getloadavg()],
        "landlockAbi": landlock_abi(),
        "python": sys.version.split()[0],
    }


def limits(settings: SandboxSettings) -> dict[str, int]:
    applied = settings.limits(settings.run_timeout_seconds)
    return {
        "memoryBytes": applied.memory_bytes,
        "cpuSeconds": applied.cpu_seconds,
        "fileBytes": applied.file_bytes,
        "openFiles": applied.open_files,
    }


def warm_zmq_context() -> None:
    """The process's one zmq context (``kernel_context``) lives as long as the process,
    and libzmq opens its I/O and reaper threads' descriptors with the first socket. Open
    one and close it before the descriptor baseline, so only what the kernels hold is
    compared."""
    probe = kernel_context().socket(zmq.PAIR)
    probe.close(linger=0)


Phase = Callable[[Pool, SandboxSettings], Awaitable[dict[str, object]]]


async def with_pool(kinds: Sequence[tuple[str, int]], body: Phase) -> dict[str, object]:
    settings = SandboxSettings()
    warm_zmq_context()
    host_fds = open_fds()
    host_before = proc_sample(os.getpid())
    pool = Pool()
    result: dict[str, object] = {"machine": machine(), "limits": limits(settings)}
    try:
        await pool.start(kinds, settings)
        result["landlockAbiOfKernels"] = sorted(
            {k.landlock_abi for k in pool.kernels if k.landlock_abi}
        )
        after_start = open_fds()
        if host_fds is not None and after_start is not None:
            result["hostFdsPerKernel"] = round((after_start - host_fds) / len(pool.kernels), 1)
        host_after = proc_sample(os.getpid())
        result["hostRssMiBPerKernel"] = round(
            (host_after.rss_bytes - host_before.rss_bytes) / len(pool.kernels) / MiB, 2
        )
        result["coldStart"] = summary_ms(pool.cold_starts)
        result.update(await body(pool, settings))
    finally:
        await pool.stop()
        result["leftovers"] = leftovers(pool, host_fds)
        result["machineAfter"] = {"loadAverage": [round(x, 2) for x in os.getloadavg()]}
    return result


async def measure_body(
    pool: Pool,
    *,
    settle: float,
    idle_window: float,
    empty_ticks: int,
    page_ticks: int,
    thousand: int,
    fetches: int,
    burst_rounds: int,
) -> dict[str, object]:
    page = page_line(sealed_items())
    kernels = pool.kernels
    out: dict[str, object] = {"pageLineBytes": len(page)}
    await asyncio.sleep(settle)
    out["memoryIdle"] = pool.memory()
    log("idle memory sampled; idle CPU window")
    before, started = pool.cpu_seconds(), time.perf_counter()
    await asyncio.sleep(idle_window)
    used, wall = pool.cpu_seconds() - before, time.perf_counter() - started
    out["idleCpu"] = {
        "windowSeconds": round(wall, 1),
        "cpuSeconds": round(used, 3),
        "percentOfOneVcpu": round(100 * used / wall, 3),
    }
    log("empty ticks")
    out["tickEmpty"] = summary_ms(await series(kernels, empty_ticks, None, 0))
    log("500-item ticks")
    out["tickPage"] = summary_ms(await series(kernels, page_ticks, page, PAGE_ITEMS))
    log("today's fetch")
    out.update(await fetch_baseline(fetches))
    if burst_rounds:
        log("aligned burst of the intake kernels")
        intake = [k for k in kernels if k.kind == "intake"]
        out["tickPageBurst"] = {
            "kernels": len(intake),
            **summary_ms(await burst(intake, burst_rounds, page)),
        }
    log(f"{thousand} ticks with a page on every kernel")
    seconds = await ticks_each(kernels, thousand, page, parallel=4)
    out["thousandTicks"] = {"ticksPerKernel": thousand, "seconds": round(seconds, 1)}
    await asyncio.sleep(settle)
    out["memoryAfterTicks"] = pool.memory()
    out["ticksPerKernel"] = sorted({k.ticks for k in kernels})
    return out


async def growth_body(
    pool: Pool, *, seconds: float, interval: float, sample_every: float, warm_up: float
) -> dict[str, object]:
    """The memory growth of the pool's kernels under steady calls. A page swapped out
    leaves RSS without being freed, so the footprint's growth counts RSS plus swap."""
    page = page_line(sealed_items())
    kernels = pool.kernels
    stop_at = time.monotonic() + warm_up + seconds
    errors: list[str] = []
    latencies: list[float] = []

    async def ticker(kernel: Kernel, offset: float) -> None:
        await asyncio.sleep(offset)
        next_at = time.monotonic()
        while time.monotonic() < stop_at:
            try:
                latencies.append(await kernel.tick(page, PAGE_ITEMS))
            except (BenchError, TimeoutError) as error:
                errors.append(f"{kernel.name}:{type(error).__name__}:{error}")
                return
            next_at += interval
            await asyncio.sleep(max(0.0, next_at - time.monotonic()))

    tasks = [
        asyncio.create_task(ticker(k, interval * i / len(kernels))) for i, k in enumerate(kernels)
    ]
    await asyncio.sleep(warm_up)
    baseline = {k.name: k.sample() for k in kernels}
    host_start = proc_sample(os.getpid())
    timeline: list[dict[str, object]] = []
    started = time.monotonic()
    while time.monotonic() < stop_at:
        await asyncio.sleep(min(sample_every, max(0.0, stop_at - time.monotonic())))
        now = {k.name: k.sample() for k in kernels if k.pid is not None and alive(k.pid)}
        timeline.append(
            {
                "minute": round((time.monotonic() - started) / 60, 1),
                "rssMiBTotal": round(sum(s.rss_bytes for s in now.values()) / MiB, 1),
                "pssMiBTotal": round(sum(s.pss_bytes for s in now.values()) / MiB, 1),
                "swapMiBTotal": round(sum(s.swap_bytes for s in now.values()) / MiB, 1),
                "anonMiBTotal": round(sum(s.anon_bytes for s in now.values()) / MiB, 1),
                "fdsTotal": sum(s.fds for s in now.values()),
                "hostRssMiB": round(proc_sample(os.getpid()).rss_bytes / MiB, 1),
                "hostFds": proc_sample(os.getpid()).fds,
                "kernelsAlive": len(now),
            }
        )
        log(f"growth sample {timeline[-1]}")
    await asyncio.gather(*tasks)
    end = {k.name: k.sample() for k in kernels}
    rss_growth = {
        n: (end[n].rss_bytes - b.rss_bytes) / b.rss_bytes
        for n, b in baseline.items()
        if b.rss_bytes
    }
    anon_growth = {
        n: (end[n].anon_bytes + end[n].swap_bytes - b.anon_bytes - b.swap_bytes)
        / (b.anon_bytes + b.swap_bytes)
        for n, b in baseline.items()
        if b.anon_bytes
    }
    pss_growth = {
        n: (end[n].pss_bytes - b.pss_bytes) / b.pss_bytes
        for n, b in baseline.items()
        if b.pss_bytes
    }
    footprint_growth = {
        n: (end[n].rss_bytes + end[n].swap_bytes - b.rss_bytes - b.swap_bytes)
        / (b.rss_bytes + b.swap_bytes)
        for n, b in baseline.items()
        if b.rss_bytes
    }
    fd_growth = {n: end[n].fds - b.fds for n, b in baseline.items()}
    return {
        "seconds": seconds,
        "intervalSeconds": interval,
        "warmUpSeconds": warm_up,
        "ticksPerKernel": sorted({k.ticks for k in kernels}),
        "errors": errors,
        "tickPage": summary_ms(latencies) if latencies else None,
        "rssMiBTotalStart": round(sum(b.rss_bytes for b in baseline.values()) / MiB, 1),
        "rssMiBTotalEnd": round(sum(s.rss_bytes for s in end.values()) / MiB, 1),
        "pssMiBTotalStart": round(sum(b.pss_bytes for b in baseline.values()) / MiB, 1),
        "pssMiBTotalEnd": round(sum(s.pss_bytes for s in end.values()) / MiB, 1),
        "rssGrowthMaxPercent": round(100 * max(rss_growth.values()), 2),
        "rssGrowthMeanPercent": round(100 * sum(rss_growth.values()) / len(rss_growth), 2),
        "rssPlusSwapGrowthMaxPercent": round(100 * max(footprint_growth.values()), 2),
        "anonPlusSwapGrowthMaxPercent": round(100 * max(anon_growth.values()), 2),
        "pssGrowthMaxPercent": round(100 * max(pss_growth.values()), 2),
        "swapMiBTotalStart": round(sum(b.swap_bytes for b in baseline.values()) / MiB, 1),
        "swapMiBTotalEnd": round(sum(s.swap_bytes for s in end.values()) / MiB, 1),
        "fdGrowthMax": max(fd_growth.values()),
        "fdsPerKernelStart": sorted({b.fds for b in baseline.values()}),
        "fdsPerKernelEnd": sorted({s.fds for s in end.values()}),
        "cpuSecondsPerKernelMax": round(max(s.cpu_seconds for s in end.values()), 2),
        "hostRssMiBStart": round(host_start.rss_bytes / MiB, 1),
        "hostFdsStart": host_start.fds,
        "timeline": timeline,
    }


async def measure(args: argparse.Namespace) -> dict[str, object]:
    async def body(pool: Pool, _settings: SandboxSettings) -> dict[str, object]:
        return await measure_body(
            pool,
            settle=10.0,
            idle_window=60.0,
            empty_ticks=100,
            page_ticks=20,
            thousand=1000,
            fetches=200,
            burst_rounds=10,
        )

    return {"mode": "measure", **await with_pool(KINDS, body)}


async def quick(args: argparse.Namespace) -> dict[str, object]:
    async def body(pool: Pool, _settings: SandboxSettings) -> dict[str, object]:
        return await measure_body(
            pool,
            settle=2.0,
            idle_window=5.0,
            empty_ticks=40,
            page_ticks=5,
            thousand=20,
            fetches=10,
            burst_rounds=0,
        )

    return {"mode": "quick", **await with_pool((("intake", 1), ("requests", 1), ("gold", 1)), body)}


async def growth(args: argparse.Namespace) -> dict[str, object]:
    seconds = float(args.seconds)

    async def body(pool: Pool, _settings: SandboxSettings) -> dict[str, object]:
        return await growth_body(
            pool, seconds=seconds, interval=5.0, sample_every=60.0, warm_up=60.0
        )

    return {"mode": "growth", **await with_pool(KINDS, body)}


MODES: Final = {"measure": measure, "quick": quick, "growth": growth}


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("mode", choices=sorted(MODES))
    parser.add_argument("--seconds", type=float, default=3600.0, help="growth: duration")
    args = parser.parse_args(argv)
    result = asyncio.run(MODES[args.mode](args))
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 1 if result.get("leftovers") else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
