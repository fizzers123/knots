"""Run a flow notebook, or its test, in the sandbox (ADR 0011).

Each run gets a private directory (mode 0700) under the system temp directory, removed
afterwards. Its kernel is a separate process started by ``nbclient`` through
``python -I -m knots.sandbox run <config>``, which confines itself before any flow code
runs (``knots.sandbox``: resource limits, Landlock, seccomp, self check) and reports
``ready`` on the channel. Without that report the run does not start (fail closed).

- **Environment:** empty plus :func:`environment`: the channel path and run token,
  locale, the private directory as ``HOME`` and ``TMPDIR``. No ``VIBESOAR_*`` variable,
  database URL or connector credential reaches the kernel.
- **Limits:** a timeout per cell and per run (the kernel is killed when either expires),
  a memory limit (address space) and a CPU limit on the kernel process.
- **No record contents:** kernel output is dropped as each message arrives (never
  collected), messages from the kernel are capped at 1 MiB, tracebacks go nowhere. An
  error is summarised as exception type, cell and line (:func:`error_summary`), never
  with values.
- **Nothing outlives a run** (``bf-flow-fd-leak``): every descriptor a run opens (channel,
  zmq sockets, connection file, private directory) is closed in ``finally``, also on a
  timeout, a failure or a cancellation. All runs share one zmq context per process
  (:func:`kernel_context`); the kernel client runs without a heartbeat thread (the kernel
  manager polls the process instead). A run is refused as ``SandboxUnavailable:
  fd_budget`` when the process is close to its descriptor limit (``metrics``).

:func:`sandbox_command`, :func:`write_sandbox_config` and :func:`kill_process_group` are
shared with the kernel host (NB-014); the run and test modes here do not use them.
"""

import asyncio
import atexit
import builtins
import contextlib
import errno
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

import nbformat
import zmq
import zmq.asyncio
from jupyter_client.asynchronous.client import AsyncKernelClient
from jupyter_client.kernelspec import KernelSpec
from jupyter_client.manager import AsyncKernelManager
from knots.notebook import Notebook
from knots.protocol import CHANNEL_PATH_ENV, RUN_TOKEN_ENV, Mode
from knots.sandbox import Config, Limits, default_read_paths
from nbclient import NotebookClient
from nbclient.exceptions import CellExecutionError, CellTimeoutError, DeadKernelError
from nbformat import NotebookNode
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from traitlets import default

from vibesoar_worker.flows.channel import (
    Channel,
    JsonObject,
    LookupHandler,
    RecordPort,
    RecordSink,
)
from vibesoar_worker.flows.metrics import fd_budget_refusal

PARAMETERS_INJECTION: Final = (
    "import knots as _knots_parameters\n"
    "globals().update(_knots_parameters.parameters())\n"
    "del _knots_parameters\n"
)
"""Set after the ``parameters`` cell. The values come over the channel, already checked
against the cell's names and types; nothing is pasted into code."""
EXCEPTION_NAMES: Final = frozenset(
    {n for n, o in vars(builtins).items() if isinstance(o, type) and issubclass(o, BaseException)}
    | {"FlowError", "KnotsFlowError"}
)
"""The exception types an error summary may name; any other is ``Error`` (review H2)."""
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CELL_LINE = re.compile(r"Cell In\[\d+\], line (\d+)")
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,80}$")


class SandboxSettings(BaseSettings):
    """``VIBESOAR_FLOWS_*`` limits of the flow sandbox."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_FLOWS_", env_file=".env", extra="ignore", frozen=True
    )

    cell_timeout_seconds: float = Field(default=30.0, gt=0, le=600)
    run_timeout_seconds: float = Field(default=90.0, gt=0, le=1800)
    test_timeout_seconds: float = Field(default=120.0, gt=0, le=1800)
    startup_timeout_seconds: float = Field(default=30.0, gt=0, le=300)
    memory_mb: int = Field(default=1024, ge=256, le=16384)
    file_mb: int = Field(default=64, ge=1, le=1024)
    fd_reserve: int = Field(default=128, ge=0, le=65536)
    """A run starts only while more than this many descriptors are left below the
    process's soft ``RLIMIT_NOFILE`` (``SandboxUnavailable: fd_budget`` otherwise)."""

    def limits(self, wall_seconds: float) -> Limits:
        return Limits(
            memory_bytes=self.memory_mb * 1024 * 1024,
            cpu_seconds=int(wall_seconds) + 5,
            file_bytes=self.file_mb * 1024 * 1024,
        )


class RunStatus(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


@dataclass(frozen=True)
class Execution:
    status: RunStatus
    error_summary: str | None
    seconds: float
    landlock_abi: int | None = None


def environment(workdir: Path, channel_path: Path, token: str) -> dict[str, str]:
    """Everything the kernel's environment contains."""
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(workdir),
        "TMPDIR": str(workdir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONUTF8": "1",
        "MALLOC_ARENA_MAX": "2",
        "IPYTHONDIR": str(workdir / "ipython"),
        "JUPYTER_RUNTIME_DIR": str(workdir / "runtime"),
        "JUPYTER_DATA_DIR": str(workdir / "data"),
        "JUPYTER_CONFIG_DIR": str(workdir / "config"),
        "JUPYTER_PLATFORM_DIRS": "1",
        "PYDEVD_DISABLE_FILE_VALIDATION": "1",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        CHANNEL_PATH_ENV: str(channel_path),
        RUN_TOKEN_ENV: token,
    }


@contextlib.asynccontextmanager
async def private_directory() -> AsyncIterator[Path]:
    """A fresh directory, created with mode 0700, removed afterwards."""
    path = Path(tempfile.mkdtemp(prefix="knots-"))
    try:
        yield path
    finally:
        await asyncio.to_thread(shutil.rmtree, path, True)


def exception_name(ename: str) -> str:
    """The kernel's exception type, if it is a built-in one or the SDK's, else ``Error``:
    a flow may raise a class named after a value, never a channel for it."""
    return ename if ename in EXCEPTION_NAMES else "Error"


def error_summary(kind: str, cell: int | None = None, line: int | None = None) -> str:
    """``<type> in cell <n>, line <m>``: never a value."""
    name = kind if _NAME.match(kind) else "Error"
    where = "" if cell is None else f" in cell {cell}" + ("" if line is None else f", line {line}")
    return (name + where)[:500]


def _line(traceback: list[str]) -> int | None:
    found = _CELL_LINE.findall(_ANSI.sub("", "\n".join(traceback)))
    return int(found[-1]) if found else None


def _node(value: object) -> NotebookNode:
    """nbformat is untyped: check what it returns."""
    if not isinstance(value, NotebookNode):
        msg = "nbformat returned no notebook node"
        raise TypeError(msg)
    return value


def prepared_notebook(notebook_bytes: bytes, notebook: Notebook) -> tuple[NotebookNode, list[int]]:
    """The committed notebook without outputs, with the parameter injection after the
    ``parameters`` cell; and for each executed cell its index in the committed notebook."""
    nb = _node(getattr(nbformat, "reads")(notebook_bytes.decode("utf-8"), as_version=4))  # noqa: B009 - nbformat is untyped
    nbformat.validate(nb)
    cells: list[NotebookNode] = []
    origin: list[int] = []
    parameters = notebook.parameters_cell
    for index, cell in enumerate(nb.cells):
        if cell.cell_type != "code":
            continue
        cell.outputs = []
        cell.execution_count = None
        cells.append(cell)
        origin.append(index)
        if parameters is not None and index == parameters.index:
            cells.append(_node(getattr(nbformat.v4, "new_code_cell")(PARAMETERS_INJECTION)))  # noqa: B009 - nbformat is untyped
            origin.append(index)
    nb.cells = cells
    return nb, origin


MAX_KERNEL_MESSAGE: Final = 1024 * 1024
"""Largest message the worker accepts from the kernel; a larger one closes that channel
and the run fails (review M2)."""


def resource_summary(error: OSError | zmq.ZMQError) -> str:
    """``SandboxUnavailable: EMFILE`` and the like: the run could not get a resource of
    the operating system (descriptors, memory, processes). Never a path or a value."""
    code = error.errno if isinstance(error.errno, int) else 0
    return "SandboxUnavailable: " + errno.errorcode.get(code, type(error).__name__)


_context: zmq.asyncio.Context | None = None
_context_pid: int | None = None
_context_lock = threading.Lock()


def kernel_context() -> zmq.asyncio.Context:
    """The process's one zmq context for every kernel connection (all loops, all threads:
    contexts are thread safe, sockets stay with their run). Never terminated while the
    process lives, so a run neither creates nor tears down libzmq's I/O and reaper
    threads; libzmq aborts the process when it cannot create their epoll descriptors."""
    global _context, _context_pid
    with _context_lock:
        if _context is None or _context.closed or _context_pid != os.getpid():
            context = zmq.asyncio.Context()
            context.setsockopt(zmq.MAXMSGSIZE, MAX_KERNEL_MESSAGE)
            _context, _context_pid = context, os.getpid()
        return _context


_KERNEL_SPEC: Final = KernelSpec(
    argv=[], display_name="KNOTS sandbox", language="python", env={}, metadata={}
)
"""The launch command comes from ``_KernelManager.format_kernel_cmd``; with a fixed spec
no kernel spec directory is searched (that search created an IPython temp directory in
the worker for every run when ``HOME`` is not writable)."""


class _DiscardingClient(NotebookClient):
    """Kernel output is dropped as it arrives, never collected (review M2)."""

    def output(
        self,
        outs: list[NotebookNode],
        msg: dict[str, object],
        display_id: str | None,
        cell_index: int,
    ) -> NotebookNode | None:
        return None


class _SandboxKernelClient(AsyncKernelClient):
    """On the process's zmq context (:func:`kernel_context`; the client never terminates
    it), and without heartbeat channel: that is a thread with an event loop and a zmq
    socket of its own per run, and liveness comes from the kernel manager (it polls the
    process)."""

    @default("context")
    def _shared_context(self) -> zmq.asyncio.Context:
        return kernel_context()

    def start_channels(
        self,
        shell: bool = True,
        iopub: bool = True,
        stdin: bool = True,
        hb: bool = True,
        control: bool = True,
    ) -> None:
        super().start_channels(shell=shell, iopub=iopub, stdin=stdin, hb=False, control=control)


class _KernelManager(AsyncKernelManager):
    """Starts the kernel through the sandbox launcher, over Unix sockets (``ipc``), on the
    process's zmq context, with a client without heartbeat."""

    sandbox_command: list[str] = []  # noqa: RUF012 - set per instance

    @property
    def kernel_spec(self) -> KernelSpec:
        return _KERNEL_SPEC

    def format_kernel_cmd(self, extra_arguments: list[str] | None = None) -> list[str]:
        return list(self.sandbox_command)


def _kernel_manager(workdir: Path, command: list[str]) -> _KernelManager:
    km = _KernelManager(
        transport="ipc",
        ip=str(workdir / "zmq"),
        kernel_name="python3",
        context=kernel_context(),
        client_factory=_SandboxKernelClient,
    )
    km.connection_file = str(workdir / "kernel.json")
    km.sandbox_command = command
    return km


def _kill_group(pid: int | None) -> None:
    if pid is None:
        return
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(os.getpgid(pid), signal.SIGKILL)


async def _release(km: _KernelManager, client: NotebookClient) -> None:
    """Give back everything the run's kernel holds, whatever state it is in: the process
    group, the client's sockets, the manager's control socket and connection file.

    nbclient cleans up only a kernel manager it created itself (``owns_km``); this one is
    passed in, so without this its client's sockets (and, before, its zmq context and
    heartbeat thread) stayed open after every run.

    The client stays attached: a kernel-alive poll nbclient left behind after a
    cancellation then finds the kernel dead and ends by itself within a second. nbclient
    registers a cleanup at exit for each client; this one is done, so it is unregistered."""
    pid = _kernel_pid(km)
    with contextlib.suppress(Exception):
        await km.shutdown_kernel(now=True)
    _kill_group(pid)
    kc = client.kc
    if kc is not None:
        with contextlib.suppress(Exception):
            kc.stop_channels()
    with contextlib.suppress(Exception):
        await km.cleanup_resources()
    atexit.unregister(getattr(client, "_cleanup_kernel"))  # noqa: B009 - nbclient's private method


async def execute_notebook(
    notebook_bytes: bytes,
    notebook: Notebook,
    *,
    batch: list[JsonObject],
    parameters: JsonObject,
    sink: RecordSink,
    lookups: LookupHandler | None,
    settings: SandboxSettings,
    records: RecordPort | None = None,
) -> Execution:
    """Run the notebook once in a fresh sandboxed kernel. ``records``: a Silver notebook's
    run (NB-036) reads its sealed items and emits records through it. A directory or
    channel that cannot be opened fails the run for lack of resources."""
    started = time.monotonic()
    refused = fd_budget_refusal(settings.fd_reserve)
    if refused is not None:
        return Execution(RunStatus.FAILED, refused, time.monotonic() - started)
    nb, origin = prepared_notebook(notebook_bytes, notebook)
    try:
        async with (
            private_directory() as workdir,
            Channel(
                workdir,
                Mode.RUN,
                batch=batch,
                parameters=parameters,
                sink=sink,
                lookups=lookups,
                records=records,
            ) as channel,
        ):
            status, summary = await _run_kernel(nb, origin, workdir, channel, settings=settings)
            if channel.state.error is not None and status is RunStatus.SUCCEEDED:
                status, summary = RunStatus.FAILED, error_summary("ChannelError")
            landlock = channel.state.landlock_abi
    except (OSError, zmq.ZMQError) as error:
        return Execution(RunStatus.FAILED, resource_summary(error), time.monotonic() - started)
    finally:
        nb.cells = []
    return Execution(status, summary, time.monotonic() - started, landlock)


async def _run_kernel(
    nb: NotebookNode,
    origin: list[int],
    workdir: Path,
    channel: Channel,
    *,
    settings: SandboxSettings,
) -> tuple[RunStatus, str | None]:
    """Execute the prepared cells in a sandboxed kernel, and release it whatever happens.

    nbclient turns *any* cancellation of a running cell into ``DeadKernelError``: our own
    deadline, or a caller's (the shadow tap's timeout, a cancelled intake call). A caller's
    cancellation is raised again, after the kernel is released. ``OSError`` and
    ``ZMQError`` mean the process is out of descriptors, memory or processes.
    """
    config = Config(
        mode=Mode.RUN,
        workdir=str(workdir),
        read_paths=tuple(default_read_paths()),
        limits=settings.limits(settings.run_timeout_seconds),
        connection_file=str(workdir / "kernel.json"),
    )
    config_path = workdir / "sandbox.json"
    config_path.write_text(config.to_json(), encoding="utf-8")
    km = _kernel_manager(
        workdir, [sys.executable, "-I", "-m", "knots.sandbox", "run", str(config_path)]
    )
    client = _DiscardingClient(
        nb,
        km=km,
        timeout=int(settings.cell_timeout_seconds),
        startup_timeout=int(settings.startup_timeout_seconds),
        allow_errors=False,
        interrupt_on_timeout=False,
        record_timing=False,
        store_widget_state=False,
        shutdown_kernel="immediate",
    )
    status: RunStatus = RunStatus.SUCCEEDED
    summary: str | None = None
    deadline = asyncio.timeout(settings.run_timeout_seconds)
    try:
        async with (
            deadline,
            client.async_setup_kernel(
                env=environment(workdir, channel.path, channel.token),
                cwd=str(workdir),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            ),
        ):
            if not await channel.wait_ready(5.0):
                return RunStatus.FAILED, "SandboxUnavailable"
            for position, cell in enumerate(nb.cells):
                try:
                    await client.async_execute_cell(cell, position)
                except CellExecutionError as error:
                    return RunStatus.FAILED, error_summary(
                        exception_name(str(error.ename)),
                        origin[position],
                        _line([str(error.traceback)]),
                    )
                except CellTimeoutError:
                    return RunStatus.TIMED_OUT, error_summary("CellTimeout", origin[position])
    except TimeoutError:
        status, summary = RunStatus.TIMED_OUT, error_summary("RunTimeout")
    except DeadKernelError:
        if deadline.expired():
            status, summary = RunStatus.TIMED_OUT, error_summary("RunTimeout")
        elif _cancel_requested():
            raise asyncio.CancelledError from None
        else:
            status = RunStatus.FAILED
            summary = _sandbox_summary(channel) or error_summary("KernelDied")
    except RuntimeError:
        status = RunStatus.FAILED
        summary = _sandbox_summary(channel) or error_summary("KernelStartFailed")
    except (OSError, zmq.ZMQError) as error:
        status, summary = RunStatus.FAILED, resource_summary(error)
    finally:
        await _release(km, client)
    return status, summary


def _cancel_requested() -> bool:
    task = asyncio.current_task()
    return task is not None and task.cancelling() > 0


def _kernel_pid(km: AsyncKernelManager) -> int | None:
    provisioner = km.provisioner
    pid = getattr(provisioner, "pid", None) if provisioner is not None else None
    return pid if isinstance(pid, int) else None


def _sandbox_summary(channel: Channel) -> str | None:
    state = channel.state.sandbox
    if state is None or state == "ready":
        return None
    return "SandboxUnavailable: " + state.removeprefix("failed:")[:60]


@dataclass(frozen=True)
class TestOutcome:
    report: JsonObject | None
    """The runner's report, unvalidated; ``None`` if the test process sent none."""
    error_summary: str | None
    seconds: float


async def run_flow_test(
    notebook_bytes: bytes, test_bytes: bytes, *, settings: SandboxSettings
) -> TestOutcome:
    """Run ``test_flow.py`` against ``flow.ipynb`` in the sandbox, with coverage. A
    directory, channel or process that cannot be opened fails the test for lack of
    resources."""
    started = time.monotonic()
    refused = fd_budget_refusal(settings.fd_reserve)
    if refused is not None:
        return TestOutcome(None, refused, time.monotonic() - started)
    try:
        return await _run_test_process(notebook_bytes, test_bytes, settings, started)
    except OSError as error:
        return TestOutcome(None, resource_summary(error), time.monotonic() - started)


async def _run_test_process(
    notebook_bytes: bytes, test_bytes: bytes, settings: SandboxSettings, started: float
) -> TestOutcome:
    async with private_directory() as workdir, Channel(workdir, Mode.TEST) as channel:
        flow_dir = workdir / "flow"
        flow_dir.mkdir()
        (flow_dir / "flow.ipynb").write_bytes(notebook_bytes)
        (flow_dir / "test_flow.py").write_bytes(test_bytes)
        config = Config(
            mode=Mode.TEST,
            workdir=str(workdir),
            read_paths=tuple(default_read_paths()),
            limits=settings.limits(settings.test_timeout_seconds),
            notebook="flow/flow.ipynb",
            test="flow/test_flow.py",
        )
        config_path = workdir / "sandbox.json"
        config_path.write_text(config.to_json(), encoding="utf-8")
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-m",
            "knots.sandbox",
            "test",
            str(config_path),
            env=environment(workdir, channel.path, channel.token),
            cwd=str(workdir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        summary: str | None = None
        try:
            async with asyncio.timeout(settings.test_timeout_seconds):
                await process.wait()
                await channel.wait_closed(2.0)
        except TimeoutError:
            summary = error_summary("TestTimeout")
        finally:
            _kill_group(process.pid)
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            with contextlib.suppress(Exception):
                await process.wait()
        if summary is None and channel.state.error is not None:
            summary = _sandbox_summary(channel) or error_summary("ChannelError")
        if summary is None and channel.state.report is None:
            summary = _sandbox_summary(channel) or error_summary("TestProcessEnded", None, None)
        report = channel.state.report if summary is None else None
        return TestOutcome(report, summary, time.monotonic() - started)


def sandbox_command(mode: Mode, config_path: Path) -> list[str]:
    """``python -I -m knots.sandbox <mode> <config>``: how every sandboxed process starts."""
    return [sys.executable, "-I", "-m", "knots.sandbox", mode.value, str(config_path)]


def write_sandbox_config(workdir: Path, config: Config) -> Path:
    """The launcher's ``sandbox.json`` in the private directory (mode 0600)."""
    path = workdir / "sandbox.json"
    path.write_text(config.to_json(), encoding="utf-8")
    path.chmod(0o600)
    return path


def kill_process_group(pid: int | None) -> None:
    """``SIGKILL`` to the sandboxed process's whole group (it runs in a session of its
    own); a process already gone is no error."""
    _kill_group(pid)
