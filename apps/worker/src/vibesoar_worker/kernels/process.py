"""One long-lived kernel process: started in the sandbox, ticked, stopped (NB-014).

The process is ``python -I -m knots.sandbox kernel <config>`` (``knots.sandbox`` mode
``kernel``): the run mode's confinement (resource limits, Landlock ABI 6 or later,
seccomp without ``bind`` and ``listen``, the self check), the empty environment plus the
allowlist of :func:`vibesoar_worker.flows.sandbox.environment`, and no ipykernel: the
launcher hands its channel to ``knots.kernel.serve``, which runs the notebook once per
tick.

- **Private directory** (mode 0700) per process with the notebook, the launcher's config
  and the channel's socket; removed when the process ends. The socket accepts exactly one
  connection, then the listener is closed.
- **Limits:** ``RLIMIT_AS`` ``VIBESOAR_KERNELS_MEMORY_MB``, the kernel's own CPU budget
  ``VIBESOAR_KERNELS_CPU_SECONDS`` for its whole life, the flow sandbox's file size and
  256 descriptors. The host reads the process's RSS (``/proc/<pid>/status``) and kills it
  above ``VIBESOAR_KERNELS_RSS_LIMIT_MB``.
- **Descriptors:** a start is refused as ``fd_budget`` when the worker is close to its
  descriptor limit (the flow sandbox's guard, ``VIBESOAR_FLOWS_FD_RESERVE``). Everything a
  process opens (listener, connection, process handle, directory) is given back in
  :meth:`KernelProcess.close`, also after a failed start, a kill or a cancellation.
"""

import asyncio
import contextlib
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Final

from knots.protocol import Mode
from knots.sandbox import Config, Limits, default_read_paths

from vibesoar_worker.flows.metrics import fd_budget_refusal
from vibesoar_worker.flows.sandbox import (
    SandboxSettings,
    environment,
    kill_process_group,
    sandbox_command,
    write_sandbox_config,
)
from vibesoar_worker.kernels.channel import READ_LIMIT, Done, KernelConnection, ProtocolError
from vibesoar_worker.kernels.settings import KernelSettings
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import TickPort, TickRequest

OPEN_FILES: Final = 256
FD_BUDGET: Final = "fd_budget"


class KernelStartError(Exception):
    """The kernel did not get ready; ``code`` names the step (``fd_budget``,
    ``sandbox:<step>``, ``notebook_invalid``, ``start_timeout``, ``resources``)."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _status_bytes(pid: int, field: str) -> int | None:
    try:
        with open(f"/proc/{pid}/status", encoding="ascii") as status:
            for line in status:
                if line.startswith(field + ":"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


class KernelProcess:
    """A sandboxed kernel for one spec. Not reused: a restart is a new process."""

    started_at: float | None
    """``time.monotonic()`` when the kernel got ready."""

    def __init__(
        self,
        spec: KernelSpec,
        settings: KernelSettings,
        sandbox: SandboxSettings | None = None,
    ) -> None:
        self.spec = spec
        self._settings = settings
        self._sandbox = sandbox or SandboxSettings()
        self._workdir: Path | None = None
        self._process: asyncio.subprocess.Process | None = None
        self._connection: KernelConnection | None = None
        self._listener: socket.socket | None = None
        self.started_at = None
        self.ticks = 0
        self._exit: asyncio.Task[int] | None = None

    @property
    def pid(self) -> int | None:
        return self._process.pid if self._process is not None else None

    @property
    def landlock_abi(self) -> int | None:
        return self._connection.landlock_abi if self._connection is not None else None

    @property
    def alive(self) -> bool:
        return self._process is not None and self._process.returncode is None

    @property
    def returncode(self) -> int | None:
        return self._process.returncode if self._process is not None else None

    def rss_bytes(self) -> int | None:
        pid = self.pid
        return _status_bytes(pid, "VmRSS") if pid is not None and self.alive else None

    def open_fds(self) -> int | None:
        pid = self.pid
        if pid is None or not self.alive:
            return None
        try:
            return len(os.listdir(f"/proc/{pid}/fd"))
        except OSError:
            return None

    def limits(self) -> Limits:
        return Limits(
            memory_bytes=self._settings.memory_bytes,
            cpu_seconds=self._settings.cpu_seconds,
            file_bytes=self._sandbox.file_mb * 1024 * 1024,
            open_files=OPEN_FILES,
        )

    async def start(self) -> None:
        """Start the process and wait until it asks for its first tick."""
        if fd_budget_refusal(self._sandbox.fd_reserve) is not None:
            raise KernelStartError(FD_BUDGET)
        try:
            async with asyncio.timeout(self._settings.start_timeout_seconds):
                await self._start()
        except TimeoutError:
            await self.close()
            raise KernelStartError("start_timeout") from None
        except ProtocolError as error:
            await self.close()
            raise KernelStartError(error.code) from None
        except OSError:
            await self.close()
            raise KernelStartError("resources") from None
        except BaseException:
            await self.close()
            raise
        self.started_at = time.monotonic()

    async def _start(self) -> None:
        """Start the process in a fresh working directory, mode 0700 as ``mkdtemp`` makes
        it."""
        workdir = Path(tempfile.mkdtemp(prefix="knots-kernel-"))
        self._workdir = workdir
        notebook = workdir / self.spec.file_name
        notebook.write_bytes(self.spec.notebook)
        notebook.chmod(0o600)
        path = workdir / "knots.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener = listener
        listener.bind(str(path))
        path.chmod(0o600)
        listener.listen(1)
        listener.setblocking(False)
        token = secrets.token_urlsafe(32)
        config = Config(
            mode=Mode.KERNEL,
            workdir=str(workdir),
            read_paths=tuple(default_read_paths()),
            limits=self.limits(),
            notebook=self.spec.file_name,
        )
        config_path = write_sandbox_config(workdir, config)
        self._process = await asyncio.create_subprocess_exec(
            *sandbox_command(Mode.KERNEL, config_path),
            env=environment(workdir, path, token),
            cwd=str(workdir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        self._exit = asyncio.create_task(self._process.wait(), name="kernel-exit")
        loop = asyncio.get_running_loop()
        accept = asyncio.ensure_future(loop.sock_accept(listener))
        done, _ = await asyncio.wait({accept, self._exit}, return_when=asyncio.FIRST_COMPLETED)
        if accept not in done:
            accept.cancel()
            with contextlib.suppress(asyncio.CancelledError, OSError):
                await accept
            raise ProtocolError("sandbox_exited")
        connected, _address = accept.result()
        listener.close()
        self._listener = None
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        reader, writer = await asyncio.open_unix_connection(sock=connected, limit=READ_LIMIT)
        self._connection = KernelConnection(reader, writer, self.spec)
        await self._connection.handshake(token)

    async def tick(self, request: TickRequest, port: TickPort, timeout: float) -> Done:  # noqa: ASYNC109 - the tick's own deadline
        """One tick within ``timeout``. ``TimeoutError`` for a missed tick (the kernel
        keeps the tick until it drains), ``ProtocolError`` when the kernel must die. A
        kernel that exits closes its end of the channel, which ends the tick at once, also
        while the host writes to it."""
        connection = self._connection
        if connection is None or not self.alive:
            raise ProtocolError("not_running")
        self.ticks += 1
        tick = asyncio.ensure_future(connection.tick(self.ticks, request, port))
        try:
            done, _ = await asyncio.wait({tick}, timeout=timeout)
        except asyncio.CancelledError:
            tick.cancel()
            connection.cut_off()
            raise
        if tick in done:
            try:
                return tick.result()
            except OSError:
                raise ProtocolError("closed") from None
        tick.cancel()
        with contextlib.suppress(asyncio.CancelledError, ProtocolError, OSError):
            await tick
        if not self.alive:
            raise ProtocolError("exited")
        connection.cut_off()
        raise TimeoutError

    def kill(self) -> None:
        kill_process_group(self.pid)
        if self._process is not None and self._process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                self._process.kill()

    async def wait_exit(self) -> int | None:
        """Until the process ends (a crash, a kill or a stop): its exit code."""
        if self._exit is None:
            return None
        with contextlib.suppress(asyncio.CancelledError):
            return await asyncio.shield(self._exit)
        return None

    async def stop(self) -> None:
        """``stop`` to a kernel that waits for a tick, else (or after ``stop_seconds``) a
        kill; then everything is closed."""
        connection, exit_task = self._connection, self._exit
        if connection is not None and exit_task is not None and await connection.stop():
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(asyncio.shield(exit_task), self._settings.stop_seconds)
        await self.close()

    async def close(self) -> None:
        self.kill()
        if self._exit is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.shield(self._exit), 5)
        if self._connection is not None:
            self._connection.close()
        if self._listener is not None:
            self._listener.close()
            self._listener = None
        if self._workdir is not None:
            await asyncio.to_thread(shutil.rmtree, self._workdir, True)
            self._workdir = None
