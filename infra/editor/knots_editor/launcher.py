"""The kernel spec ``KNOTS sandbox (fixtures)``: start the sandboxed kernel (ADR 0022 E4).

The Jupyter extension runs ``python -I -m knots_editor.launcher <connection file>`` in
the notebook's folder. This launcher, trusted code outside the sandbox, then:

1. finds the **capability folder** of that notebook (the nearest folder with a
   ``capability.yaml`` below the workspace, ``KNOTS_EDITOR_WORKSPACE``); only that folder
   becomes readable to the kernel, read only;
2. creates a private directory (mode 0700) with the channel socket, the sandbox's
   ``sandbox.json`` and a connection file over **Unix sockets** (``ipc``), with the key of
   the extension's connection file;
3. starts the kernel **exactly as the worker does** (``vibesoar_worker.flows.sandbox``):
   ``python -I -m knots.sandbox run sandbox.json`` with the worker's empty environment
   (:func:`environment`), in a session of its own, without stdin, stdout or stderr. The
   SDK's launcher sets the limits (``RLIMIT_AS`` 1 GiB as the worker, files 64 MiB, 256
   descriptors, no core dumps), Landlock (ABI 6 or later: read the Python installation,
   the SDK, this package and the capability folder; write the private directory; no TCP)
   and seccomp (no IP sockets, no ``connect``, no new processes), checks them and says
   ``ready`` on the channel. Without ``ready`` within 30 s the kernel is killed and the
   launcher exits 70 (fail closed): the editor shows a dead kernel;
4. bridges the extension's TCP sockets on 127.0.0.1 (shell, control, stdin, iopub,
   heartbeat) to the kernel's Unix sockets. The messages pass unchanged: the kernel checks
   their HMAC signature with the same key. The kernel itself opens no TCP socket;
5. stays until the kernel ends (``shutdown_request``) or the launcher is told to stop,
   then kills the kernel's process group and removes the private directory.

Only CPU time differs from a worker run: an interactive kernel gets ``CPU_SECONDS`` of CPU
for its whole life instead of the run timeout plus 5 s; past it the kernel is killed
(``SIGXCPU``) and the editor offers a restart. Nothing of the kernel's output is logged
here; the launcher writes one line to stderr when the sandbox does not start, with the
failed step's name only.
"""

import contextlib
import ctypes
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import Final

import zmq
from knots.protocol import CHANNEL_PATH_ENV, RUN_TOKEN_ENV, Mode
from knots.sandbox import Config, Limits, default_read_paths

import knots_editor

WORKSPACE_ENV: Final = "KNOTS_EDITOR_WORKSPACE"
DEFAULT_WORKSPACE: Final = "/home/knots/drafts"
CAPABILITY_FILE: Final = "capability.yaml"
MEMORY_BYTES: Final = 1024 * 1024 * 1024
"""``VIBESOAR_FLOWS_MEMORY_MB``'s default (1024): the worker's ``RLIMIT_AS``."""
FILE_BYTES: Final = 64 * 1024 * 1024
"""``VIBESOAR_FLOWS_FILE_MB``'s default (64)."""
CPU_SECONDS: Final = 3600
STARTUP_SECONDS: Final = 30.0
"""``VIBESOAR_FLOWS_STARTUP_TIMEOUT_SECONDS``'s default."""
MAX_LINE: Final = 64 * 1024
BRIDGE_IDENTITY: Final = b"knots-editor-bridge"
"""The bridge's identity on the kernel's shell, control and stdin sockets: one identity,
so the kernel's ``input_request`` (routed by the shell request's identities) comes back
to the bridge's stdin socket."""
CHANNELS: Final = ("shell", "iopub", "stdin", "control", "hb")
PR_SET_PDEATHSIG: Final = 1


class LaunchError(Exception):
    """The kernel cannot start; ``step`` names why (never a path or a value)."""

    def __init__(self, step: str) -> None:
        super().__init__(step)
        self.step = step


@dataclass(frozen=True)
class Connection:
    """The extension's connection file, checked: TCP on a loopback address."""

    ip: str
    ports: dict[str, int]
    key: str
    signature_scheme: str
    kernel_name: str


def read_connection(path: Path) -> Connection:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise LaunchError("connection_file") from None
    if not isinstance(raw, dict) or raw.get("transport", "tcp") != "tcp":
        raise LaunchError("connection_transport")
    ip, key, scheme = raw.get("ip"), raw.get("key"), raw.get("signature_scheme")
    if ip not in ("127.0.0.1", "localhost"):
        raise LaunchError("connection_ip")
    if not isinstance(key, str) or len(key) < 16 or scheme != "hmac-sha256":
        raise LaunchError("connection_key")
    ports: dict[str, int] = {}
    for name in CHANNELS:
        value = raw.get(f"{name}_port")
        if not isinstance(value, int) or isinstance(value, bool) or not 1024 <= value <= 65535:
            raise LaunchError("connection_ports")
        ports[name] = value
    if len(set(ports.values())) != len(ports):
        raise LaunchError("connection_ports")
    kernel_name = raw.get("kernel_name")
    return Connection(
        ip="127.0.0.1",
        ports=ports,
        key=key,
        signature_scheme=scheme,
        kernel_name=kernel_name if isinstance(kernel_name, str) else "knots-sandbox",
    )


def capability_folder(start: Path, workspace: Path) -> Path | None:
    """The nearest folder from ``start`` up to ``workspace`` (exclusive) holding a
    ``capability.yaml``; ``None`` outside the workspace or without one."""
    root = workspace.resolve()
    here = start.resolve()
    if not here.is_relative_to(root):
        return None
    while here != root:
        if (here / CAPABILITY_FILE).is_file():
            return here
        here = here.parent
    return None


def environment(workdir: Path, channel_path: Path, token: str) -> dict[str, str]:
    """Everything the kernel's environment contains: the worker's
    ``vibesoar_worker.flows.sandbox.environment`` (a copy, so the editor image needs no
    worker; ``tests/test_launcher.py`` keeps them equal)."""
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


def package_root() -> Path:
    """The folder that holds ``knots_editor`` (site-packages in the image)."""
    return Path(knots_editor.__file__).resolve().parent.parent


def read_paths(folder: Path | None) -> tuple[str, ...]:
    """The worker's read paths, the folders of this package and of the SDK's contracts
    (``knots.testing`` validates with them; both are site-packages in the image, already
    among the worker's paths), and the capability folder."""
    import vibesoar_contracts

    contracts = Path(vibesoar_contracts.__file__).resolve().parent.parent
    paths = list(default_read_paths())
    for extra in (str(package_root()), str(contracts), str(folder) if folder else None):
        if extra is not None and extra not in paths:
            paths.append(extra)
    return tuple(paths)


def sandbox_config(workdir: Path, folder: Path | None) -> Config:
    return Config(
        mode=Mode.RUN,
        workdir=str(workdir),
        read_paths=read_paths(folder),
        limits=Limits(memory_bytes=MEMORY_BYTES, cpu_seconds=CPU_SECONDS, file_bytes=FILE_BYTES),
        connection_file=str(workdir / "kernel.json"),
    )


def sandbox_command(config_path: Path) -> list[str]:
    """``vibesoar_worker.flows.sandbox.sandbox_command(Mode.RUN, ...)``."""
    return [sys.executable, "-I", "-m", "knots.sandbox", Mode.RUN.value, str(config_path)]


def kernel_connection(connection: Connection, workdir: Path) -> dict[str, object]:
    """The kernel's connection file: Unix sockets ``<workdir>/zmq-<n>``, the same key."""
    ports = {name: index + 1 for index, name in enumerate(CHANNELS)}
    return {
        "transport": "ipc",
        "ip": str(workdir / "zmq"),
        **{f"{name}_port": port for name, port in ports.items()},
        "key": connection.key,
        "signature_scheme": connection.signature_scheme,
        "kernel_name": connection.kernel_name,
    }


def kernel_profile(folder: Path | None) -> str:
    """``ipython_kernel_config.py`` of the kernel's own ``IPYTHONDIR``: no history file, and
    the fixtures backend before the first cell."""
    start = (
        "def _knots_editor_start():\n"
        "    import sys\n"
        f"    if {str(package_root())!r} not in sys.path:\n"
        f"        sys.path.append({str(package_root())!r})\n"
        "    from knots_editor import fixtures\n"
        f"    fixtures.install({str(folder) if folder else None!r})\n"
        "_knots_editor_start()\n"
        "del _knots_editor_start\n"
    )
    return (
        "c = get_config()  # noqa: F821\n"
        "c.HistoryManager.enabled = False\n"
        f"c.InteractiveShellApp.exec_lines = [{start!r}]\n"
    )


def _private(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)


def prepare(workdir: Path, connection: Connection, folder: Path | None) -> Path:
    """Write the kernel's files into the private directory; returns ``sandbox.json``."""
    _private(workdir / "kernel.json", json.dumps(kernel_connection(connection, workdir)))
    profile = workdir / "ipython" / "profile_default"
    profile.mkdir(parents=True, mode=0o700)
    _private(profile / "ipython_kernel_config.py", kernel_profile(folder))
    config_path = workdir / "sandbox.json"
    _private(config_path, sandbox_config(workdir, folder).to_json())
    return config_path


def _die_with_parent() -> None:
    """In the kernel before ``exec``: killed when the launcher dies, also by ``SIGKILL``."""
    ctypes.CDLL(None, use_errno=True).prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)


def start_kernel(workdir: Path, config_path: Path, channel: Path) -> subprocess.Popen[bytes]:
    """The sandboxed kernel; ``_die_with_parent`` runs in the child before any thread starts."""
    token = secrets.token_urlsafe(32)
    return subprocess.Popen(  # noqa: S603 - the fixed sandbox command, no shell
        sandbox_command(config_path),
        env=environment(workdir, channel, token),
        cwd=str(workdir),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        preexec_fn=_die_with_parent,
    )


def wait_ready(listener: socket.socket, seconds: float) -> socket.socket:
    """The sandbox's first message on the channel must be ``ready``."""
    listener.settimeout(seconds)
    try:
        conn, _ = listener.accept()
    except TimeoutError:
        raise LaunchError("sandbox_timeout") from None
    conn.settimeout(seconds)
    line = b""
    try:
        while not line.endswith(b"\n") and len(line) < MAX_LINE:
            chunk = conn.recv(4096)
            if not chunk:
                break
            line += chunk
    except TimeoutError:
        conn.close()
        raise LaunchError("sandbox_timeout") from None
    try:
        message = json.loads(line.split(b"\n", 1)[0])
    except ValueError:
        message = None
    if not isinstance(message, dict) or message.get("op") != "sandbox":
        conn.close()
        raise LaunchError("sandbox_protocol")
    if message.get("status") != "ready":
        step = message.get("step")
        conn.close()
        raise LaunchError(f"sandbox_{step}" if isinstance(step, str) else "sandbox_failed")
    conn.settimeout(None)
    return conn


def _close_on_message(conn: socket.socket) -> None:
    """Nothing is served on the channel after ``ready``: the fixtures backend never uses
    it. Any message closes it, so a call that would wait for KNOTS fails at once."""
    with contextlib.suppress(OSError):
        conn.recv(1)
    with contextlib.suppress(OSError):
        conn.shutdown(socket.SHUT_RDWR)
    conn.close()


@dataclass
class Bridge:
    """TCP on 127.0.0.1 (the extension) to the kernel's Unix sockets, one proxy thread per
    channel. The frames are passed as they are. Each socket belongs to its proxy thread
    once it starts; nothing else touches it again."""

    context: zmq.Context[zmq.Socket[bytes]]
    sockets: list[zmq.Socket[bytes]]

    @classmethod
    def open(cls, connection: Connection, workdir: Path) -> "Bridge":
        context: zmq.Context[zmq.Socket[bytes]] = zmq.Context()
        ipc = kernel_connection(connection, workdir)
        sockets: list[zmq.Socket[bytes]] = []
        pairs: list[tuple[zmq.Socket[bytes], zmq.Socket[bytes]]] = []
        for name in CHANNELS:
            outer_type, inner_type = (
                (zmq.XPUB, zmq.XSUB) if name == "iopub" else (zmq.ROUTER, zmq.DEALER)
            )
            outer, inner = context.socket(outer_type), context.socket(inner_type)
            for sock in (outer, inner):
                sock.setsockopt(zmq.LINGER, 0)
            if inner_type == zmq.DEALER:
                inner.setsockopt(zmq.IDENTITY, BRIDGE_IDENTITY)
            outer.bind(f"tcp://{connection.ip}:{connection.ports[name]}")
            inner.connect(f"ipc://{ipc['ip']}-{ipc[f'{name}_port']}")
            sockets += [outer, inner]
            pairs.append((outer, inner))
        for outer, inner in pairs:
            threading.Thread(target=_proxy, args=(outer, inner), daemon=True).start()
        return cls(context, sockets)


def _proxy(outer: zmq.Socket[bytes], inner: zmq.Socket[bytes]) -> None:
    with contextlib.suppress(zmq.ZMQError):
        zmq.proxy(outer, inner)


def _kill_group(process: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(process.pid, signal.SIGKILL)
    with contextlib.suppress(ProcessLookupError):
        process.kill()
    with contextlib.suppress(Exception):
        process.wait(5)


class _StopError(Exception):
    """SIGTERM, SIGHUP or SIGINT: end the kernel and go."""


def _stop(signum: int, frame: FrameType | None) -> None:
    raise _StopError


def run(connection_path: Path, start: Path, workspace: Path) -> int:
    """The work folder is private (``mkdtemp`` makes it mode 0700). The bridge's threads end
    with the process (``os._exit``)."""
    connection = read_connection(connection_path)
    folder = capability_folder(start, workspace)
    workdir = Path(tempfile.mkdtemp(prefix="knots-editor-"))
    process: subprocess.Popen[bytes] | None = None
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        channel = workdir / "channel.sock"
        listener.bind(str(channel))
        listener.listen(1)
        config_path = prepare(workdir, connection, folder)
        process = start_kernel(workdir, config_path, channel)
        conn = wait_ready(listener, STARTUP_SECONDS)
        listener.close()
        threading.Thread(target=_close_on_message, args=(conn,), daemon=True).start()
        Bridge.open(connection, workdir)
        while process.poll() is None:
            time.sleep(0.5)
        return 0
    except _StopError:
        return 0
    except LaunchError as error:
        sys.stderr.write(f"knots-editor: the sandbox did not start ({error.step})\n")
        return 70
    finally:
        listener.close()
        if process is not None:
            _kill_group(process)
        shutil.rmtree(workdir, ignore_errors=True)


def main(argv: Sequence[str]) -> int:
    if len(argv) != 1:
        sys.stderr.write("usage: python -I -m knots_editor.launcher <connection file>\n")
        return 64
    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, _stop)
    workspace = Path(os.environ.get(WORKSPACE_ENV) or DEFAULT_WORKSPACE)
    try:
        return run(Path(argv[0]), Path.cwd(), workspace)
    except LaunchError as error:
        sys.stderr.write(f"knots-editor: the sandbox did not start ({error.step})\n")
        return 70


def _exit_at_once(code: int) -> None:
    """``os._exit``: the bridge's proxy threads hold their sockets until the process ends."""
    sys.stderr.flush()
    os._exit(code)


if __name__ == "__main__":
    _exit_at_once(main(sys.argv[1:]))
