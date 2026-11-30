"""Landlock for the scenario child process (LR-6 follow-up, ADR 0015 trust model).

The worker runs every scenario in a child process (``scenarios.run_in_child``) as its
own user. The child's environment names no secret file, but without confinement it
could still open any file the worker can, such as the mock world's admin token file
(``VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE``) or another process's ``/proc/<pid>/environ``.
:func:`confine_child` restricts the child, before it reads its job's repository or
opens a connection, to an allow-list (Landlock, the mechanism of the flow sandbox):

- **read and execute**: the Python installation and the virtual environment, every
  ``sys.path`` entry (the workspace sources of an editable install), the system
  libraries and ``/usr/bin`` (``git``), and the few files of ``/etc`` that name
  resolution, the time zone and ``git`` read;
- **read**: the job's git directory only (``<repository>/.git``, never the working
  tree, which in development is the whole repository with its ``secrets/``), and the
  connectors' dev secrets file of the HTTP mock world (``VIBESOAR_DEV_SECRETS_FILE``,
  for its scenario token) and the shipped connector definitions
  (``VIBESOAR_CONNECTOR_BASELINE_DIR``, which the mock world's client compiles) when they
  are set;
- **read and write**: the child's private directory (its working directory, ``HOME``
  and ``TMPDIR``, where the flow sandbox's kernels get their own directories);
- **TCP connect** (ABI 4 and later): only the scratch database's port and the mock
  world's port; no TCP bind. With ABI 6 and later no abstract Unix sockets and no
  signals outside the child's own processes.

Nothing else: no ``/proc`` (so no other process's environment), no ``secrets/``, no
admin token file. Landlock rules are by port, not by host, so a TCP connection to
another host on one of the two ports stays possible (documented residual risk). In
``http`` mode the child fails closed without Landlock ABI 4 (``SandboxUnavailable:
landlock``); the in-process mock world (CI, tests) runs unconfined where the kernel has
no Landlock, because it holds no secret.
"""

import ctypes
import os
import platform
import struct
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

from knots.sandbox import (
    FILE_RIGHTS,
    FS_EXECUTE,
    FS_READ_DIR,
    FS_READ_FILE,
    FS_WRITE_FILE,
    LANDLOCK_RULE_PATH_BENEATH,
    NET_BIND_TCP,
    NET_CONNECT_TCP,
    PR_SET_NO_NEW_PRIVS,
    SCOPE_ABSTRACT_UNIX_SOCKET,
    SCOPE_SIGNAL,
    SYS_LANDLOCK_ADD_RULE,
    SYS_LANDLOCK_CREATE_RULESET,
    SYS_LANDLOCK_RESTRICT_SELF,
    SandboxError,
    default_read_paths,
    landlock_abi,
)
from psycopg.conninfo import conninfo_to_dict
from sqlalchemy.engine import make_url

LANDLOCK_RULE_NET_PORT: Final = 2
MIN_CHILD_ABI: Final = 4
"""TCP connect rules need ABI 4: without them the child could reach any port."""
READ: Final = FS_READ_FILE | FS_READ_DIR
READ_EXEC: Final = READ | FS_EXECUTE
SYSTEM_DIRS: Final = ("/usr/bin", "/bin", "/usr/lib", "/usr/lib64", "/lib", "/lib64")
SYSTEM_SHARE: Final = ("/usr/share/zoneinfo", "/usr/share/locale", "/usr/share/git-core")
ETC_FILES: Final = (
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/host.conf",
    "/etc/gai.conf",
    "/etc/services",
    "/etc/protocols",
    "/etc/passwd",
    "/etc/group",
    "/etc/localtime",
    "/etc/ld.so.cache",
    "/etc/ssl",
    "/etc/ca-certificates",
)
DEV_FILES: Final = ("/dev/urandom", "/dev/random")
DEV_NULL: Final = "/dev/null"


@dataclass(frozen=True)
class ChildPolicy:
    """What the child may touch."""

    read_exec: tuple[str, ...]
    read: tuple[str, ...]
    write: tuple[str, ...]
    ports: tuple[int, ...]
    http: bool = field(default=False)


def _existing(paths: Iterable[str]) -> list[str]:
    seen: list[str] = []
    for candidate in paths:
        for path in (candidate, os.path.realpath(candidate)):
            if path and os.path.exists(path) and path not in seen:
                seen.append(path)
    return seen


def git_dirs(repository: Path) -> list[str]:
    """The git directory of ``repository`` (and the common one of a linked worktree);
    the repository itself only when it is bare. Never its working tree."""
    dot = repository / ".git"
    if dot.is_dir():
        return [str(dot)]
    if dot.is_file():
        text = dot.read_text(encoding="utf-8", errors="replace").strip()
        if text.startswith("gitdir:"):
            gitdir = Path(text.removeprefix("gitdir:").strip())
            if not gitdir.is_absolute():
                gitdir = (repository / gitdir).resolve()
            found = [str(gitdir)]
            common = gitdir / "commondir"
            if common.is_file():
                target = Path(common.read_text(encoding="utf-8").strip())
                found.append(str(target if target.is_absolute() else (gitdir / target).resolve()))
            return found
        return []
    return [str(repository)]


def _db_ports(database_url: str) -> list[int]:
    try:
        rendered = make_url(database_url).set(drivername="postgresql")
        info = conninfo_to_dict(rendered.render_as_string(hide_password=False))
    except Exception:
        return []
    raw = str(info.get("port") or "5432")
    return [int(p) for p in raw.split(",") if p.strip().isdigit()]


def _url_port(url: str) -> int | None:
    try:
        parts = urlsplit(url)
        return parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        return None


def child_policy(
    *, database_url: str, repository: Path, private: Path, env: Mapping[str, str]
) -> ChildPolicy:
    """The allow-list of one scenario child (see the module docstring)."""
    http = env.get("VIBESOAR_DEMO_CONNECTORS") == "http"
    code = [*default_read_paths(), *(p for p in sys.path if p), *SYSTEM_DIRS]
    read = [*SYSTEM_SHARE, *ETC_FILES, *DEV_FILES, *git_dirs(repository)]
    secrets_file = env.get("VIBESOAR_DEV_SECRETS_FILE")
    if http and secrets_file:
        read.append(secrets_file)
    baseline = env.get("VIBESOAR_CONNECTOR_BASELINE_DIR")
    if http and baseline:
        read.append(baseline)
    ports = _db_ports(database_url)
    world = env.get("VIBESOAR_MOCK_WORLD_URL")
    if http and world:
        port = _url_port(world)
        if port is not None:
            ports.append(port)
    return ChildPolicy(
        read_exec=tuple(_existing(code)),
        read=tuple(_existing(read)),
        write=tuple(_existing([str(private)])),
        ports=tuple(sorted(set(ports))),
        http=http,
    )


def _handled_fs(abi: int) -> int:
    handled = (1 << 13) - 1
    for minimum, bit in ((2, 1 << 13), (3, 1 << 14), (5, 1 << 15)):
        if abi >= minimum:
            handled |= bit
    return handled


def _syscall(libc: ctypes.CDLL, number: int, *args: object) -> int:
    return int(libc.syscall(number, *args))


def _path_rule(libc: ctypes.CDLL, ruleset: int, path: str, rights: int) -> None:
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    try:
        if not os.path.isdir(path):
            rights &= FILE_RIGHTS
        buffer = ctypes.create_string_buffer(struct.pack("=Qi", rights, fd), 12)
        if _syscall(libc, SYS_LANDLOCK_ADD_RULE, ruleset, LANDLOCK_RULE_PATH_BENEATH, buffer, 0):
            raise SandboxError("landlock", f"rule: {os.strerror(ctypes.get_errno())}")
    finally:
        os.close(fd)


def _port_rule(libc: ctypes.CDLL, ruleset: int, port: int) -> None:
    buffer = ctypes.create_string_buffer(struct.pack("=QQ", NET_CONNECT_TCP, port), 16)
    if _syscall(libc, SYS_LANDLOCK_ADD_RULE, ruleset, LANDLOCK_RULE_NET_PORT, buffer, 0):
        raise SandboxError("landlock", f"port rule: {os.strerror(ctypes.get_errno())}")


def restrict(policy: ChildPolicy, abi: int) -> None:
    """Apply ``policy`` to this process (and everything it starts). Irreversible."""
    libc = ctypes.CDLL(None, use_errno=True)
    handled = _handled_fs(abi)
    net = NET_BIND_TCP | NET_CONNECT_TCP
    if abi >= 6:
        scope = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        attr = struct.pack("=QQQ", handled, net, scope)
    else:
        attr = struct.pack("=QQ", handled, net)
    buffer = ctypes.create_string_buffer(attr, len(attr))
    ruleset = _syscall(libc, SYS_LANDLOCK_CREATE_RULESET, buffer, ctypes.c_size_t(len(attr)), 0)
    if ruleset < 0:
        raise SandboxError("landlock", os.strerror(ctypes.get_errno()))
    try:
        rules: Sequence[tuple[str, int]] = [
            *((p, READ_EXEC) for p in policy.read_exec),
            *((p, READ) for p in policy.read),
            *((p, handled) for p in policy.write),
            (DEV_NULL, FS_READ_FILE | FS_WRITE_FILE),
        ]
        for path, rights in rules:
            _path_rule(libc, ruleset, path, rights & handled)
        for port in policy.ports:
            _port_rule(libc, ruleset, port)
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise SandboxError("no_new_privs", os.strerror(ctypes.get_errno()))
        if _syscall(libc, SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0) != 0:
            raise SandboxError("landlock", os.strerror(ctypes.get_errno()))
    finally:
        os.close(ruleset)


def confine_child(policy: ChildPolicy, *, abi: int | None = None) -> str | None:
    """Confine this child process. Returns ``None`` when it runs confined (or, in the
    in-process mode, unconfined on a kernel without Landlock), else the error summary
    the run must end with (``http`` mode without Landlock ABI 4: fail closed)."""
    found = abi if abi is not None else (landlock_abi() if platform.system() == "Linux" else 0)
    if found < MIN_CHILD_ABI:
        return "SandboxUnavailable: landlock" if policy.http else None
    try:
        restrict(policy, found)
    except SandboxError as error:
        return f"SandboxUnavailable: {error.step}"
    return None
