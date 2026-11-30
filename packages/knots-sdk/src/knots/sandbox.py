"""The flow sandbox: confine this process before any flow code runs (ADR 0011).

The worker starts a flow's kernel (or its test) as
``python -I -m knots.sandbox <run|test> <config.json>`` with an empty environment plus an
allowlist. This module, trusted code that runs before the flow, then:

1. connects the SDK channel (a Unix socket in the run's private directory) and keeps the
   connected descriptor for the SDK,
2. sets resource limits: address space (memory), CPU seconds, file size, open files, no
   core dumps,
3. sets ``no_new_privs`` and restricts the file system with **Landlock**: read only the
   Python installation, the virtual environment, the SDK and the system libraries; read
   and write only the run's private directory. Nothing else is readable: no ``.env``, no
   secrets file, no ``/proc`` (so no other process's environment), no home directory,
4. installs a **seccomp** filter: sockets only of family ``AF_UNIX`` and type stream (no
   IP, no raw, no netlink sockets), no ``connect`` at all (the channel is already
   connected), no new processes (``fork``, ``vfork``, ``execve``; ``clone`` only for
   threads), no ``ptrace`` or cross-process memory access, no signals to other processes,
   no ``io_uring``, no namespaces, mounts, BPF, keyrings or kernel modules, no
   resource-limit or queued-signal calls on another process (``prlimit64``,
   ``rt_*sigqueueinfo``: only on itself), scheduling and priority calls
   (``sched_set*``, ``setpriority``, ``ioprio_set``) on another task ignored, and for the
   test runner no ``bind`` or ``listen`` either. This is a
   deny list over a default allow; an allow list is a later hardening step,
5. checks that the confinement holds (an IP socket and a ``/proc`` read must fail) and
   tells the worker: ``{"op": "sandbox", "status": "ready"}``.

**Long-lived kernels** (ADR 0021 section 4, mode ``kernel``, NB-014): intake, requests
and Gold notebooks. The run mode's confinement (Landlock ABI 6 or later, else fail
closed), and no ``bind`` or ``listen`` either, since no ipykernel runs: the launcher loads
``knots.kernel`` before the confinement, then hands the channel it connected to
:func:`knots.kernel.serve`, which keeps it open across ticks, empties the environment
before the notebook's first line, and runs the notebook once per tick until the host
says ``stop``. The kernel's CPU limit is its own budget for its whole life (the host
restarts it every 24 h and times each tick itself).

**Action scripts** (ADR 0018 CG15, mode ``action``, ``knots.connector``): the run mode's
confinement (Landlock ABI 6 or later, else fail closed), and no ``bind`` or ``listen``
either, since no kernel runs. The launcher loads ``knots.connector`` (and for a script's
test ``coverage`` and ``pytest``) before the confinement, then hands the channel to
``knots.connector._runner``, which empties the environment before the script's first
line.

If any step fails, the process reports ``failed`` with the step's name and exits before
any flow code runs; the worker does not start the run (fail closed). Network access is
therefore impossible even where network namespaces are not available (containers
without user namespaces): the seccomp filter is the enforced mechanism, Landlock's TCP
rules (ABI 4 and later) are a second layer.

Supported: Linux on x86-64 with Landlock enabled (kernel 5.13 or later, ``landlock`` in
``/sys/kernel/security/lsm``). Anything else fails closed.

Standard library only.
"""

import ctypes
import json
import os
import platform
import resource
import socket
import struct
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from knots.connector.protocol import ActionMode
from knots.protocol import CHANNEL_FD_ENV, CHANNEL_PATH_ENV, Mode

PR_SET_NO_NEW_PRIVS: Final = 38
PR_SET_SECCOMP: Final = 22
PR_GET_SECCOMP: Final = 21
PR_SET_DUMPABLE: Final = 4
SECCOMP_MODE_FILTER: Final = 2

SYS_LANDLOCK_CREATE_RULESET: Final = 444
SYS_LANDLOCK_ADD_RULE: Final = 445
SYS_LANDLOCK_RESTRICT_SELF: Final = 446
LANDLOCK_CREATE_RULESET_VERSION: Final = 1
LANDLOCK_RULE_PATH_BENEATH: Final = 1

FS_EXECUTE: Final = 1 << 0
FS_WRITE_FILE: Final = 1 << 1
FS_READ_FILE: Final = 1 << 2
FS_READ_DIR: Final = 1 << 3
FS_REFER: Final = 1 << 13
FS_TRUNCATE: Final = 1 << 14
FS_IOCTL_DEV: Final = 1 << 15
FS_V1_ALL: Final = (1 << 13) - 1
NET_BIND_TCP: Final = 1 << 0
NET_CONNECT_TCP: Final = 1 << 1
SCOPE_ABSTRACT_UNIX_SOCKET: Final = 1 << 0
SCOPE_SIGNAL: Final = 1 << 1
FILE_RIGHTS: Final = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV
READ_RIGHTS: Final = FS_READ_FILE | FS_READ_DIR

AUDIT_ARCH_X86_64: Final = 0xC000003E
X32_SYSCALL_BIT: Final = 0x40000000
AF_UNIX: Final = 1
SOCK_STREAM: Final = 1
SOCK_TYPE_MASK: Final = 0xF
CLONE_THREAD: Final = 0x00010000
EPERM: Final = 1
EACCES: Final = 13
ENOSYS: Final = 38

NR_SOCKET: Final = 41
NR_CONNECT: Final = 42
NR_BIND: Final = 49
NR_LISTEN: Final = 50
NR_RT_SIGQUEUEINFO: Final = 129
NR_SETPRIORITY: Final = 141
NR_SCHED_SETPARAM: Final = 142
NR_SCHED_SETSCHEDULER: Final = 144
NR_SCHED_SETAFFINITY: Final = 203
NR_IOPRIO_SET: Final = 251
NR_RT_TGSIGQUEUEINFO: Final = 297
NR_PRLIMIT64: Final = 302
PRIO_PROCESS: Final = 0
IOPRIO_WHO_PROCESS: Final = 1
SCHEDULING_ARG0: Final = (NR_SCHED_SETPARAM, NR_SCHED_SETSCHEDULER, NR_SCHED_SETAFFINITY)
"""Scheduling calls on the task in the first argument. On this process (pid 0 or its own)
they run; on any other task, a thread of this process included, they are **ignored**
(they return success without effect): libzmq sets the scheduling of its own threads and
treats an error as fatal, and the filter cannot tell this process's threads from other
processes. ``setpriority`` and ``ioprio_set`` are handled the same way."""
MIN_RUN_LANDLOCK_ABI: Final = 6
"""A kernel binds its own Unix sockets; with ABI 6 its abstract sockets and signals are
scoped to the sandbox. Older kernels fail closed (KN-014 review L4)."""
NR_CLONE: Final = 56
NR_KILL: Final = 62
NR_TKILL: Final = 200
NR_TGKILL: Final = 234
NR_FORK: Final = 57
NR_VFORK: Final = 58
NR_EXECVE: Final = 59
NR_PTRACE: Final = 101
NR_PERSONALITY: Final = 135
NR_MOUNT: Final = 165
NR_UMOUNT2: Final = 166
NR_SWAPON: Final = 167
NR_REBOOT: Final = 169
NR_SETHOSTNAME: Final = 170
NR_SETDOMAINNAME: Final = 171
NR_INIT_MODULE: Final = 175
NR_DELETE_MODULE: Final = 176
NR_QUOTACTL: Final = 179
NR_KEXEC_LOAD: Final = 246
NR_ADD_KEY: Final = 248
NR_REQUEST_KEY: Final = 249
NR_KEYCTL: Final = 250
NR_UNSHARE: Final = 272
NR_PERF_EVENT_OPEN: Final = 298
NR_SETNS: Final = 308
NR_PROCESS_VM_READV: Final = 310
NR_PROCESS_VM_WRITEV: Final = 311
NR_KCMP: Final = 312
NR_FINIT_MODULE: Final = 313
NR_BPF: Final = 321
NR_EXECVEAT: Final = 322
NR_USERFAULTFD: Final = 323
NR_PIDFD_SEND_SIGNAL: Final = 424
NR_OPEN_TREE: Final = 428
NR_MOVE_MOUNT: Final = 429
NR_FSOPEN: Final = 430
NR_FSCONFIG: Final = 431
NR_FSMOUNT: Final = 432
NR_FSPICK: Final = 433
NR_PIDFD_OPEN: Final = 434
NR_PIDFD_GETFD: Final = 438
NR_MOUNT_SETATTR: Final = 442
NR_IO_URING_SETUP: Final = 425
NR_IO_URING_ENTER: Final = 426
NR_IO_URING_REGISTER: Final = 427
NR_CLONE3: Final = 435
DENIED_EPERM: Final = (
    NR_FORK,
    NR_VFORK,
    NR_EXECVE,
    NR_PTRACE,
    NR_PERSONALITY,
    NR_MOUNT,
    NR_UMOUNT2,
    NR_SWAPON,
    NR_REBOOT,
    NR_SETHOSTNAME,
    NR_SETDOMAINNAME,
    NR_INIT_MODULE,
    NR_DELETE_MODULE,
    NR_QUOTACTL,
    NR_KEXEC_LOAD,
    NR_ADD_KEY,
    NR_REQUEST_KEY,
    NR_KEYCTL,
    NR_UNSHARE,
    NR_PERF_EVENT_OPEN,
    NR_SETNS,
    NR_PROCESS_VM_READV,
    NR_PROCESS_VM_WRITEV,
    NR_KCMP,
    NR_FINIT_MODULE,
    NR_BPF,
    NR_EXECVEAT,
    NR_USERFAULTFD,
    NR_PIDFD_SEND_SIGNAL,
    NR_OPEN_TREE,
    NR_MOVE_MOUNT,
    NR_FSOPEN,
    NR_FSCONFIG,
    NR_FSMOUNT,
    NR_FSPICK,
    NR_PIDFD_OPEN,
    NR_PIDFD_GETFD,
    NR_MOUNT_SETATTR,
)
DENIED_ENOSYS: Final = (
    NR_IO_URING_SETUP,
    NR_IO_URING_ENTER,
    NR_IO_URING_REGISTER,
    NR_CLONE3,
)
"""Answered with ``ENOSYS``, as if the kernel lacked them: for ``clone3``, glibc then falls
back to ``clone``, whose flags the filter can read."""

RET_KILL_PROCESS: Final = 0x80000000
RET_ERRNO: Final = 0x00050000
RET_ALLOW: Final = 0x7FFF0000
LD_W_ABS: Final = 0x20
JMP_JEQ_K: Final = 0x15
JMP_JGE_K: Final = 0x35
JMP_JSET_K: Final = 0x45
ALU_AND_K: Final = 0x54
RET_K: Final = 0x06
OFFSET_NR: Final = 0
OFFSET_ARCH: Final = 4


def _arg(index: int) -> int:
    """Offset of the low 32 bits of syscall argument ``index`` in ``seccomp_data``."""
    return 16 + 8 * index


class SandboxError(RuntimeError):
    """The confinement could not be set up. ``step`` names which part failed."""

    def __init__(self, step: str, detail: str = "") -> None:
        super().__init__(f"{step}: {detail}" if detail else step)
        self.step = step


@dataclass(frozen=True)
class Limits:
    memory_bytes: int = 1024 * 1024 * 1024
    cpu_seconds: int = 120
    file_bytes: int = 64 * 1024 * 1024
    open_files: int = 256


@dataclass(frozen=True)
class Config:
    """What the worker passes in ``config.json`` (written to the run's directory)."""

    mode: Mode | ActionMode
    workdir: str
    read_paths: tuple[str, ...]
    limits: Limits
    connection_file: str | None = None
    notebook: str | None = None
    test: str | None = None
    script: str | None = None
    """Mode ``action``: the script, relative to ``workdir`` (with ``test``: its test)."""

    def to_json(self) -> str:
        return json.dumps(
            {
                "mode": self.mode.value,
                "workdir": self.workdir,
                "readPaths": list(self.read_paths),
                "limits": {
                    "memoryBytes": self.limits.memory_bytes,
                    "cpuSeconds": self.limits.cpu_seconds,
                    "fileBytes": self.limits.file_bytes,
                    "openFiles": self.limits.open_files,
                },
                "connectionFile": self.connection_file,
                "notebook": self.notebook,
                "test": self.test,
                "script": self.script,
            }
        )

    @classmethod
    def from_json(cls, text: str) -> "Config":
        raw = json.loads(text)
        limits = raw["limits"]
        return cls(
            mode=_mode(str(raw["mode"])),
            workdir=str(raw["workdir"]),
            read_paths=tuple(str(p) for p in raw["readPaths"]),
            limits=Limits(
                memory_bytes=int(limits["memoryBytes"]),
                cpu_seconds=int(limits["cpuSeconds"]),
                file_bytes=int(limits["fileBytes"]),
                open_files=int(limits["openFiles"]),
            ),
            connection_file=raw.get("connectionFile"),
            notebook=raw.get("notebook"),
            test=raw.get("test"),
            script=raw.get("script"),
        )


def _mode(value: str) -> Mode | ActionMode:
    return ActionMode(value) if value == ActionMode.ACTION.value else Mode(value)


def default_read_paths() -> list[str]:
    """What a flow may read: the Python installation and virtual environment, the SDK,
    and the system libraries and time zone data. Computed by the worker, which trusts its
    own ``sys``; existing paths only."""
    import knots

    candidates = [
        sys.prefix,
        sys.exec_prefix,
        sys.base_prefix,
        sys.base_exec_prefix,
        str(Path(knots.__file__).resolve().parent.parent),
        "/usr/lib",
        "/usr/lib64",
        "/lib",
        "/lib64",
        "/usr/share/zoneinfo",
        "/etc/localtime",
        "/etc/ld.so.cache",
        "/dev/urandom",
    ]
    seen: list[str] = []
    for candidate in candidates:
        for path in {candidate, os.path.realpath(candidate)}:
            if os.path.exists(path) and path not in seen:
                seen.append(path)
    return seen


def set_limits(limits: Limits) -> None:
    try:
        resource.setrlimit(resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds + 1))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits.file_bytes, limits.file_bytes))
        resource.setrlimit(resource.RLIMIT_NOFILE, (limits.open_files, limits.open_files))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError) as error:
        raise SandboxError("limits", type(error).__name__) from None


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def landlock_abi() -> int:
    """The Landlock ABI version of the running kernel, 0 if Landlock is unavailable."""
    libc = _libc()
    version = int(
        libc.syscall(
            SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0), LANDLOCK_CREATE_RULESET_VERSION
        )
    )
    return max(version, 0)


def _handled_fs(abi: int) -> int:
    handled = FS_V1_ALL
    if abi >= 2:
        handled |= FS_REFER
    if abi >= 3:
        handled |= FS_TRUNCATE
    if abi >= 5:
        handled |= FS_IOCTL_DEV
    return handled


def restrict_filesystem(read_paths: Sequence[str], write_paths: Sequence[str]) -> int:
    """Landlock: read ``read_paths``, read and write ``write_paths``, nothing else. With
    ABI 4 and later no TCP bind or connect at all, with ABI 6 and later no abstract Unix
    sockets and no signals outside the sandbox. Returns the ABI used."""
    if platform.system() != "Linux":
        raise SandboxError("landlock", "not Linux")
    libc = _libc()
    abi = landlock_abi()
    if abi < 1:
        raise SandboxError("landlock", "not available")
    handled = _handled_fs(abi)
    if abi >= 6:
        attr = struct.pack(
            "=QQQ",
            handled,
            NET_BIND_TCP | NET_CONNECT_TCP,
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL,
        )
    elif abi >= 4:
        attr = struct.pack("=QQ", handled, NET_BIND_TCP | NET_CONNECT_TCP)
    else:
        attr = struct.pack("=Q", handled)
    buffer = ctypes.create_string_buffer(attr, len(attr))
    ruleset = int(libc.syscall(SYS_LANDLOCK_CREATE_RULESET, buffer, ctypes.c_size_t(len(attr)), 0))
    if ruleset < 0:
        raise SandboxError("landlock", os.strerror(ctypes.get_errno()))
    try:
        for path, rights in [
            *((p, READ_RIGHTS) for p in read_paths),
            *((p, handled) for p in write_paths),
            ("/dev/null", FS_READ_FILE | FS_WRITE_FILE),
        ]:
            _add_rule(libc, ruleset, path, rights & handled)
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise SandboxError("no_new_privs", os.strerror(ctypes.get_errno()))
        if int(libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0)) != 0:
            raise SandboxError("landlock", os.strerror(ctypes.get_errno()))
    finally:
        os.close(ruleset)
    return abi


def _add_rule(libc: ctypes.CDLL, ruleset: int, path: str, rights: int) -> None:
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    try:
        if not os.path.isdir(path):
            rights &= FILE_RIGHTS
        attr = struct.pack("=Qi", rights, fd)
        buffer = ctypes.create_string_buffer(attr, len(attr))
        if int(libc.syscall(SYS_LANDLOCK_ADD_RULE, ruleset, LANDLOCK_RULE_PATH_BENEATH, buffer, 0)):
            raise SandboxError("landlock", f"rule: {os.strerror(ctypes.get_errno())}")
    finally:
        os.close(fd)


@dataclass(frozen=True)
class _Insn:
    code: int
    k: int
    jt: str | int = 0
    jf: str | int = 0


def _assemble(program: Sequence[_Insn | str]) -> bytes:
    """``sock_filter`` array from instructions and labels (jump targets by name)."""
    labels: dict[str, int] = {}
    insns: list[_Insn] = []
    for entry in program:
        if isinstance(entry, str):
            labels[entry] = len(insns)
        else:
            insns.append(entry)
    out = b""
    for position, insn in enumerate(insns):
        jumps = []
        for target in (insn.jt, insn.jf):
            if isinstance(target, str):
                offset = labels[target] - position - 1
                if not 0 <= offset <= 255:
                    raise SandboxError("seccomp", "jump out of range")
                jumps.append(offset)
            else:
                jumps.append(target)
        out += struct.pack("=HBBI", insn.code, jumps[0], jumps[1], insn.k & 0xFFFFFFFF)
    return out


def seccomp_program(own_pid: int, *, allow_listen: bool = True) -> bytes:
    """The BPF program described in the module docstring, for x86-64. Without
    ``allow_listen`` (the test runner) ``bind`` and ``listen`` are refused as well."""
    listening: list[_Insn | str] = (
        []
        if allow_listen
        else [_Insn(JMP_JEQ_K, NR_BIND, "eacces", 0), _Insn(JMP_JEQ_K, NR_LISTEN, "eacces", 0)]
    )
    program: list[_Insn | str] = [
        _Insn(LD_W_ABS, OFFSET_ARCH),
        _Insn(JMP_JEQ_K, AUDIT_ARCH_X86_64, 0, "kill"),
        _Insn(LD_W_ABS, OFFSET_NR),
        _Insn(JMP_JGE_K, X32_SYSCALL_BIT, "enosys", 0),
        _Insn(JMP_JEQ_K, NR_SOCKET, "socket", 0),
        _Insn(JMP_JEQ_K, NR_CONNECT, "eacces", 0),
        _Insn(JMP_JEQ_K, NR_CLONE, "clone", 0),
        _Insn(JMP_JEQ_K, NR_KILL, "own_pid", 0),
        _Insn(JMP_JEQ_K, NR_TGKILL, "own_pid", 0),
        _Insn(JMP_JEQ_K, NR_TKILL, "eperm", 0),
        _Insn(JMP_JEQ_K, NR_RT_SIGQUEUEINFO, "own_pid", 0),
        _Insn(JMP_JEQ_K, NR_RT_TGSIGQUEUEINFO, "own_pid", 0),
        _Insn(JMP_JEQ_K, NR_PRLIMIT64, "self_arg0", 0),
        *(_Insn(JMP_JEQ_K, nr, "sched_arg0", 0) for nr in SCHEDULING_ARG0),
        _Insn(JMP_JEQ_K, NR_SETPRIORITY, "setpriority", 0),
        _Insn(JMP_JEQ_K, NR_IOPRIO_SET, "ioprio_set", 0),
        *listening,
        *(_Insn(JMP_JEQ_K, nr, "eperm", 0) for nr in DENIED_EPERM),
        *(_Insn(JMP_JEQ_K, nr, "enosys", 0) for nr in DENIED_ENOSYS),
        _Insn(RET_K, RET_ALLOW),
        "socket",
        _Insn(LD_W_ABS, _arg(0)),
        _Insn(JMP_JEQ_K, AF_UNIX, 0, "eacces"),
        _Insn(LD_W_ABS, _arg(1)),
        _Insn(ALU_AND_K, SOCK_TYPE_MASK),
        _Insn(JMP_JEQ_K, SOCK_STREAM, "allow", "eacces"),
        "clone",
        _Insn(LD_W_ABS, _arg(0)),
        _Insn(JMP_JSET_K, CLONE_THREAD, "allow", "eperm"),
        "own_pid",
        _Insn(LD_W_ABS, _arg(0)),
        _Insn(JMP_JEQ_K, own_pid, "allow", "eperm"),
        "self_arg0",
        _Insn(LD_W_ABS, _arg(0)),
        _Insn(JMP_JEQ_K, 0, "allow", 0),
        _Insn(JMP_JEQ_K, own_pid, "allow", "eperm"),
        "sched_arg0",
        _Insn(LD_W_ABS, _arg(0)),
        _Insn(JMP_JEQ_K, 0, "allow", 0),
        _Insn(JMP_JEQ_K, own_pid, "allow", "ignore"),
        "setpriority",
        _Insn(LD_W_ABS, _arg(0)),
        _Insn(JMP_JEQ_K, PRIO_PROCESS, "sched_arg1", "eperm"),
        "ioprio_set",
        _Insn(LD_W_ABS, _arg(0)),
        _Insn(JMP_JEQ_K, IOPRIO_WHO_PROCESS, "sched_arg1", "eperm"),
        "sched_arg1",
        _Insn(LD_W_ABS, _arg(1)),
        _Insn(JMP_JEQ_K, 0, "allow", 0),
        _Insn(JMP_JEQ_K, own_pid, "allow", "ignore"),
        "allow",
        _Insn(RET_K, RET_ALLOW),
        "ignore",
        _Insn(RET_K, RET_ERRNO | 0),
        "eperm",
        _Insn(RET_K, RET_ERRNO | EPERM),
        "eacces",
        _Insn(RET_K, RET_ERRNO | EACCES),
        "enosys",
        _Insn(RET_K, RET_ERRNO | ENOSYS),
        "kill",
        _Insn(RET_K, RET_KILL_PROCESS),
    ]
    return _assemble(program)


def install_seccomp(*, allow_listen: bool = True) -> None:
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise SandboxError("seccomp", "only Linux x86-64 is supported")
    libc = _libc()
    code = seccomp_program(os.getpid(), allow_listen=allow_listen)
    count = len(code) // 8
    buffer = ctypes.create_string_buffer(code, len(code))

    class SockFprog(ctypes.Structure):
        _fields_ = (("len", ctypes.c_ushort), ("filter", ctypes.c_void_p))

    prog = SockFprog(count, ctypes.cast(buffer, ctypes.c_void_p))
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise SandboxError("no_new_privs", os.strerror(ctypes.get_errno()))
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0) != 0:
        raise SandboxError("seccomp", os.strerror(ctypes.get_errno()))


def self_check() -> None:
    """The confinement must hold, or nothing runs."""
    libc = _libc()
    if libc.prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != SECCOMP_MODE_FILTER:
        raise SandboxError("check", "seccomp is not active")
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except PermissionError:
        pass
    else:
        probe.close()
        raise SandboxError("check", "an IP socket could be created")
    try:
        with open("/proc/self/status", "rb"):
            pass
    except PermissionError:
        pass
    else:
        raise SandboxError("check", "the file system is not restricted")


def confine(config: Config) -> int:
    """Limits, Landlock, seccomp, check. Returns the Landlock ABI used. An action script
    needs the run mode's Landlock ABI, checked before anything is set."""
    run_mode = config.mode is Mode.RUN
    if config.mode in (ActionMode.ACTION, Mode.KERNEL) and landlock_abi() < MIN_RUN_LANDLOCK_ABI:
        raise SandboxError("landlock", f"ABI {MIN_RUN_LANDLOCK_ABI} or later is required")
    set_limits(config.limits)
    if run_mode and landlock_abi() < MIN_RUN_LANDLOCK_ABI:
        raise SandboxError("landlock", f"ABI {MIN_RUN_LANDLOCK_ABI} or later is required")
    abi = restrict_filesystem(config.read_paths, [config.workdir])
    install_seccomp(allow_listen=run_mode)
    self_check()
    return abi


def _connect_channel() -> socket.socket:
    path = os.environ.pop(CHANNEL_PATH_ENV, None)
    if path is None:
        raise SandboxError("channel", "no channel path")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(path)
    except OSError as error:
        sock.close()
        raise SandboxError("channel", type(error).__name__) from None
    os.environ[CHANNEL_FD_ENV] = str(sock.fileno())
    return sock


def _send(sock: socket.socket, message: dict[str, object]) -> None:
    sock.sendall(json.dumps(message, separators=(",", ":")).encode() + b"\n")


def _no_pipe(thread: object) -> None:
    setattr(thread, "_pipe_flag", False)  # noqa: B010 - ipykernel's private flag


def _kernel_without_network() -> None:
    """ipykernel opens two TCP sockets of its own: the IOPub pipe for the output of forked
    subprocesses (no process can fork here) and the debugger (never requested). Both are
    switched off before the kernel starts, so it needs Unix sockets only."""
    from ipykernel import debugger, iostream

    setattr(debugger, "_is_debugpy_available", False)  # noqa: B010 - ipykernel's private flag
    setattr(iostream.IOPubThread, "_setup_pipe_in", _no_pipe)  # noqa: B010 - ipykernel's private method


def main(argv: Sequence[str]) -> int:
    """Confine this process and hand it to the flow; any error before the flow runs fails
    closed: the worker gets ``failed`` with the step and the flow never starts."""
    if len(argv) != 2:
        return 64
    sock = None
    try:
        config = Config.from_json(Path(argv[1]).read_text(encoding="utf-8"))
        sock = _connect_channel()
        os.chdir(config.workdir)
        if config.mode is ActionMode.ACTION:
            from knots.connector import _runner

            if config.test is not None:
                import coverage
                import pytest

                from knots.connector import testing  # noqa: F401 - loaded before the confinement
        elif config.mode is Mode.RUN:
            from ipykernel import kernelapp

            import knots  # noqa: F401 - loaded before the confinement

            _kernel_without_network()
        elif config.mode is Mode.KERNEL:
            from knots import kernel
        else:
            import coverage  # noqa: F401 - loaded before the confinement
            import pytest  # noqa: F401 - loaded before the confinement

            from knots import harness
        abi = confine(config)
    except SandboxError as error:
        if sock is not None:
            _send(sock, {"op": "sandbox", "status": "failed", "step": error.step})
        return 70
    except Exception as error:
        if sock is not None:
            _send(sock, {"op": "sandbox", "status": "failed", "step": type(error).__name__})
        return 70
    _send(sock, {"op": "sandbox", "status": "ready", "landlockAbi": abi})
    fd = sock.detach()
    if config.mode is ActionMode.ACTION:
        if config.script is None:
            return 64
        workdir = Path(config.workdir)
        if config.test is not None:
            return _runner.run_test(workdir, config.script, config.test, fd)
        return _runner.run_action(workdir, config.script, fd)
    if config.mode is Mode.KERNEL:
        if config.notebook is None:
            return 64
        return kernel.serve(Path(config.workdir), config.notebook, fd)
    if config.mode is Mode.RUN:
        if config.connection_file is None:
            return 64
        sys.argv = ["knots-kernel", "-f", config.connection_file, "--no-stdout", "--no-stderr"]
        kernelapp.launch_new_instance()
        return 0
    return harness.run_test(config, fd)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
