"""One person's editor, confined to that person (NB-075, ADR 0022 E5).

``python -I -m knots_claude.confine --home H --drafts D --tmp T -- <argv>`` applies a
Landlock domain to itself and then runs ``argv`` in it, so the person's code-server and
everything it starts (the extension host, Claude Code, terminals, the kernel launcher)
can:

- read and run the image (``/usr``, ``/opt``, ``/etc``, ...) and read ``/proc``;
- read and write only that person's editor home, drafts folder and temporary folder (and
  ``/dev``);
- not signal, trace or read the memory and environment of any process outside the
  domain, and not connect to an abstract Unix socket outside it (Landlock ABI 6 scopes).

So one platform admin's terminal or Claude session cannot read another's Claude sign-in
(``~/.claude/.credentials.json``), their drafts or their editor's session secret. TCP is
not restricted here: the egress proxy and the kernel bridge on 127.0.0.1 need it, the
container's networks reach nothing else, and each kernel is confined again by
``knots.sandbox`` (no network at all). Below ABI 6 it refuses to start (fail closed).
"""

import argparse
import ctypes
import os
import platform
import struct
import sys
from collections.abc import Sequence
from typing import Final

SYS_LANDLOCK_CREATE_RULESET: Final = 444
SYS_LANDLOCK_ADD_RULE: Final = 445
SYS_LANDLOCK_RESTRICT_SELF: Final = 446
LANDLOCK_CREATE_RULESET_VERSION: Final = 1
LANDLOCK_RULE_PATH_BENEATH: Final = 1
PR_SET_NO_NEW_PRIVS: Final = 38

FS_EXECUTE: Final = 1 << 0
FS_WRITE_FILE: Final = 1 << 1
FS_READ_FILE: Final = 1 << 2
FS_READ_DIR: Final = 1 << 3
FS_V1_ALL: Final = (1 << 13) - 1
FS_REFER: Final = 1 << 13
FS_TRUNCATE: Final = 1 << 14
FS_IOCTL_DEV: Final = 1 << 15
SCOPE_ABSTRACT_UNIX_SOCKET: Final = 1 << 0
SCOPE_SIGNAL: Final = 1 << 1
FILE_RIGHTS: Final = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV
MIN_ABI: Final = 6

READ_RUN: Final = FS_READ_FILE | FS_READ_DIR | FS_EXECUTE
READ: Final = FS_READ_FILE | FS_READ_DIR
SYSTEM: Final = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt")
"""The image, read and run: no person's data lives there."""
READ_ONLY: Final = ("/proc", "/sys")


class ConfineError(RuntimeError):
    """Landlock is missing, too old, or refused a rule: the editor does not start."""


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def landlock_abi() -> int:
    if platform.system() != "Linux":
        return 0
    version = int(
        _libc().syscall(
            SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0), LANDLOCK_CREATE_RULESET_VERSION
        )
    )
    return max(version, 0)


def handled_fs(abi: int) -> int:
    handled = FS_V1_ALL
    if abi >= 2:
        handled |= FS_REFER
    if abi >= 3:
        handled |= FS_TRUNCATE
    if abi >= 5:
        handled |= FS_IOCTL_DEV
    return handled


def _add(libc: ctypes.CDLL, ruleset: int, path: str, rights: int) -> None:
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
            raise ConfineError(f"rule: {os.strerror(ctypes.get_errno())}")
    finally:
        os.close(fd)


def rules(own: Sequence[str]) -> list[tuple[str, str]]:
    """The domain as ``(path, "run" | "read" | "own")``: for the README and the tests."""
    return [
        *((p, "run") for p in SYSTEM),
        *((p, "read") for p in READ_ONLY),
        ("/dev", "own"),
        *((p, "own") for p in own),
    ]


def restrict(own: Sequence[str]) -> int:
    """Landlock this process as :func:`rules` says; returns the ABI used."""
    abi = landlock_abi()
    if abi < MIN_ABI:
        raise ConfineError(f"Landlock ABI {MIN_ABI} or later is required (found {abi})")
    for path in own:
        if not os.path.isabs(path) or os.path.realpath(path) != os.path.normpath(path):
            raise ConfineError("own folders are absolute and contain no link")
    libc = _libc()
    handled = handled_fs(abi)
    attr = struct.pack("=QQQ", handled, 0, SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL)
    buffer = ctypes.create_string_buffer(attr, len(attr))
    ruleset = int(libc.syscall(SYS_LANDLOCK_CREATE_RULESET, buffer, ctypes.c_size_t(len(attr)), 0))
    if ruleset < 0:
        raise ConfineError(os.strerror(ctypes.get_errno()))
    rights = {"run": READ_RUN, "read": READ, "own": handled}
    try:
        for path, kind in rules(own):
            _add(libc, ruleset, path, rights[kind] & handled)
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise ConfineError(os.strerror(ctypes.get_errno()))
        if int(libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0)) != 0:
            raise ConfineError(os.strerror(ctypes.get_errno()))
    finally:
        os.close(ruleset)
    return abi


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="knots_claude.confine")
    parser.add_argument("--own", action="append", default=[], required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("a command to run is required")
    try:
        restrict(args.own)
    except ConfineError as error:
        print(f"knots_claude.confine: {error}", file=sys.stderr)  # noqa: T201 - the CLI reports its refusal on stderr
        return 70
    os.execv(command[0], command)  # noqa: S606 - the router's own argv, no shell


if __name__ == "__main__":  # pragma: no cover - the script entry point, tests call main()
    raise SystemExit(main())
