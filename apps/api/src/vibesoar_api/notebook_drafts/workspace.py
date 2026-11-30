"""A draft's saved files, read from its worktree without trusting it.

The worktree lives in the editor's volume, so anything in it may have been made by the
editor: a symbolic link to a file of the API's container, a device, a name git would
quote, a folder swapped for a link while it is read. The files are therefore read with
``os.fwalk`` and ``O_NOFOLLOW`` relative to directory descriptors, regular files only,
within the folder rules' ceilings (a file 2 MiB, the folder 8 MiB, at most 1000 files,
names that are content paths). Dot files and ``__pycache__`` (the editor's and Python's
own) are skipped; any other name that is not a content path, any link and any special
file is a problem, and a draft with problems cannot be submitted.

Git blob ids are computed here (``blob <size>\\0<data>`` with the repository's object
format), so reading a draft never writes into the repository.
"""

import errno
import hashlib
import os
import shutil
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from knots.repository import CONTENT_PATH, MAX_BLOB

from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import CAPABILITIES_FOLDER, MAX_DRAFT_PATHS, MAX_FOLDER_BYTES

SKIPPED_DIRS: Final = frozenset({"__pycache__"})
MAX_DEPTH: Final = 7
"""Folders below ``capabilities/<capability>/`` (a content path has at most nine levels)."""
_OPEN_DIR: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_OPEN_FILE: Final = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


@dataclass(frozen=True)
class Saved:
    """The capability folder as the draft holds it: files by content path, and the
    problems that keep it from being submitted (reason codes with their count)."""

    files: Mapping[str, bytes]
    problems: Mapping[str, int] = field(default_factory=dict)


def folder_of(capability: Capability) -> str:
    return f"{CAPABILITIES_FOLDER}/{capability.value}"


def blob_id(data: bytes, object_format: str) -> str:
    """The git blob id of ``data`` (``sha1`` or ``sha256`` repositories)."""
    name = "sha1" if object_format == "sha1" else "sha256"
    return hashlib.new(name, b"blob %d\x00" % len(data) + data, usedforsecurity=False).hexdigest()


def content_sha256(blobs: Mapping[str, str]) -> str:
    """The draft's content hash: its files' content paths and blob ids, sorted."""
    lines = "".join(f"{path}\x00{oid}\n" for path, oid in sorted(blobs.items()))
    return hashlib.sha256(lines.encode()).hexdigest()


def _path(prefix: str, relative: str, name: str) -> str:
    return f"{prefix}/{relative}/{name}" if relative else f"{prefix}/{name}"


def _valid(path: str) -> bool:
    return bool(CONTENT_PATH.match(path)) and ".." not in path and len(path) <= 200


def _skipped(name: str) -> bool:
    return name.startswith(".") or name in SKIPPED_DIRS


def _open_folder(root: Path, folder: Path, capability: Capability) -> int | None:
    """The capability folder of the worktree ``<root>/<user>/<name>``, opened component by
    component from the drafts folder without following a link (the editor owns every
    component below ``root``); ``None`` when it does not exist."""
    if folder.parent.parent != root:
        return None
    try:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return None
    for part in (folder.parent.name, folder.name, CAPABILITIES_FOLDER, capability.value):
        try:
            child = os.open(part, _OPEN_DIR, dir_fd=fd)
        except OSError:
            os.close(fd)
            return None
        os.close(fd)
        fd = child
    return fd


def _read(name: str, dir_fd: int, budget: int) -> bytes | str:
    """A regular file's bytes, or the reason it is refused."""
    try:
        fd = os.open(name, _OPEN_FILE, dir_fd=dir_fd)
    except OSError as error:
        return (
            "draft_file_type" if error.errno in (errno.ELOOP, errno.ENXIO) else "draft_unreadable"
        )
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return "draft_file_type"
        if info.st_size > min(MAX_BLOB, budget):
            return "draft_too_large"
        chunks: list[bytes] = []
        left = min(MAX_BLOB, budget) + 1
        while left > 0:
            chunk = os.read(fd, min(left, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
        data = b"".join(chunks)
        return "draft_too_large" if len(data) > min(MAX_BLOB, budget) else data
    finally:
        os.close(fd)


def read_saved(drafts: Path, workspace: Path, capability: Capability) -> Saved:
    """Every file of ``capabilities/<capability>/`` in the worktree (blocking). A link to a
    folder is never followed: it counts as ``draft_file_type``."""
    root = _open_folder(drafts, workspace, capability)
    if root is None:
        return Saved(files={})
    prefix = folder_of(capability)
    files: dict[str, bytes] = {}
    problems: dict[str, int] = {}
    total = 0

    def problem(reason: str) -> None:
        problems[reason] = problems.get(reason, 0) + 1

    try:
        for top, dirs, names, dir_fd in os.fwalk(".", dir_fd=root, follow_symlinks=False):
            relative = "" if top == "." else top.removeprefix("./")
            depth = 0 if not relative else relative.count("/") + 1
            kept: list[str] = []
            for name in sorted(dirs):
                if _skipped(name):
                    continue
                try:
                    info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError:
                    problem("draft_unreadable")
                    continue
                linked_folder = not stat.S_ISDIR(info.st_mode)
                if linked_folder:
                    problem("draft_file_type")
                    continue
                if depth >= MAX_DEPTH or not _valid(_path(prefix, relative, name)):
                    problem("draft_path_invalid")
                    continue
                kept.append(name)
            dirs[:] = kept
            for name in sorted(names):
                if _skipped(name):
                    continue
                path = _path(prefix, relative, name)
                try:
                    info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError:
                    problem("draft_unreadable")
                    continue
                if not stat.S_ISREG(info.st_mode):
                    problem("draft_file_type")
                    continue
                if not _valid(path):
                    problem("draft_path_invalid")
                    continue
                if len(files) >= MAX_DRAFT_PATHS:
                    problem("draft_too_many_files")
                    continue
                data = _read(name, dir_fd, MAX_FOLDER_BYTES - total)
                if isinstance(data, str):
                    problem(data)
                    continue
                total += len(data)
                files[path] = data
    finally:
        os.close(root)
    return Saved(files=files, problems=problems)


def prepare(drafts: Path, workspace: Path) -> None:
    """The person's folder ``<drafts>/<user>`` as a real folder before a worktree is made
    in it: a link the editor put there is removed, never followed."""
    person = drafts / workspace.parent.name
    if person.is_symlink() or (person.exists() and not person.is_dir()):
        person.unlink()
    person.mkdir(mode=0o770, exist_ok=True)


def remove(drafts: Path, workspace: Path) -> None:
    """Remove a worktree's folder ``<drafts>/<user>/<name>``. A link in its place, or in
    place of the person's folder, is removed itself and never followed; ``shutil.rmtree``
    never follows a link inside it."""
    person = drafts / workspace.parent.name
    if person.is_symlink():
        person.unlink()
        return
    if not person.is_dir():
        return
    target = person / workspace.name
    if target.is_symlink() or (target.exists() and not target.is_dir()):
        target.unlink()
    elif target.is_dir():
        shutil.rmtree(target)


__all__ = ["Saved", "blob_id", "content_sha256", "folder_of", "prepare", "read_saved", "remove"]
