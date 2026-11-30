"""A notebook's test in the flow sandbox, in the notebook's own folder layout (ADR 0011).

``FlowRunner.test`` runs ``test_flow.py`` next to ``flow.ipynb``; a notebook of ADR 0021
has its test in ``tests/test_<stem>.py`` and its fixtures in ``fixtures/<source>/``, and its
lint needs the file name (``kind_mismatch``). So the files are written below the run's
private directory in the flat copy every test is written for (FT-012,
``vibesoar_connector_sdk.content.layout.flat_test_copy``: the notebook next to ``tests/``,
not in its kind's folder as in the repository)::

    <private>/nb/<stem>.ipynb
    <private>/nb/tests/test_<stem>.py
    <private>/nb/fixtures/<source>/<request>.json

and ``python -I -m knots.sandbox test`` runs the test with line coverage of every code
cell of the notebook and no coverage exclusions (``knots.harness``), confined exactly as a
flow's test: an empty environment, Landlock, seccomp, limits, no network. The report is
validated by the caller (``report_of``). A run may leave result files below one folder of
its private directory (``collect``); they are read back before the directory is removed,
bounded in size, and validated by the caller. Nothing of the kernel's output is kept.
"""

import asyncio
import contextlib
import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from knots.protocol import Mode
from knots.sandbox import Config, default_read_paths

from vibesoar_worker.flows.channel import Channel
from vibesoar_worker.flows.metrics import fd_budget_refusal
from vibesoar_worker.flows.sandbox import (
    SandboxSettings,
    TestOutcome,
    environment,
    error_summary,
    private_directory,
    resource_summary,
)

FOLDER: Final = "nb"
MAX_COLLECTED_BYTES: Final = 16 * 1024 * 1024
"""What a run may hand back in result files, in all."""
_PATH: Final = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}(/[a-z0-9][a-z0-9_.-]{0,99}){0,4}$")


class SandboxFilesError(ValueError):
    """A path of the files is not a plain relative path."""


@dataclass(frozen=True)
class SandboxRun:
    outcome: TestOutcome
    collected: dict[str, bytes] = field(default_factory=dict)
    """Files the run left below ``collect``, by path inside it."""


def _check(path: str) -> str:
    if not _PATH.match(path) or ".." in path.split("/"):
        raise SandboxFilesError(path)
    return path


def _kill_group(pid: int | None) -> None:
    if pid is None:
        return
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(os.getpgid(pid), signal.SIGKILL)


def _sandbox_summary(channel: Channel) -> str | None:
    state = channel.state.sandbox
    if state is None or state == "ready":
        return None
    return "SandboxUnavailable: " + state.removeprefix("failed:")[:60]


def _collect(directory: Path) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    total = 0
    if not directory.is_dir() or directory.is_symlink():
        return found
    for entry in sorted(directory.rglob("*")):
        if entry.is_symlink() or not entry.is_file():
            continue
        total += entry.stat().st_size
        if total > MAX_COLLECTED_BYTES:
            break
        found[entry.relative_to(directory).as_posix()] = entry.read_bytes()
    return found


async def run_test_files(
    files: Mapping[str, bytes],
    *,
    notebook: str,
    test: str,
    settings: SandboxSettings,
    collect: str | None = None,
) -> SandboxRun:
    """Run ``test`` against ``notebook`` (both keys of ``files``, paths inside the folder)
    in the sandbox with coverage; ``collect`` names a folder whose files come back. An
    ``OSError`` of the directory, the channel or the process is a lack of resources."""
    started = time.monotonic()
    refused = fd_budget_refusal(settings.fd_reserve)
    if refused is not None:
        return SandboxRun(TestOutcome(None, refused, time.monotonic() - started))
    for path in (*files, notebook, test, *(() if collect is None else (collect,))):
        _check(path)
    try:
        return await _run(files, notebook, test, settings, collect, started)
    except OSError as error:
        return SandboxRun(TestOutcome(None, resource_summary(error), time.monotonic() - started))


async def _run(
    files: Mapping[str, bytes],
    notebook: str,
    test: str,
    settings: SandboxSettings,
    collect: str | None,
    started: float,
) -> SandboxRun:
    async with private_directory() as workdir, Channel(workdir, Mode.TEST) as channel:
        folder = workdir / FOLDER
        folder.mkdir()
        for path, data in files.items():
            target = folder / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        config = Config(
            mode=Mode.TEST,
            workdir=str(workdir),
            read_paths=tuple(default_read_paths()),
            limits=settings.limits(settings.test_timeout_seconds),
            notebook=f"{FOLDER}/{notebook}",
            test=f"{FOLDER}/{test}",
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
            summary = _sandbox_summary(channel) or error_summary("TestProcessEnded")
        report = channel.state.report if summary is None else None
        collected = (
            await asyncio.to_thread(_collect, folder / collect) if collect is not None else {}
        )
        return SandboxRun(TestOutcome(report, summary, time.monotonic() - started), collected)


__all__ = ["FOLDER", "SandboxFilesError", "SandboxRun", "run_test_files"]
