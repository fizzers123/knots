"""Action scripts in the sandbox (ADR 0018 CG15, K4, K12; issue CN-023).

A connector definition may implement one action with a Python script
(``connectors/<id>/actions/<action>.py``). Scripts run **only here, in the worker**, each
run in a fresh sandboxed process (``python -I -m knots.sandbox action``): the flow
sandbox's run-mode confinement (Landlock ABI 6 or later, seccomp, rlimits), an empty
environment, no ``/proc``, no repository, no secrets file, no socket but the channel,
no process, no file outside its private directory, and an import allowlist
(``knots.connector`` and pure standard library modules).

**The channel bridge.** Every ``ctx.request(name, **params)`` of the script arrives on the
run's Unix socket and becomes one ``BrokerChannel.handle`` call (CN-012): only the names
of the action's ``uses``, only declared params, sent through the run's ``BrokerSession``
with exactly the guardrails of a declarative action (read mode in a dry run and a
``testing`` run, the write budget, the purity proof, egress). The script gets the
redacted first page, or a product error code (``timeout``, ``product_refused``, ...) it
may handle. A **guardrail refusal is not answered**: the run stops at once with the code
(``BrokerRefusedError``), the process is killed, and nothing the script does afterwards
reaches the product. The bridge adds its own bounds: at most ``max_requests`` requests a
run (``request_budget_exceeded``), ``ctx.wait`` within the action's timeout
(``wait_refused``), one result, validated (``result_invalid``, ``result_target_refused``,
``result_carries_value``: targets only among the run's targets, and no value the script
read or sent in its message or data).

**Outcomes** (``SandboxScriptRunner.run_script``):

| What happened | Raised or returned |
| --- | --- |
| ``ctx.result(...)`` and a clean end | ``ExecutionResult`` with the run's dry-run flag |
| a guardrail refusal of the broker | ``BrokerRefusedError`` with its code (permanent) |
| a stop of the bridge | ``ScriptStoppedError`` with its code (permanent) |
| ``Refused(code)`` | ``ScriptRefusedError`` (permanent) |
| ``Unavailable(code)`` | ``ScriptUnavailableError`` (retried) |
| any other exception, or no result | ``ScriptFailedError``: ``<type>, line <n>: <code>`` |
| the action's timeout | ``ConnectorTimeoutError``; the process is killed |
| no sandbox (Landlock below ABI 6, a limit, descriptors) | ``ScriptSandboxUnavailableError`` |

No value of a request or a response reaches a log, an error or the result: logs carry
the connector, the action, the outcome, a code, counts and the duration; the script's
output goes to ``/dev/null``; an error summary is a type, a line and a code. The run log's
``requests`` is the number of requests the script asked the broker for, however the run
ended, and ``refused_before_request`` for a run without a result that asked none
(NB-050c); ``writes`` is the writes the broker sent.

**Script tests** (:func:`run_script_tests`, for the replay job of CN-022): each script's
``actions/test_<action>.py`` runs in the same sandbox with ``knots.connector.testing``
(``ReplayBroker`` over the definition's ``fixtures/``) and line coverage of the script;
it passes only with every test passing and 100 % coverage (``# pragma: no cover`` does
not count).

**Act notebooks** (NB-050, ADR 0021 ND9): an Act notebook with several declared requests
compiles to a script implementation (NB-011: the script path
``connectors/<source>/actions/<action>.py``, the notebook's code hash). The runner built
with ``notebooks`` (:meth:`SandboxScriptRunner.for_notebooks`, notebook content path to
bytes) runs such a notebook itself in a fresh sandboxed process per run, in this action
mode: its code cells once, ``knots.act.action()`` as the context, the same bridge and
guardrails. A notebook whose code does not hash to the compiled ``scriptSha256``, or that
is not the notebook of the run's action, does not run (``script_hash_mismatch``); one whose
lint fails runs no cell (``script_error``). An Act notebook with one declared request is
declarative and is never run here. A check job (``CheckJob.scripts``) or a replay's files
may carry the notebook file under the compiled script path itself (``act_notebook_in``):
the runner then runs it as that notebook, and ``run_script_tests`` runs the notebook's own
test (``tests/test_<stem>.py``, carried as ``actions/test_<action>.py``) in the notebook test
sandbox, 100 % line coverage of its code cells, as its ``unit_test`` does.

**The plan run** (:func:`plan_notebook`, ND9's plan shadow): the same notebook in the same
sandbox, on the candidate's read-only broker and a bridge that renders each request,
never sends it, and answers it from PROD's redacted answers of the same run (by request
name, in order). It returns the requests the candidate would have sent and the code it
stopped with (``plan_answer_missing`` for a request PROD's run did not answer).
"""

import asyncio
import builtins
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import AsyncIterator, Awaitable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Final, Literal

from knots.connector.protocol import (
    MAX_ANSWER_BYTES,
    MAX_MESSAGE_BYTES,
    MAX_WAIT_SECONDS,
    REFUSED_CODES,
    SCRIPT_ERROR,
    SDK_EXCEPTIONS,
    SUMMARY_CODES,
    UNAVAILABLE_CODES,
    ActionMode,
    ActionOp,
)
from knots.connector.rules import result_refusal, taint
from knots.connector.testing import Manifest, ParamRule, RequestInfo
from knots.protocol import CHANNEL_PATH_ENV, RUN_TOKEN_ENV
from knots.sandbox import Config, Limits, default_read_paths
from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk.broker import (
    BrokerChannel,
    BrokerRefusal,
    BrokerRefusedError,
    BrokerSession,
    RequestBroker,
)
from vibesoar_connector_sdk.broker.channel import param_allowed
from vibesoar_connector_sdk.broker.paging import PagingRefused, unwrap
from vibesoar_connector_sdk.broker.refusals import RESPONSE_REFUSALS
from vibesoar_connector_sdk.broker.render import Inputs, RenderedRequest
from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.content.folder import DefinitionFolder
from vibesoar_connector_sdk.content.layout import (
    flat_test_copy,
    notebook_test_file,
    parse_repository_path,
    path_of,
)
from vibesoar_connector_sdk.content.notebooks import NotebookRefusedError, read_notebook
from vibesoar_connector_sdk.errors import (
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    PermanentConnectorError,
)
from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_connector_sdk.models import ExecutionResult
from vibesoar_connector_sdk.plan import (
    CompiledDefinition,
    Effect,
    RequestParamType,
    ScriptImplementation,
)
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import NotebookKind, act_stem
from vibesoar_worker.flows.metrics import fd_budget_refusal

log = logging.getLogger("vibesoar.connector.scripts")

type JsonObject = dict[str, JsonValue]

LOG_EVENT: Final = "connector_script"
SANDBOX_COMMAND: Final = ("-I", "-m", "knots.sandbox", ActionMode.ACTION.value)
STOP_CODES: Final = frozenset(BrokerRefusal) - RESPONSE_REFUSALS
"""Broker answers that stop a run: every guardrail refusal (not a product's answer)."""
_EXCEPTION_NAME: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,60}$")
_TEST_ID_PART: Final = re.compile(r"[^a-z0-9_.-]+")


def _builtin_exceptions() -> frozenset[str]:
    return frozenset(
        name
        for name, value in vars(builtins).items()
        if isinstance(value, type) and issubclass(value, BaseException)
    )


EXCEPTION_NAMES: Final = _builtin_exceptions() | SDK_EXCEPTIONS
"""The exception types an error summary may name; any other is ``Error``."""


class ScriptSettings(BaseSettings):
    """``VIBESOAR_CONNECTOR_SCRIPTS_*``: the limits of the script sandbox."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CONNECTOR_SCRIPTS_", env_file=".env", extra="ignore", frozen=True
    )

    startup_timeout_seconds: float = Field(default=30.0, gt=0, le=300)
    """Until the sandbox reports ``ready``; the action's own timeout starts after it."""
    test_timeout_seconds: float = Field(default=120.0, gt=0, le=1800)
    memory_mb: int = Field(default=512, ge=128, le=16384)
    file_mb: int = Field(default=16, ge=1, le=1024)
    max_requests: int = Field(default=100, ge=1, le=1000)
    """Requests one run may make, reads included (``request_budget_exceeded``)."""
    fd_reserve: int = Field(default=128, ge=0, le=65536)

    def limits(self, wall_seconds: float) -> Limits:
        return Limits(
            memory_bytes=self.memory_mb * 1024 * 1024,
            cpu_seconds=int(wall_seconds) + 5,
            file_bytes=self.file_mb * 1024 * 1024,
            open_files=64,
        )


class ScriptStop(StrEnum):
    """Why the bridge stopped a run (the broker's own stops are ``BrokerRefusal``)."""

    REQUEST_BUDGET_EXCEEDED = "request_budget_exceeded"
    WAIT_REFUSED = "wait_refused"
    RESULT_INVALID = "result_invalid"
    RESULT_TARGET_REFUSED = "result_target_refused"
    RESULT_CARRIES_VALUE = "result_carries_value"
    PROTOCOL = "protocol_violation"
    SCRIPT_CHANGED = "script_hash_mismatch"
    """The script's bytes are not the ones the compiled definition names."""
    PLAN_ANSWER_MISSING = "plan_answer_missing"
    """A plan run (ND9): the candidate asked for a request PROD's run has no answer for."""


class ScriptRefusedError(PermanentConnectorError):
    """The script raised ``Refused(code)``."""

    def __init__(self, connector_id: str, action_id: str, code: str) -> None:
        super().__init__(f"{connector_id}: {action_id}: script refused: {code}")
        self.code = code


class ScriptUnavailableError(ConnectorUnavailableError):
    """The script raised ``Unavailable(code)``: retried."""

    def __init__(self, connector_id: str, action_id: str, code: str) -> None:
        super().__init__(f"{connector_id}: {action_id}: script unavailable: {code}")
        self.code = code


class ScriptStoppedError(PermanentConnectorError):
    """The bridge stopped the run."""

    def __init__(self, connector_id: str, action_id: str, code: ScriptStop) -> None:
        super().__init__(f"{connector_id}: {action_id}: script stopped: {code.value}")
        self.code = code


class ScriptFailedError(PermanentConnectorError):
    """Any other end: ``summary`` is ``<type>, line <n>: <code>``, never a value."""

    def __init__(self, connector_id: str, action_id: str, summary: str) -> None:
        super().__init__(f"{connector_id}: {action_id}: script failed: {summary}")
        self.summary = summary


class ScriptSandboxUnavailableError(ConnectorUnavailableError):
    """The sandbox could not be set up; no line of the script ran (fail closed)."""

    def __init__(self, connector_id: str, action_id: str, step: str) -> None:
        super().__init__(f"{connector_id}: {action_id}: script sandbox unavailable: {step}")
        self.step = step


def error_summary(raw: Mapping[str, JsonValue]) -> tuple[str, str]:
    """The sandbox's error report as ``(summary, code)``: the type (built-in or the SDK's,
    else ``Error``), the line, and a code from the catalog (else ``script_error``)."""
    kind = raw.get("type")
    name = kind if isinstance(kind, str) and _EXCEPTION_NAME.match(kind) else "Error"
    name = name if name in EXCEPTION_NAMES else "Error"
    line = raw.get("line")
    found = raw.get("code")
    code = found if isinstance(found, str) and found in SUMMARY_CODES else SCRIPT_ERROR
    where = f", line {line}" if isinstance(line, int) and not isinstance(line, bool) else ""
    return f"{name}{where}: {code}"[:200], code


def _step(status: str | None) -> str:
    if status is None:
        return "no_report"
    step = status.removeprefix("failed:")
    return step if _EXCEPTION_NAME.match(step) else "failed"


class _Stopped(Exception):  # noqa: N818 - internal control flow
    def __init__(self, code: BrokerRefusal | ScriptStop, request: str | None = None) -> None:
        super().__init__(code.value)
        self.code = code
        self.request = request


@dataclass
class _ChannelState:
    sandbox: str | None = None
    landlock_abi: int | None = None
    stop: _Stopped | None = None
    error: JsonObject | None = None
    report: JsonObject | None = None
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    done: asyncio.Event = field(default_factory=asyncio.Event)


class _Bridge:
    """The live run's side of the channel: hello, request, wait, result, error."""

    def __init__(
        self,
        channel: BrokerChannel,
        session: BrokerSession,
        params: ActionParams,
        *,
        timeout_seconds: float,
        max_requests: int,
    ) -> None:
        self._channel = channel
        self._session = session
        self._params_json: JsonObject = params.model_dump(mode="json")
        self._targets = list(dict.fromkeys(params.targets()))
        self._timeout = timeout_seconds
        self._max_requests = max_requests
        self._started: float | None = None
        self._seen: list[JsonValue] = []
        self.requests = 0
        self.result: ExecutionResult | None = None

    def __repr__(self) -> str:
        return f"_Bridge(requests={self.requests})"

    @property
    def writes(self) -> int:
        """The writes the broker sent for this run (CG12)."""
        return self._session.writes

    def start(self) -> JsonObject:
        self._started = time.monotonic()
        return {
            "ok": True,
            "params": self._params_json,
            "dryRun": self._session.dry_run,
            "timeoutSeconds": self._timeout,
        }

    async def request(self, message: JsonObject) -> JsonObject:
        self.requests += 1
        if self.requests > self._max_requests:
            raise _Stopped(ScriptStop.REQUEST_BUDGET_EXCEEDED)
        name, params = message.get("name"), message.get("params")
        known = (
            name
            if isinstance(name, str) and name in self._session.broker.compiled.requests
            else None
        )
        answer = await self._channel.handle({"call": "request", "name": name, "params": params})
        if answer.error is not None:
            if answer.error in STOP_CODES:
                raise _Stopped(BrokerRefusal(answer.error), known)
            return {"ok": False, "error": answer.error}
        if isinstance(params, dict):
            self._seen.extend(params.values())
        items: list[JsonValue] = list(answer.items)
        self._seen.extend([items, answer.body])
        return {"ok": True, "items": items, "body": answer.body, "next": answer.next}

    async def wait(self, message: JsonObject) -> JsonObject:
        seconds = message.get("seconds")
        elapsed = time.monotonic() - (self._started or time.monotonic())
        if (
            isinstance(seconds, bool)
            or not isinstance(seconds, int | float)
            or not 0 < seconds <= MAX_WAIT_SECONDS
            or elapsed + seconds > self._timeout - 1
        ):
            raise _Stopped(ScriptStop.WAIT_REFUSED)
        await asyncio.sleep(float(seconds))
        return {"ok": True}

    def record(self, message: JsonObject) -> JsonObject:
        if self.result is not None:
            raise _Stopped(ScriptStop.PROTOCOL)
        targets, text, data = message.get("targets"), message.get("message"), message.get("data")
        refusal = result_refusal(
            targets,
            text,
            data,
            allowed_targets=self._targets,
            tainted=taint(self._seen, known=[self._params_json]),
        )
        if refusal is not None:
            raise _Stopped(ScriptStop(refusal))
        try:
            self.result = ExecutionResult.model_validate(
                {"dryRun": self._session.dry_run, "targets": targets, "message": text, "data": data}
            )
        except ValidationError:
            raise _Stopped(ScriptStop.RESULT_INVALID) from None
        return {"ok": True}


class _ScriptChannel:
    """A Unix socket server in the run's private directory, for exactly one client."""

    def __init__(self, workdir: Path, bridge: _Bridge | None) -> None:
        self.path = workdir / "knots.sock"
        self.token = secrets.token_urlsafe(32)
        self.state = _ChannelState()
        self._bridge = bridge
        self._server: asyncio.Server | None = None
        self._connected = False
        self._greeted = False
        self._task: asyncio.Task[None] | None = None

    async def __aenter__(self) -> "_ScriptChannel":
        self._server = await asyncio.start_unix_server(
            self._client, path=str(self.path), limit=MAX_MESSAGE_BYTES + 1
        )
        self.path.chmod(0o600)
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
        with contextlib.suppress(FileNotFoundError):
            self.path.unlink()

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._connected:
            writer.close()
            self.state.stop = _Stopped(ScriptStop.PROTOCOL)
            self.state.done.set()
            return
        self._connected = True
        self._task = asyncio.current_task()
        try:
            while True:
                try:
                    line = await reader.readuntil(b"\n")
                except asyncio.IncompleteReadError:
                    break
                except asyncio.LimitOverrunError:
                    raise _Stopped(ScriptStop.PROTOCOL) from None
                answer = await self._handle(line)
                if answer is None:
                    continue
                data = json.dumps(answer, separators=(",", ":")).encode() + b"\n"
                if len(data) > MAX_ANSWER_BYTES:
                    data = b'{"ok":false,"error":"invalid_response"}\n'
                writer.write(data)
                await writer.drain()
        except _Stopped as stopped:
            self.state.stop = stopped
        except (ConnectionError, OSError):
            pass
        finally:
            self.state.ready.set()
            self.state.done.set()
            writer.close()

    def _object(self, line: bytes) -> JsonObject:
        try:
            message: JsonValue = json.loads(line)
        except (ValueError, RecursionError):
            raise _Stopped(ScriptStop.PROTOCOL) from None
        if not isinstance(message, dict):
            raise _Stopped(ScriptStop.PROTOCOL)
        return message

    async def _handle(self, line: bytes) -> JsonObject | None:
        """Without a bridge (a script test) the channel takes one report, nothing else."""
        message = self._object(line)
        op = message.get("op")
        if self.state.sandbox is None:
            if op != "sandbox":
                raise _Stopped(ScriptStop.PROTOCOL)
            status = message.get("status")
            abi = message.get("landlockAbi")
            if status == "ready":
                self.state.sandbox = "ready"
                self.state.landlock_abi = abi if isinstance(abi, int) else None
                self.state.ready.set()
                return None
            step = message.get("step")
            self.state.sandbox = f"failed:{step if isinstance(step, str) else 'unknown'}"
            self.state.ready.set()
            raise _Stopped(ScriptStop.PROTOCOL)
        bridge = self._bridge
        if bridge is None:
            report = message.get("report")
            if op != ActionOp.REPORT.value or not isinstance(report, dict) or self.state.report:
                raise _Stopped(ScriptStop.PROTOCOL)
            self.state.report = report
            return None
        if not self._greeted:
            token = message.get("token")
            if (
                op != ActionOp.HELLO.value
                or not isinstance(token, str)
                or not secrets.compare_digest(token, self.token)
            ):
                raise _Stopped(ScriptStop.PROTOCOL)
            self._greeted = True
            return bridge.start()
        if self.state.error is not None:
            raise _Stopped(ScriptStop.PROTOCOL)
        if op == ActionOp.REQUEST.value and bridge.result is None:
            return await bridge.request(message)
        if op == ActionOp.WAIT.value and bridge.result is None:
            return await bridge.wait(message)
        if op == ActionOp.RESULT.value:
            return bridge.record(message)
        if op == ActionOp.ERROR.value:
            self.state.error = message
            return None
        raise _Stopped(ScriptStop.PROTOCOL)


def environment(workdir: Path, channel_path: Path, token: str) -> dict[str, str]:
    """Everything the sandbox's environment contains; the runner empties it before the
    script's first line (the channel path and the token are used up by then)."""
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(workdir),
        "TMPDIR": str(workdir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        CHANNEL_PATH_ENV: str(channel_path),
        RUN_TOKEN_ENV: token,
    }


@contextlib.asynccontextmanager
async def private_directory() -> AsyncIterator[Path]:
    """A fresh directory only this process can read: ``mkdtemp`` creates it with mode
    0700."""
    path = Path(tempfile.mkdtemp(prefix="knots-action-"))
    try:
        yield path
    finally:
        await asyncio.to_thread(shutil.rmtree, path, True)


def _kill(process: asyncio.subprocess.Process) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    with contextlib.suppress(ProcessLookupError):
        process.kill()


async def _first(*waits: Awaitable[object]) -> None:
    tasks = [asyncio.ensure_future(w) for w in waits]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@dataclass(frozen=True)
class _Ended:
    timed_out: bool
    seconds: float


async def _run_sandbox(
    workdir: Path,
    config: Config,
    channel: _ScriptChannel,
    *,
    startup_seconds: float,
    run_seconds: float,
) -> _Ended:
    """Start the sandbox, wait for its report of ``ready``, then for the end of the run
    (the channel closes, a stop, or the process ends) within ``run_seconds``."""
    started = time.monotonic()
    config_path = workdir / "sandbox.json"
    config_path.write_text(config.to_json(), encoding="utf-8")
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        *SANDBOX_COMMAND,
        str(config_path),
        env=environment(workdir, channel.path, channel.token),
        cwd=str(workdir),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    timed_out = False
    try:
        try:
            async with asyncio.timeout(startup_seconds):
                await _first(channel.state.ready.wait(), process.wait())
        except TimeoutError:
            return _Ended(False, time.monotonic() - started)
        if channel.state.sandbox != "ready":
            return _Ended(False, time.monotonic() - started)
        try:
            async with asyncio.timeout(run_seconds):
                await _first(channel.state.done.wait(), process.wait())
                if channel.state.stop is None:
                    with contextlib.suppress(TimeoutError):
                        async with asyncio.timeout(2.0):
                            await channel.state.done.wait()
        except TimeoutError:
            timed_out = True
    finally:
        _kill(process)
        with contextlib.suppress(Exception):
            await process.wait()
    return _Ended(timed_out, time.monotonic() - started)


def _relative(connector_id: str, content_path: str) -> str:
    """``connectors/<id>/actions/x.py`` -> ``actions/x.py``."""
    prefix = f"connectors/{connector_id}/"
    if not content_path.startswith(prefix):
        msg = "a script of another definition"
        raise ValueError(msg)
    relative = content_path.removeprefix(prefix)
    parts = PurePosixPath(relative).parts
    if len(parts) != 2 or parts[0] != "actions" or not parts[1].endswith(".py"):
        msg = "a script is actions/<name>.py"
        raise ValueError(msg)
    return relative


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class ActNotebookScript:
    """An Act notebook in script form (NB-050, ADR 0021 ND9): the script path its compiled
    definition names (``connectors/<source>/actions/<action with _>.py``, NB-011), the
    notebook's file name in the run's directory and its bytes, and the SHA-256 of its code
    cells (``NotebookFile.code_sha256``, the hash the compiled definition holds)."""

    script: str
    file_name: str
    action_id: str
    data: bytes = field(repr=False)
    code_sha256: str


def act_notebook_script(content_path: str, data: bytes) -> ActNotebookScript:
    """An Act notebook (``capabilities/<capability>/act/act-<source>-<action>.ipynb``, or the
    flat path of a commit from before FT-012's move) checked
    with NB-011's reader: the folder's capability, the kind ``act``, the file name of its
    source and action (ND15). Raises ``ValueError`` (no value in the message)."""
    located = parse_repository_path(content_path, history=True)
    if not isinstance(located, tuple) or located[1].kind is not NotebookKind.ACT:
        msg = "an Act notebook is capabilities/<capability>/act/act-<source>-<action>.ipynb"
        raise ValueError(msg)
    capability, found = located
    try:
        notebook = read_notebook(capability, found.stem, data)
    except (ValueError, NotebookRefusedError):
        msg = "not a valid notebook"
        raise ValueError(msg) from None
    meta = notebook.meta
    if notebook.kind is not NotebookKind.ACT or meta.source is None or meta.action is None:
        msg = "not an Act notebook"
        raise ValueError(msg)
    return ActNotebookScript(
        script=f"connectors/{meta.source}/actions/{meta.action.replace('.', '_')}.py",
        file_name=f"{found.stem}.ipynb",
        action_id=meta.action,
        data=data,
        code_sha256=notebook.code_sha256,
    )


def act_notebook_in(data: bytes) -> ActNotebookScript | None:
    """``data`` as an Act notebook, or ``None``: a check job (CN-022's ``CheckJob.scripts``,
    the replay's files) carries an Act notebook in script form under its compiled script
    path (``actions/<action>.py``), as its file (NB-050). Its folder and file name follow
    from its own ``metadata.knots`` (ND15); the code hash decides whether it may run."""
    if not data.lstrip().startswith(b"{"):
        return None
    try:
        raw: JsonValue = json.loads(data)
    except (ValueError, RecursionError):
        return None
    metadata = raw.get("metadata") if isinstance(raw, dict) else None
    knots = metadata.get("knots") if isinstance(metadata, dict) else None
    if not isinstance(knots, dict):
        return None
    capability, source, action = knots.get("capability"), knots.get("source"), knots.get("action")
    if not (isinstance(capability, str) and isinstance(source, str) and isinstance(action, str)):
        return None
    try:
        path = path_of(Capability(capability), act_stem(source, action))
        return act_notebook_script(path, data)
    except ValueError:
        return None


REFUSED_BEFORE_REQUEST: Final = "refused_before_request"
"""The run log's ``requests`` of a run that ended without a result before its script asked
the broker for any request (NB-050c): refused at the start (a changed script, a version
pinned under it), by the script itself, or with no sandbox. Never ``0``, which reads as
if the product was asked nothing by a run that otherwise worked."""


@dataclass
class _HeldBridge:
    """The run's bridge once it exists, for the log line of a run that raises."""

    bridge: "_Bridge | None" = None


def requests_logged(outcome: str, bridge: "_Bridge | None") -> str:
    """The run log's ``requests``: the requests the script asked the broker for (sent, or
    refused by its guardrails; ``writes`` counts the writes sent), counted however the run
    ends; :data:`REFUSED_BEFORE_REQUEST` for a run without a result that asked none."""
    asked = bridge.requests if bridge is not None else 0
    if asked == 0 and outcome != "ok":
        return REFUSED_BEFORE_REQUEST
    return str(asked)


class SandboxScriptRunner:
    """Runs the scripts of one definition version. ``scripts`` maps content paths
    (``connectors/<id>/actions/<action>.py``) to their bytes; a script runs only if its
    bytes have the SHA-256 the compiled definition names.

    **Act notebooks** (NB-050, ADR 0021 ND9): ``notebooks`` maps notebook content paths
    (``capabilities/<capability>/act/act-<source>-<action>.ipynb``) to their bytes. An Act
    notebook that declares several requests compiles to a script implementation whose
    script is ``connectors/<source>/actions/<action with _>.py`` and whose hash is the
    notebook's code hash (NB-011). Such a run gets the notebook itself, in a fresh sandbox
    process in the action mode: the runner checks that its code cells hash to the compiled
    definition's ``scriptSha256`` and that it is the notebook of the run's action, writes
    it as ``<stem>.ipynb`` into the run's private directory, and the sandbox runs its code
    cells once with ``knots.act.action()`` as the context (``knots.connector._runner``),
    with every guardrail of a script. A notebook whose code changed does not run
    (``script_hash_mismatch``). An Act notebook with one request is declarative and never
    comes here."""

    def __init__(
        self,
        scripts: Mapping[str, bytes],
        *,
        settings: ScriptSettings | None = None,
        notebooks: Mapping[str, bytes] | None = None,
    ) -> None:
        self._scripts = dict(scripts)
        self._settings = settings or ScriptSettings()
        found = [act_notebook_script(path, data) for path, data in (notebooks or {}).items()]
        self._notebooks = {entry.script: entry for entry in found}
        if len(self._notebooks) != len(found):
            msg = "two Act notebooks of one action"
            raise ValueError(msg)

    def __repr__(self) -> str:
        return (
            f"SandboxScriptRunner(scripts={len(self._scripts)}, notebooks={len(self._notebooks)})"
        )

    @property
    def settings(self) -> ScriptSettings:
        return self._settings

    @classmethod
    def for_notebooks(
        cls, notebooks: Mapping[str, bytes], *, settings: ScriptSettings | None = None
    ) -> "SandboxScriptRunner":
        """The runner of Act notebooks in script form (no connector script)."""
        return cls({}, settings=settings, notebooks=notebooks)

    @classmethod
    def for_folder(
        cls, folder: DefinitionFolder, *, settings: ScriptSettings | None = None
    ) -> "SandboxScriptRunner":
        scripts = {
            f"connectors/{folder.connector_id}/{path}": data
            for path, data in folder.files.items()
            if path.startswith("actions/") and not path.startswith("actions/test_")
        }
        return cls(scripts, settings=settings)

    async def run_script(
        self,
        session: BrokerSession,
        implementation: ScriptImplementation,
        params: ActionParams,
        *,
        base_path: str,
        timeout_seconds: float,
    ) -> ExecutionResult:
        """One run of the script of ``implementation`` through ``session`` (see the module
        docstring for the outcomes)."""
        connector_id = session.broker.connector_id
        action_id = session.action_id or "unknown"
        started = time.monotonic()
        outcome, code = "failed", "-"
        held = _HeldBridge()
        try:
            result = await self._run(
                session, implementation, params, base_path, timeout_seconds, held
            )
        except BrokerRefusedError as error:
            outcome, code = "stopped", error.code.value
            raise
        except ScriptStoppedError as error:
            outcome, code = "stopped", error.code.value
            raise
        except (ScriptRefusedError, ScriptUnavailableError) as error:
            outcome, code = "refused", error.code
            raise
        except ScriptSandboxUnavailableError:
            outcome, code = "sandbox_unavailable", "sandbox_unavailable"
            raise
        except ConnectorTimeoutError:
            outcome, code = "timed_out", "timeout"
            raise
        except ScriptFailedError as error:
            code = error.summary.rsplit(": ", 1)[-1]
            raise
        else:
            outcome = "ok"
            return result
        finally:
            log.info(
                "%s connector=%s action=%s outcome=%s code=%s requests=%s writes=%d duration_ms=%d",
                LOG_EVENT,
                connector_id,
                action_id,
                outcome,
                code,
                requests_logged(outcome, held.bridge),
                session.writes,
                int((time.monotonic() - started) * 1000),
            )

    async def _run(
        self,
        session: BrokerSession,
        implementation: ScriptImplementation,
        params: ActionParams,
        base_path: str,
        timeout_seconds: float,
        held: "_HeldBridge",
    ) -> ExecutionResult:
        """The bridge is handed to ``held`` before the run, so the log line counts its
        requests however the run ends."""
        connector_id = session.broker.connector_id
        action_id = session.action_id or "unknown"
        relative, source = self.source_of(connector_id, action_id, implementation)
        refused = fd_budget_refusal(self._settings.fd_reserve)
        if refused is not None:
            raise ScriptSandboxUnavailableError(connector_id, action_id, "fd_budget")
        channel = BrokerChannel(session, implementation, params, base_path=base_path)
        bridge = _Bridge(
            channel,
            session,
            params,
            timeout_seconds=timeout_seconds,
            max_requests=self._settings.max_requests,
        )
        held.bridge = bridge
        try:
            async with private_directory() as workdir, _ScriptChannel(workdir, bridge) as server:
                (workdir / relative).parent.mkdir(exist_ok=True)
                (workdir / relative).write_bytes(source)
                config = Config(
                    mode=ActionMode.ACTION,
                    workdir=str(workdir),
                    read_paths=tuple(default_read_paths()),
                    limits=self._settings.limits(timeout_seconds),
                    script=relative,
                )
                ended = await _run_sandbox(
                    workdir,
                    config,
                    server,
                    startup_seconds=self._settings.startup_timeout_seconds,
                    run_seconds=timeout_seconds,
                )
                state = server.state
        except OSError:
            raise ScriptSandboxUnavailableError(connector_id, action_id, "resources") from None
        return self._outcome(connector_id, action_id, state, ended, bridge)

    def source_of(
        self, connector_id: str, action_id: str, implementation: ScriptImplementation
    ) -> tuple[str, bytes]:
        """The file the sandbox runs (relative to its directory) and its bytes: a connector
        script, or the Act notebook of the run's action (NB-050). Either must hash to the
        compiled definition's ``scriptSha256``; anything else does not run."""
        notebook = self._notebooks.get(implementation.script)
        carried = self._scripts.get(implementation.script)
        if notebook is None and carried is not None:
            found = act_notebook_in(carried)
            notebook = (
                found if found is not None and found.script == implementation.script else None
            )
        if notebook is not None:
            if (
                notebook.code_sha256 != implementation.script_sha256
                or notebook.action_id != action_id
                or not notebook.script.startswith(f"connectors/{connector_id}/")
            ):
                raise ScriptStoppedError(connector_id, action_id, ScriptStop.SCRIPT_CHANGED)
            return notebook.file_name, notebook.data
        source = self._scripts.get(implementation.script)
        if source is None or _sha256(source) != implementation.script_sha256:
            raise ScriptStoppedError(connector_id, action_id, ScriptStop.SCRIPT_CHANGED)
        return _relative(connector_id, implementation.script), source

    @staticmethod
    def _outcome(
        connector_id: str,
        action_id: str,
        state: _ChannelState,
        ended: _Ended,
        bridge: _Bridge,
    ) -> ExecutionResult:
        """CN-040 security review (CG12): a retry runs the script again with a fresh write
        budget, so once a write was sent the run is never retried; a person checks it, as
        for a product without idempotency (CN-T8)."""
        if state.stop is not None and state.sandbox == "ready":
            stop = state.stop
            if isinstance(stop.code, BrokerRefusal):
                raise BrokerRefusedError(connector_id, stop.request, stop.code)
            raise ScriptStoppedError(connector_id, action_id, stop.code)
        if state.sandbox != "ready":
            raise ScriptSandboxUnavailableError(connector_id, action_id, _step(state.sandbox))
        wrote = bridge.writes > 0
        if ended.timed_out:
            if wrote:
                raise ScriptFailedError(connector_id, action_id, "Timeout: after_write")
            msg = f"{connector_id}: {action_id}: script timed out"
            raise ConnectorTimeoutError(msg)
        if state.error is not None:
            summary, code = error_summary(state.error)
            if code in REFUSED_CODES:
                raise ScriptRefusedError(connector_id, action_id, code)
            if code in UNAVAILABLE_CODES and not wrote:
                raise ScriptUnavailableError(connector_id, action_id, code)
            raise ScriptFailedError(connector_id, action_id, summary)
        if bridge.result is None:
            raise ScriptFailedError(connector_id, action_id, "Error: result_missing")
        return bridge.result


@dataclass(frozen=True)
class PlannedRequest:
    """A request a candidate Act notebook would send: rendered by its broker, never sent."""

    name: str
    rendered: RenderedRequest


@dataclass(frozen=True)
class NotebookPlan:
    """What a candidate did on PROD's answers: the requests it would have sent, in order,
    and why it stopped (a code), or ``None`` when it ended with a valid result."""

    requests: tuple[PlannedRequest, ...]
    stop: str | None = None


class _PlanBridge(_Bridge):
    """A plan run's side of the channel (ADR 0021 ND9): every request of the candidate is
    checked as the broker channel checks it (``uses``, declared params, a write in a dry
    run) and rendered by the candidate's read-only broker, **never sent**; the answer is
    the next one PROD's run got for that request name, replayed in memory. ``ctx.wait``
    returns at once (still bounded by the timeout)."""

    def __init__(
        self,
        channel: BrokerChannel,
        session: BrokerSession,
        implementation: ScriptImplementation,
        params: ActionParams,
        answers: Mapping[str, Sequence[JsonValue]],
        *,
        base_path: str,
        timeout_seconds: float,
        max_requests: int,
    ) -> None:
        super().__init__(
            channel,
            session,
            params,
            timeout_seconds=timeout_seconds,
            max_requests=max_requests,
        )
        self._uses = frozenset(implementation.uses)
        self._answers = {name: list(found) for name, found in answers.items()}
        self._base_path = base_path
        self._inputs = Inputs(
            params=self._params_json,
            action_id=session.action_id,
            action_params_type=type(params).__name__,
        )
        self.planned: list[PlannedRequest] = []

    async def request(self, message: JsonObject) -> JsonObject:
        self.requests += 1
        if self.requests > self._max_requests:
            raise _Stopped(ScriptStop.REQUEST_BUDGET_EXCEEDED)
        name, params = message.get("name"), message.get("params")
        if not isinstance(name, str) or name not in self._uses:
            raise _Stopped(BrokerRefusal.UNKNOWN_REQUEST)
        broker = self._session.broker
        spec = broker.request(name)
        if not isinstance(params, dict):
            raise _Stopped(BrokerRefusal.INPUT_REFUSED, name)
        declared: dict[str, str] = {}
        for key, value in params.items():
            rule = spec.params.get(key)
            if rule is None or not isinstance(value, str) or not param_allowed(rule, value):
                raise _Stopped(BrokerRefusal.INPUT_REFUSED, name)
            declared[key] = value
        if (
            spec.effect is Effect.WRITE
            and self._session.dry_run
            and spec.native_dry_run_pointer is None
        ):
            raise _Stopped(BrokerRefusal.WRITE_IN_READ_MODE, name)
        inputs = replace(
            self._inputs, declared=declared, page_size=broker.compiled.limits.page_size
        )
        try:
            rendered = broker.render(name, inputs, base_path=self._base_path)
        except BrokerRefusedError as refused:
            raise _Stopped(refused.code, name) from None
        self.planned.append(PlannedRequest(name, rendered))
        queue = self._answers.get(name)
        if not queue:
            raise _Stopped(ScriptStop.PLAN_ANSWER_MISSING, name)
        body = queue.pop(0)
        self._seen.extend([*declared.values(), body])
        envelope = spec.response.envelope if spec.response is not None else None
        if envelope is None:
            return {"ok": True, "items": [], "body": body, "next": None}
        try:
            page = unwrap(envelope, body)
        except PagingRefused as refused:
            return {"ok": False, "error": refused.code.value}
        items: list[JsonValue] = list(page.items)
        return {"ok": True, "items": items, "body": body, "next": page.next_link}

    async def wait(self, message: JsonObject) -> JsonObject:
        seconds = message.get("seconds")
        if (
            isinstance(seconds, bool)
            or not isinstance(seconds, int | float)
            or not 0 < seconds <= MAX_WAIT_SECONDS
        ):
            raise _Stopped(ScriptStop.WAIT_REFUSED)
        return {"ok": True}


async def plan_notebook(
    runner: "SandboxScriptRunner",
    broker: RequestBroker,
    implementation: ScriptImplementation,
    params: ActionParams,
    answers: Mapping[str, Sequence[JsonValue]],
    *,
    dry_run: bool,
    base_path: str,
    timeout_seconds: float,
) -> NotebookPlan:
    """One plan run of a candidate Act notebook in script form (ADR 0021 ND9, NB-050): the
    notebook runs in a fresh sandboxed process in the action mode, exactly as a PROD run,
    but on ``broker`` (the candidate's, read only) and the bridge above: its requests are
    rendered, never sent, and answered from ``answers`` (PROD's redacted answers of the
    same run, by request name, in order). Never raises for what the candidate does; a
    sandbox that cannot start raises ``ScriptSandboxUnavailableError``."""
    action_id = implementation_action(broker, implementation)
    kind = ACTION_KINDS[action_id]
    session = broker.action_session(
        kind, params, dry_run=dry_run, idempotency_key=PLAN_IDEMPOTENCY_KEY
    )
    connector_id = broker.connector_id
    try:
        relative, source = runner.source_of(connector_id, action_id, implementation)
    except ScriptStoppedError as stopped:
        return NotebookPlan((), stopped.code.value)
    channel = BrokerChannel(session, implementation, params, base_path=base_path)
    bridge = _PlanBridge(
        channel,
        session,
        implementation,
        params,
        answers,
        base_path=base_path,
        timeout_seconds=timeout_seconds,
        max_requests=runner.settings.max_requests,
    )
    if fd_budget_refusal(runner.settings.fd_reserve) is not None:
        raise ScriptSandboxUnavailableError(connector_id, action_id, "fd_budget")
    try:
        async with private_directory() as workdir, _ScriptChannel(workdir, bridge) as server:
            (workdir / relative).parent.mkdir(exist_ok=True)
            (workdir / relative).write_bytes(source)
            config = Config(
                mode=ActionMode.ACTION,
                workdir=str(workdir),
                read_paths=tuple(default_read_paths()),
                limits=runner.settings.limits(timeout_seconds),
                script=relative,
            )
            ended = await _run_sandbox(
                workdir,
                config,
                server,
                startup_seconds=runner.settings.startup_timeout_seconds,
                run_seconds=timeout_seconds,
            )
            state = server.state
    except OSError:
        raise ScriptSandboxUnavailableError(connector_id, action_id, "resources") from None
    if state.sandbox != "ready":
        raise ScriptSandboxUnavailableError(connector_id, action_id, _step(state.sandbox))
    planned = tuple(bridge.planned)
    if state.stop is not None:
        return NotebookPlan(planned, state.stop.code.value)
    if ended.timed_out:
        return NotebookPlan(planned, "timeout")
    if state.error is not None:
        return NotebookPlan(planned, error_summary(state.error)[1])
    if bridge.result is None:
        return NotebookPlan(planned, "result_missing")
    return NotebookPlan(planned)


@dataclass(frozen=True)
class SandboxNotebookPlanner:
    """``connectors.shadow.NotebookPlanner`` for one candidate Act notebook in script form:
    :func:`plan_notebook` on its read-only broker. A run that stops for another reason
    than a request PROD's run did not answer is ``None`` (the shadow counts it as a
    render error)."""

    runner: "SandboxScriptRunner"
    broker: RequestBroker
    implementation: ScriptImplementation
    base_path: str
    timeout_seconds: float

    async def plan(
        self,
        params: ActionParams,
        *,
        dry_run: bool,
        answers: Mapping[str, Sequence[JsonValue]],
    ) -> list[tuple[str, RenderedRequest]] | None:
        found = await plan_notebook(
            self.runner,
            self.broker,
            self.implementation,
            params,
            answers,
            dry_run=dry_run,
            base_path=self.base_path,
            timeout_seconds=self.timeout_seconds,
        )
        if found.stop not in (None, ScriptStop.PLAN_ANSWER_MISSING.value):
            return None
        return [(planned.name, planned.rendered) for planned in found.requests]


PLAN_IDEMPOTENCY_KEY: Final = "knots-plan-shadow"
"""The key a plan run renders with (never sent): the comparison takes where the key is
carried, never its value."""


def implementation_action(broker: RequestBroker, implementation: ScriptImplementation) -> str:
    """The action of ``implementation`` in the broker's compiled definition."""
    plan = broker.compiled.connector
    for action_id, found in plan.actions.items() if plan is not None else ():
        if found == implementation:
            return action_id
    msg = "the implementation is no action of the definition"
    raise ValueError(msg)


class ScriptTestReason(StrEnum):
    """Why a script's test did not pass."""

    SCRIPT_MISSING = "script_missing"
    TEST_MISSING = "test_missing"
    HASH_MISMATCH = "script_hash_mismatch"
    TESTS_FAILED = "tests_failed"
    NO_TESTS = "no_tests"
    COVERAGE = "coverage_below_100"
    TIMEOUT = "timeout"
    SANDBOX_UNAVAILABLE = "sandbox_unavailable"
    NO_REPORT = "no_report"


@dataclass(frozen=True)
class ScriptTestReport:
    """One script's test: test ids (``script:<action>:<test>``), counts and coverage;
    never a value, a message or a fixture."""

    action_id: str
    script: str
    """The content path, ``connectors/<id>/actions/<action>.py``."""
    passed: bool
    reason: ScriptTestReason | None
    tests_run: int = 0
    passed_test_ids: tuple[str, ...] = ()
    failed_test_ids: tuple[str, ...] = ()
    coverage_percent: float | None = None
    uncovered_lines: tuple[int, ...] = ()
    error_summary: str | None = None
    """``<test>: <type>[ (<code>)]`` per failed test, or the sandbox's step."""
    seconds: float = 0.0

    @property
    def tests_failed(self) -> int:
        return len(self.failed_test_ids)

    @property
    def test_ids(self) -> tuple[str, ...]:
        return self.passed_test_ids + self.failed_test_ids


class _TestEntry(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    name: str = Field(min_length=1, max_length=200)
    passed: bool
    ran: bool
    error: str | None = Field(default=None, max_length=80)
    code: str | None = Field(default=None, max_length=80)


class _TestReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    tests: list[_TestEntry] = Field(max_length=500)
    coverage_percent: float = Field(alias="coveragePercent", ge=0, le=100)
    uncovered_lines: list[int] = Field(alias="uncoveredLines", max_length=500)
    exit_code: int = Field(alias="exitCode")


def script_test_id(action_id: str, name: str) -> str:
    """``script:<action>:<test>``, within the contract's ``TestId`` (128 characters,
    ``[a-z0-9_.:-]``)."""
    part = _TEST_ID_PART.sub("-", name.lower()).strip("-") or "test"
    return f"script:{action_id}:{part}"[:128]


def manifest_for(compiled: CompiledDefinition, action_id: str) -> Manifest:
    """What the replay broker of a script's test knows: the action's ``uses`` (effect,
    declared params, envelope), the kind's ``writesPerTarget`` and the timeout."""
    plan = compiled.connector
    implementation = plan.actions.get(action_id) if plan is not None else None
    kind = ACTION_KINDS.get(action_id)
    if not isinstance(implementation, ScriptImplementation) or kind is None:
        msg = "not a script action of this definition"
        raise ValueError(msg)
    uses: dict[str, RequestInfo] = {}
    for name in implementation.uses:
        spec = compiled.requests[name]
        envelope = spec.response.envelope if spec.response is not None else None
        rules: dict[str, ParamRule] = {}
        for key, param in spec.params.items():
            kind_name: Literal["hostname", "entity_id", "string"] = "string"
            if param.type is RequestParamType.HOSTNAME:
                kind_name = "hostname"
            elif param.type is RequestParamType.ENTITY_ID:
                kind_name = "entity_id"
            rules[key] = ParamRule(
                type=kind_name, pattern=param.pattern, max_length=param.max_length
            )
        uses[name] = RequestInfo(
            effect="write" if spec.effect.value == "write" else "read",
            params=rules,
            items=envelope.items_field if envelope is not None else None,
            next=envelope.next_link_field if envelope is not None else None,
        )
    timeout = implementation.timeout_seconds or kind.timeout_ceiling_seconds
    return Manifest(
        action_id=action_id,
        uses=uses,
        writes_per_target=kind.writes_per_target,
        timeout_seconds=float(timeout),
    )


def _failed(
    action_id: str, script: str, reason: ScriptTestReason, *, summary: str | None = None
) -> ScriptTestReport:
    return ScriptTestReport(
        action_id=action_id,
        script=script,
        passed=False,
        reason=reason,
        failed_test_ids=(script_test_id(action_id, "run"),),
        error_summary=summary or reason.value,
    )


async def run_script_tests(
    compiled: CompiledDefinition,
    files: Mapping[str, bytes],
    *,
    settings: ScriptSettings | None = None,
) -> list[ScriptTestReport]:
    """The script tests of one definition version, one report per script action, in the
    order of the action ids (empty without a script).

    ``files`` are the version's files by their path in the folder
    (``DefinitionFolder.files``: ``actions/endpoint_isolate.py``,
    ``actions/test_endpoint_isolate.py``, ``fixtures/*.json``). Each test runs in its own
    sandbox (mode ``action`` with a test) against ``knots.connector.testing`` with the
    action's manifest and the folder's fixtures, with line coverage of the script. A
    report passes only if every test ran and passed and the coverage is 100 %."""
    found = settings or ScriptSettings()
    plan = compiled.connector
    reports: list[ScriptTestReport] = []
    for action_id, implementation in sorted((plan.actions if plan is not None else {}).items()):
        if isinstance(implementation, ScriptImplementation):
            reports.append(await _test_one(compiled, action_id, implementation, files, found))
    return reports


async def _test_one(
    compiled: CompiledDefinition,
    action_id: str,
    implementation: ScriptImplementation,
    files: Mapping[str, bytes],
    settings: ScriptSettings,
) -> ScriptTestReport:
    script = implementation.script
    started = time.monotonic()
    try:
        relative = _relative(compiled.id, script)
    except ValueError:
        return _failed(action_id, script, ScriptTestReason.SCRIPT_MISSING)
    test = relative.replace("actions/", "actions/test_", 1)
    source = files.get(relative)
    if source is None:
        return _failed(action_id, script, ScriptTestReason.SCRIPT_MISSING)
    notebook = act_notebook_in(source)
    if notebook is not None and notebook.script == script:
        return await _test_notebook(action_id, implementation, notebook, files.get(test), files)
    if _sha256(source) != implementation.script_sha256:
        return _failed(action_id, script, ScriptTestReason.HASH_MISMATCH)
    test_source = files.get(test)
    if test_source is None:
        return _failed(action_id, script, ScriptTestReason.TEST_MISSING)
    if fd_budget_refusal(settings.fd_reserve) is not None:
        return _failed(action_id, script, ScriptTestReason.SANDBOX_UNAVAILABLE, summary="fd_budget")
    manifest = manifest_for(compiled, action_id)
    try:
        async with private_directory() as workdir, _ScriptChannel(workdir, None) as server:
            (workdir / "actions").mkdir()
            (workdir / "fixtures").mkdir()
            (workdir / relative).write_bytes(source)
            (workdir / test).write_bytes(test_source)
            for path, data in files.items():
                name = PurePosixPath(path)
                if len(name.parts) == 2 and name.parts[0] == "fixtures" and name.suffix == ".json":
                    (workdir / "fixtures" / name.name).write_bytes(data)
            (workdir / "manifest.json").write_text(
                json.dumps(manifest.to_json(), sort_keys=True), encoding="utf-8"
            )
            config = Config(
                mode=ActionMode.ACTION,
                workdir=str(workdir),
                read_paths=tuple(default_read_paths()),
                limits=settings.limits(settings.test_timeout_seconds),
                script=relative,
                test=test,
            )
            ended = await _run_sandbox(
                workdir,
                config,
                server,
                startup_seconds=settings.startup_timeout_seconds,
                run_seconds=settings.test_timeout_seconds,
            )
            state = server.state
    except OSError:
        return _failed(action_id, script, ScriptTestReason.SANDBOX_UNAVAILABLE, summary="resources")
    seconds = time.monotonic() - started
    if state.sandbox != "ready":
        return _failed(
            action_id, script, ScriptTestReason.SANDBOX_UNAVAILABLE, summary=_step(state.sandbox)
        )
    if ended.timed_out:
        return _failed(action_id, script, ScriptTestReason.TIMEOUT)
    try:
        report = _TestReport.model_validate(state.report)
    except ValidationError:
        return _failed(action_id, script, ScriptTestReason.NO_REPORT)
    return _judge(action_id, script, report, seconds)


async def _test_notebook(
    action_id: str,
    implementation: ScriptImplementation,
    notebook: ActNotebookScript,
    test: bytes | None,
    files: Mapping[str, bytes],
) -> ScriptTestReport:
    """The script test of an Act notebook in script form (NB-050): its own test
    (``tests/test_<stem>.py``, carried as ``actions/test_<action>.py``) in the notebook test
    sandbox, as the notebook's ``unit_test`` runs it (``knots.testing.ActReplay``, line
    coverage of every code cell, 100 %), with its source's fixtures. The code must hash to
    the compiled ``scriptSha256`` and pass its lint first."""
    from knots.notebook import Notebook, NotebookError

    from vibesoar_contracts.flows import REQUIRED_COVERAGE
    from vibesoar_worker.flows.runner import report_of
    from vibesoar_worker.flows.sandbox import SandboxSettings
    from vibesoar_worker.notebooks.sandbox import run_test_files

    script = implementation.script
    started = time.monotonic()
    if notebook.code_sha256 != implementation.script_sha256 or notebook.action_id != action_id:
        return _failed(action_id, script, ScriptTestReason.HASH_MISMATCH)
    if test is None:
        return _failed(action_id, script, ScriptTestReason.TEST_MISSING)
    stem = notebook.file_name.removesuffix(".ipynb")
    try:
        problems = Notebook.parse(notebook.data).lint(stem)
    except NotebookError:
        problems = ["notebook"]
    if problems:
        return _failed(action_id, script, ScriptTestReason.TESTS_FAILED, summary="lint")
    source = PurePosixPath(script).parts[1]
    test_file = notebook_test_file(stem)
    fixtures: dict[str, bytes] = {}
    for path, data in files.items():
        name = PurePosixPath(path)
        if len(name.parts) == 2 and name.parts[0] == "fixtures" and name.suffix == ".json":
            fixtures[f"fixtures/{source}/{name.name}"] = data
    inputs = flat_test_copy(stem, notebook.data, test, fixtures)
    run = await run_test_files(
        inputs, notebook=notebook.file_name, test=test_file, settings=SandboxSettings()
    )
    report = report_of(run.outcome.report, run.outcome.error_summary, datetime.now(UTC))
    failed = tuple(
        script_test_id(action_id, line.split(" ", 2)[1])
        for line in report.summary.splitlines()
        if line.startswith("FAILED ") and len(line.split(" ", 2)) > 1
    )
    passed = (
        report.passed
        and report.tests_run > 0
        and not failed
        and report.coverage_percent >= REQUIRED_COVERAGE
    )
    reason = None
    if not passed:
        if report.tests_run == 0:
            reason = ScriptTestReason.NO_TESTS
        elif report.passed and not failed:
            reason = ScriptTestReason.COVERAGE
        else:
            reason = ScriptTestReason.TESTS_FAILED
    return ScriptTestReport(
        action_id=action_id,
        script=script,
        passed=passed,
        reason=reason,
        tests_run=report.tests_run,
        failed_test_ids=failed,
        coverage_percent=report.coverage_percent,
        error_summary=None if passed else (run.outcome.error_summary or "tests_failed")[:200],
        seconds=time.monotonic() - started,
    )


def _judge(action_id: str, script: str, report: _TestReport, seconds: float) -> ScriptTestReport:
    passed_ids: list[str] = []
    failed_ids: list[str] = []
    problems: list[str] = []
    for entry in report.tests:
        identifier = script_test_id(action_id, entry.name)
        if entry.ran and entry.passed:
            passed_ids.append(identifier)
            continue
        failed_ids.append(identifier)
        kind = entry.error if entry.error and entry.error.isidentifier() else "Error"
        kind = kind if kind in EXCEPTION_NAMES | {"ReplayRefused", "ReplayExhausted"} else "Error"
        code = (
            f" ({entry.code})" if entry.code and re.fullmatch(r"[a-z_]{1,60}", entry.code) else ""
        )
        problems.append(f"{identifier.rsplit(':', 1)[-1]}: {kind}{code}")
    ran = sum(1 for entry in report.tests if entry.ran)
    coverage = report.coverage_percent
    reason: ScriptTestReason | None = None
    if failed_ids or report.exit_code not in (0, 5):
        reason = ScriptTestReason.TESTS_FAILED
    elif not passed_ids:
        reason = ScriptTestReason.NO_TESTS
    elif coverage < 100.0:
        reason = ScriptTestReason.COVERAGE
    if reason is ScriptTestReason.TESTS_FAILED and not failed_ids:
        failed_ids.append(script_test_id(action_id, "run"))
    if coverage < 100.0:
        failed_ids.append(script_test_id(action_id, "coverage"))
    return ScriptTestReport(
        action_id=action_id,
        script=script,
        passed=reason is None,
        reason=reason,
        tests_run=ran,
        passed_test_ids=tuple(passed_ids),
        failed_test_ids=tuple(failed_ids),
        coverage_percent=coverage,
        uncovered_lines=tuple(report.uncovered_lines),
        error_summary="; ".join(problems)[:1000] or None,
        seconds=seconds,
    )


__all__ = [
    "EXCEPTION_NAMES",
    "PLAN_IDEMPOTENCY_KEY",
    "REFUSED_BEFORE_REQUEST",
    "STOP_CODES",
    "ActNotebookScript",
    "NotebookPlan",
    "PlannedRequest",
    "SandboxNotebookPlanner",
    "SandboxScriptRunner",
    "ScriptFailedError",
    "ScriptRefusedError",
    "ScriptSandboxUnavailableError",
    "ScriptSettings",
    "ScriptStop",
    "ScriptStoppedError",
    "ScriptTestReason",
    "ScriptTestReport",
    "ScriptUnavailableError",
    "act_notebook_in",
    "act_notebook_script",
    "error_summary",
    "implementation_action",
    "manifest_for",
    "plan_notebook",
    "requests_logged",
    "run_script_tests",
    "script_test_id",
]
