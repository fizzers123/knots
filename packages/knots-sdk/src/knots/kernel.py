"""The loop of a long-lived kernel (ADR 0021 section 4, NB-010): intake, requests, Gold.

Trusted code that runs inside the sandbox after the confinement (``knots.sandbox`` mode
``kernel``, NB-014), on the channel the launcher connected:

1. it takes the run token and empties the environment, so the notebook reads no variable;
2. ``hello``: the host answers with the parameters and the notebook's declared kind,
   requests, inputs and outputs (``knots._backend.Declared``);
3. it reads the notebook from the kernel's private directory and refuses one whose lint
   fails or whose kind is not a kernel kind (``knots.protocol.KERNEL_KINDS``);
4. then, until the host says ``stop``: ``next`` closes the previous tick and brings the
   next one, and the notebook's code cells run once for it, in a fresh namespace (no state
   lives from one tick to the next; the cursor is KNOTS'). Every call of the notebook in
   between belongs to that tick, with that tick's budget.

A tick that raises ends with an error summary in its ``done``: the exception type (a
built-in one or the SDK's, else ``Error``), the cell and line, and a code
(``NotebookRefused.code``, a broker code, or ``notebook_error``). Never a message. A
requests tick that did not answer ends with ``answer_missing``. The channel closing ends
the kernel (exit code 70); ``stop`` ends it with 0.

The host may also start this loop from a bootstrap cell of an ipykernel kernel;
:func:`serve` does not need one.

Standard library only.
"""

import builtins
import contextlib
import os
import socket
from pathlib import Path
from types import CodeType, TracebackType
from typing import Final

from knots._backend import ChannelBackend, FlowError, JsonObject, NotebookRefused, install
from knots.items import Tick
from knots.notebook import Notebook, NotebookError, ParameterError, Script
from knots.protocol import KERNEL_KINDS, RUN_TOKEN_ENV, Kind

NOTEBOOK_ERROR: Final = "notebook_error"
ANSWER_MISSING: Final = "answer_missing"
NOTEBOOK_INVALID: Final = "notebook_invalid"
EXIT_STOPPED: Final = 0
EXIT_REFUSED: Final = 65
EXIT_CHANNEL: Final = 70
SDK_EXCEPTIONS: Final = frozenset({"NotebookRefused", "FlowError", "Refused", "Unavailable"})


def type_name(error: BaseException) -> str:
    """A built-in exception's or the SDK's name, else ``Error``: a notebook may raise a
    class named after a value, never a channel for it."""
    kind = type(error)
    name = kind.__name__
    if name in SDK_EXCEPTIONS and kind.__module__.startswith("knots"):
        return name
    if isinstance(getattr(builtins, name, None), type) and getattr(builtins, name) is kind:
        return name
    return "Error"


def location(
    traceback: TracebackType | None, filename: str, script: Script
) -> tuple[int | None, int | None]:
    """``(cell, line in the cell)`` of the last frame of the notebook on the traceback."""
    found: int | None = None
    while traceback is not None:
        if traceback.tb_frame.f_code.co_filename == filename:
            found = traceback.tb_lineno
        traceback = traceback.tb_next
    if found is None:
        return None, None
    try:
        return script.locate(found)
    except NotebookError:
        return None, None


def error_code(error: BaseException) -> str:
    code = getattr(error, "code", None)
    if isinstance(error, NotebookRefused) or (
        isinstance(code, str) and type(error).__module__.startswith("knots")
    ):
        return str(code)
    return NOTEBOOK_ERROR


class Program:
    """A notebook ready to run once per tick: its compiled cells and parameters."""

    def __init__(self, notebook: Notebook, filename: str, parameters: JsonObject) -> None:
        self.notebook = notebook
        self.filename = filename
        self.script = notebook.script()
        self.cells: list[tuple[int, CodeType]] = notebook.code_objects(filename)
        self.parameters = notebook.check_parameters(parameters)
        cell = notebook.parameters_cell
        self.parameters_cell = cell.index if cell is not None else None

    def run(self) -> None:
        """Every code cell once, in a fresh namespace; exceptions propagate."""
        namespace: dict[str, object] = {"__name__": "__knots_notebook__"}
        for index, code in self.cells:
            exec(code, namespace)  # noqa: S102 - the notebook, in the confined kernel
            if index == self.parameters_cell:
                namespace.update(self.parameters)

    def summary(self, error: BaseException) -> JsonObject:
        cell, line = location(error.__traceback__, self.filename, self.script)
        return {"type": type_name(error), "cell": cell, "line": line, "code": error_code(error)}


def run_tick(program: Program, backend: ChannelBackend, tick: Tick) -> JsonObject:
    """One tick of ``program``; its ``done`` for the host.

    The tick's batched records (NB-035) are sent inside the tick, so a failed send fails the
    tick."""
    error: JsonObject | None = None
    try:
        program.run()
        backend.send_pending()
    except BaseException as failure:
        error = program.summary(failure)
    state = backend.state
    if (
        error is None
        and backend.declared.kind is Kind.BRONZE_REQUESTS
        and (state is None or not state.answered)
    ):
        error = {"type": "Error", "cell": None, "line": None, "code": ANSWER_MISSING}
    return {"tick": tick.number, "error": error}


def clear_environment() -> str:
    """The run token, then an empty environment."""
    token = os.environ.pop(RUN_TOKEN_ENV, "")
    os.environ.clear()
    return token


def serve(workdir: Path, notebook: str, fd: int) -> int:
    """Serve ticks for the notebook ``workdir / notebook`` until the host says stop."""
    token = clear_environment()
    sock = socket.socket(fileno=fd)
    sock.setblocking(True)
    try:
        backend = ChannelBackend(sock, token)
    except (FlowError, OSError):
        sock.close()
        return EXIT_CHANNEL
    install(backend)
    path = workdir / notebook
    try:
        parsed = Notebook.parse(path.read_bytes())
        if parsed.lint(path.stem) or backend.declared.kind not in KERNEL_KINDS:
            raise NotebookError("the notebook is not a kernel notebook")
        program = Program(parsed, parsed.script_name(), backend.parameters())
    except (NotebookError, ParameterError, OSError):
        invalid: JsonObject = {
            "type": "Error",
            "cell": None,
            "line": None,
            "code": NOTEBOOK_INVALID,
        }
        with contextlib.suppress(FlowError, NotebookRefused, OSError):
            backend.next_tick({"tick": None, "error": invalid})
        sock.close()
        return EXIT_REFUSED
    done: JsonObject | None = None
    try:
        while True:
            tick = backend.next_tick(done)
            if tick is None:
                return EXIT_STOPPED
            done = run_tick(program, backend, tick)
    except (FlowError, NotebookRefused, OSError):
        return EXIT_CHANNEL
    finally:
        sock.close()
