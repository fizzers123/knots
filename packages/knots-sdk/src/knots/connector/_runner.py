"""What runs inside the sandbox after the confinement (``knots.sandbox action``): the
script's loader with its import allowlist, the run of one action, and the script test
runner with line coverage. Trusted code; standard library only (``coverage`` and
``pytest`` in test mode, imported by the launcher before the confinement).

**The loader.** A script is compiled from its file and runs in a fresh module whose
builtins have no ``open``, ``exec``, ``eval``, ``compile``, ``input``, ``breakpoint``,
``help``, ``exit`` or ``quit``, and whose ``__import__`` admits only
``from knots.connector import <public name>`` and the pure standard library modules of
``protocol.ALLOWED_MODULES``. Anything else raises :class:`ImportRefused`, and the run
ends with ``import_refused`` even if the script catches it. The allowlist is a rule for
authors, not the boundary: a script that reaches a module through introspection is
still confined (no socket, no ``connect``, no ``execve``, no file outside its private
directory, an empty environment, no ``/proc``).

**Act notebooks** (ADR 0021 NB6, ND9, NB-010): a ``script`` ending in ``.ipynb`` is an
Act notebook. Its code cells run once, in order, in one fresh module with the same
builtins; its imports go through :class:`NotebookImportGuard`, which also admits
``import knots`` and ``from knots.act import action``, and ``action()`` is the run's
:class:`~knots.connector.ActionContext`. Every other SDK call is refused
(``not_in_this_kind``). A notebook whose lint fails does not run (``script_error``).

**The error summary** is the exception type (a built-in one or the SDK's, else
``Error``), the line in the script and a code from the catalog. Never a message, never
a value.
"""

import builtins
import json
import math
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import CodeType, ModuleType, TracebackType
from typing import Final

from knots._backend import NotebookCalls, install
from knots.connector import ActionContext, ActionError, Refused, Unavailable
from knots.connector._channel import ChannelClient, ChannelClosed
from knots.connector.protocol import (
    ALLOWED_MODULES,
    IMPORT_REFUSED,
    RESULT_MISSING,
    SCRIPT_ERROR,
    SDK_EXCEPTIONS,
    SDK_MODULE,
    SDK_NAMES,
    ActionOp,
    Json,
    JsonObject,
)
from knots.notebook import Notebook, NotebookError
from knots.protocol import RUN_TOKEN_ENV

REMOVED_BUILTINS: Final = frozenset(
    {"open", "exec", "eval", "compile", "input", "breakpoint", "help", "exit", "quit"}
)
SCRIPT_MODULE: Final = "knots_action_script"
MANIFEST_FILE: Final = "manifest.json"
FIXTURES_DIR: Final = "fixtures"
MAX_TEST_NAME: Final = 120
MAX_TESTS: Final = 500
MAX_UNCOVERED: Final = 500


class ImportRefused(ImportError):  # noqa: N818 - the name an error summary shows
    """A script imported something outside the allowlist."""


@dataclass
class ImportGuard:
    """The ``__import__`` of one script module; remembers a refusal."""

    refused: bool = False

    def allowed(self, name: str, fromlist: Sequence[str] | None, level: int) -> bool:
        if level != 0:
            return False
        names = tuple(fromlist or ())
        if name == SDK_MODULE:
            return bool(names) and set(names) <= SDK_NAMES
        if name in ALLOWED_MODULES:
            return True
        return bool(names) and all(f"{name}.{item}" in ALLOWED_MODULES for item in names)

    def __call__(
        self,
        name: str,
        globals: Mapping[str, object] | None = None,
        locals: Mapping[str, object] | None = None,
        fromlist: Sequence[str] | None = (),
        level: int = 0,
    ) -> ModuleType:
        if not self.allowed(name, fromlist, level):
            self.refused = True
            msg = "import refused"
            raise ImportRefused(msg)
        return builtins.__import__(name, globals, locals, fromlist or (), level)


class NotebookImportGuard(ImportGuard):
    """An Act notebook's ``__import__``: the script's allowlist plus ``import knots`` and
    ``from knots.act import action``."""

    def allowed(self, name: str, fromlist: Sequence[str] | None, level: int) -> bool:
        if level == 0 and name == NOTEBOOK_SDK_MODULE and not fromlist:
            return True
        if level == 0 and name == ACT_MODULE:
            return bool(fromlist) and set(fromlist or ()) <= ACT_NAMES
        return super().allowed(name, fromlist, level)


NOTEBOOK_SDK_MODULE: Final = "knots"
ACT_MODULE: Final = "knots.act"
ACT_NAMES: Final = frozenset({"action"})


class ActionBackend(NotebookCalls):
    """The backend of an Act notebook's run: ``knots.act.action()`` and nothing else."""

    def __init__(self, ctx: ActionContext) -> None:
        super().__init__()
        self._ctx = ctx

    def __repr__(self) -> str:
        return "ActionBackend()"

    def action(self) -> ActionContext:
        return self._ctx


def load_notebook(path: Path, guard: ImportGuard) -> "RunFunction":
    """An Act notebook as ``run(ctx)``: its code cells, compiled under ``path`` (so the
    summary's line is a line of the notebook's script), run once in a fresh module whose
    ``knots.act.action()`` is ``ctx``."""
    notebook = Notebook.parse(path.read_bytes())
    problems = notebook.lint(path.stem)
    if problems or not notebook.is_knots_notebook or notebook.knots_meta().kind.value != "act":
        msg = "the notebook is not a valid Act notebook"
        raise NotebookError(msg)
    cells = notebook.code_objects(str(path))

    def call(ctx: ActionContext) -> object:
        module = ModuleType(SCRIPT_MODULE)
        namespace = vars(module)
        namespace["__builtins__"] = script_builtins(guard)
        previous = install(ActionBackend(ctx))
        try:
            for _, code in cells:
                exec(code, namespace)  # noqa: S102 - the notebook, in the sandbox, guarded
        finally:
            install(previous)
        return None

    return call


def script_builtins(guard: ImportGuard) -> dict[str, object]:
    restricted = {k: v for k, v in vars(builtins).items() if k not in REMOVED_BUILTINS}
    restricted["__import__"] = guard
    return restricted


type RunFunction = Callable[[ActionContext], object]


def load_script(path: Path, guard: ImportGuard) -> RunFunction:
    """The script's ``run(ctx)``, from a fresh module (its imports through ``guard``)."""
    source = path.read_bytes()
    code: CodeType = compile(source, str(path), "exec", dont_inherit=True)
    module = ModuleType(SCRIPT_MODULE)
    namespace = vars(module)
    namespace["__builtins__"] = script_builtins(guard)
    exec(code, namespace)  # noqa: S102 - the script, in the sandbox, with guarded builtins
    run = namespace.get("run")
    if not callable(run):
        msg = "a script defines run(ctx)"
        raise TypeError(msg)

    def call(ctx: ActionContext) -> object:
        return run(ctx)

    return call


def exception_name(error: BaseException) -> str:
    """A built-in exception's or the SDK's name, else ``Error``: a script may raise a class
    named after a value, never a channel for it."""
    kind = type(error)
    name = kind.__name__
    if name in SDK_EXCEPTIONS and kind in (Refused, Unavailable, ImportRefused):
        return name
    if isinstance(getattr(builtins, name, None), type) and getattr(builtins, name) is kind:
        return name
    return "Error"


def script_line(traceback: TracebackType | None, script: str) -> int | None:
    """The last line of the script on the traceback."""
    line: int | None = None
    while traceback is not None:
        if traceback.tb_frame.f_code.co_filename == script:
            line = traceback.tb_lineno
        traceback = traceback.tb_next
    return line


def summary(error: BaseException, script: Path, guard: ImportGuard) -> JsonObject:
    if guard.refused or isinstance(error, ImportRefused):
        code = IMPORT_REFUSED
    elif isinstance(error, ActionError):
        code = error.code
    else:
        code = SCRIPT_ERROR
    return {
        "op": ActionOp.ERROR.value,
        "type": exception_name(error),
        "line": script_line(error.__traceback__, str(script)),
        "code": code,
    }


def clear_environment() -> str:
    """The run token, then an empty environment: a script reads no variable."""
    token = os.environ.pop(RUN_TOKEN_ENV, "")
    os.environ.clear()
    return token


def run_action(workdir: Path, script: str, fd: int) -> int:
    """One action run over the channel. The exit code says nothing about the outcome:
    the worker reads the outcome from the channel only."""
    token = clear_environment()
    client = ChannelClient(fd)
    path = workdir / script
    notebook = path.suffix == ".ipynb"
    guard = NotebookImportGuard() if notebook else ImportGuard()
    try:
        start = client.hello(token)
        ctx = ActionContext(client, start.params, dry_run=start.dry_run)
        try:
            run = load_notebook(path, guard) if notebook else load_script(path, guard)
            run(ctx)
        except ChannelClosed:
            raise
        except BaseException as error:
            client.send(summary(error, path, guard))
            return 0
        if guard.refused:
            client.send(
                {
                    "op": ActionOp.ERROR.value,
                    "type": "ImportRefused",
                    "line": None,
                    "code": IMPORT_REFUSED,
                }
            )
        elif not ctx.has_result:
            client.send(
                {"op": ActionOp.ERROR.value, "type": "Error", "line": None, "code": RESULT_MISSING}
            )
        return 0
    except ChannelClosed:
        return 70
    finally:
        client.close()


@dataclass
class _Collector:
    """A pytest plugin: each test's name and outcome, and on a failure the exception type
    (a built-in one, the SDK's or the replay broker's, else ``Error``) and its code.
    Never a message: an assertion's text may show a fixture's value."""

    tests: dict[str, JsonObject] = field(default_factory=dict)

    def _entry(self, nodeid: str) -> JsonObject | None:
        name = nodeid.rsplit("::", 1)[-1][:MAX_TEST_NAME]
        if name not in self.tests and len(self.tests) >= MAX_TESTS:
            return None
        return self.tests.setdefault(name, {"name": name, "passed": False, "ran": False})

    def pytest_runtest_makereport(self, item: object, call: object) -> None:
        excinfo = getattr(call, "excinfo", None)
        error = getattr(excinfo, "value", None)
        entry = self._entry(str(getattr(item, "nodeid", "")))
        if entry is None or not isinstance(error, BaseException) or "error" in entry:
            return
        entry["error"] = failure_name(error)
        code = getattr(error, "code", None)
        if isinstance(code, str) and code.isidentifier() and len(code) <= 60:
            entry["code"] = code

    def pytest_runtest_logreport(self, report: object) -> None:
        entry = self._entry(str(getattr(report, "nodeid", "")))
        if entry is None:
            return
        when = str(getattr(report, "when", ""))
        outcome = str(getattr(report, "outcome", ""))
        if outcome == "failed":
            entry["ran"] = True
            entry["passed"] = False
            entry["failed"] = True
        elif when == "call":
            entry["ran"] = True
            entry["passed"] = outcome == "passed" and not entry.get("failed")


def failure_name(error: BaseException) -> str:
    """The type of a test's failure: built-in, the SDK's or the replay broker's."""
    from knots.connector import testing

    if type(error) in (testing.ReplayRefused, testing.ReplayExhausted):
        return type(error).__name__
    return exception_name(error)


def _report(
    tests: list[JsonObject], coverage: float, uncovered: list[int], exit_code: int
) -> JsonObject:
    found: list[Json] = list(tests)
    lines: list[Json] = list(uncovered[:MAX_UNCOVERED])
    return {
        "op": ActionOp.REPORT.value,
        "report": {
            "tests": found,
            "coveragePercent": coverage,
            "uncoveredLines": lines,
            "exitCode": exit_code,
        },
    }


def measure(workdir: Path, script: str, test: str) -> JsonObject:
    """Run the script's test with line coverage of the script; returns the report.

    The coverage excludes nothing: a ``# pragma: no cover`` line counts like any other."""
    import coverage
    import pytest

    from knots.connector import testing

    script_path = workdir / script
    test_path = workdir / test
    testing.configure(
        script=script_path,
        manifest=testing.Manifest.from_json(
            json.loads((workdir / MANIFEST_FILE).read_text(encoding="utf-8"))
        ),
        fixtures=workdir / FIXTURES_DIR,
    )
    ini = workdir / "pytest.ini"
    ini.write_text("[pytest]\n", encoding="utf-8")
    cov = coverage.Coverage(
        data_file=None, config_file=False, include=[str(script_path)], branch=False
    )
    cov.clear_exclude()
    collector = _Collector()
    cov.start()
    try:
        code = pytest.main(
            [
                str(test_path),
                "-q",
                "-p",
                "no:cacheprovider",
                "-c",
                str(ini),
                "--rootdir",
                str(test_path.parent),
                "--import-mode=importlib",
                "--color=no",
            ],
            plugins=[collector],
        )
    finally:
        cov.stop()
    _, statements, _, missing, _ = cov.analysis2(str(script_path))
    executable = len(statements)
    covered = executable - len(missing)
    percent = 100.0 if executable == 0 else math.floor(covered * 10000 / executable) / 100
    if missing and percent >= 100.0:
        percent = 99.99
    return _report(list(collector.tests.values()), percent, sorted(missing), int(code))


def run_test(workdir: Path, script: str, test: str, fd: int) -> int:
    clear_environment()
    os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    client = ChannelClient(fd)
    try:
        client.send(measure(workdir, script, test))
    except ChannelClosed:
        return 70
    finally:
        client.close()
    return 0
