"""The checks every piece of Python gets: it can be read (KL-11), it is plain Python
(KL-1), it imports only what its kind may (KL-2, KL-3), and a flow's stage is not retired
(KL-4). The order of the findings is the order of ``Notebook.lint`` before AN-070."""

import ast
import re
from collections.abc import Iterator
from typing import Final

from knots.connector.protocol import ALLOWED_MODULES, SDK_MODULE, SDK_NAMES
from knots.lint._model import Content, ContentKind, Hit, Location, PythonUnit
from knots.notebook import ALLOWED_IMPORTS, FORBIDDEN_KNOTS, RETIRED_STAGES, LintProblem

UNREADABLE: Final = "KL-11"
NOT_PYTHON: Final = "KL-1"
IMPORT_REFUSED: Final = "KL-2"
HOST_MODULE: Final = "KL-3"
STAGE_RETIRED: Final = "KL-4"
STAGE_RETIRED_CODE: Final = "stage_retired"

MODULE_NAME: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
MAX_MODULE_NAME: Final = 100

LEGACY_NOT_PYTHON: Final = "not plain Python (syntax error, magic or shell escape)"
LEGACY_IMPORT: Final = "import outside the allowed modules"
NOTEBOOK_MODULES: Final = ", ".join(sorted(ALLOWED_IMPORTS))
SCRIPT_MODULES: Final = (
    f"{', '.join(sorted(ALLOWED_MODULES))}, and {', '.join(sorted(SDK_NAMES))} from {SDK_MODULE}"
)


def module_label(name: str) -> str:
    """A module name is code, so the message names it; anything that is not a module name
    (a relative import, an over-long name) is described, never quoted."""
    if name == ".":
        return "a relative import"
    if len(name) <= MAX_MODULE_NAME and MODULE_NAME.fullmatch(name):
        return f"module {name}"
    return "a module whose name is not a module name"


def host_module(name: str) -> bool:
    return any(name == host or name.startswith(host + ".") for host in FORBIDDEN_KNOTS)


def check_readable(content: Content) -> Iterator[Hit]:
    if content.unreadable is not None:
        yield Hit(UNREADABLE, Location(), content.unreadable)


def check_python(content: Content) -> Iterator[Hit]:
    """The checks of ``Notebook._flow_lint`` before AN-070, in its order, and the same for
    a script against the script's own allowlist (what its import guard admits at run
    time, ``knots.connector._runner.ImportGuard``)."""
    if content.notebook is not None:
        yield from _stage(content)
    for unit in content.units:
        if unit.tree is None:
            yield _not_python(content.kind, unit)
        elif content.kind is ContentKind.ACTION_SCRIPT:
            yield from _script_imports(unit.tree)
        else:
            yield from _notebook_imports(unit, unit.tree)


def _stage(content: Content) -> Iterator[Hit]:
    notebook = content.notebook
    knots = notebook.metadata.get("knots") if notebook is not None else None
    stage = knots.get("stage") if isinstance(knots, dict) else None
    if isinstance(stage, str) and stage in RETIRED_STAGES:
        legacy = (
            f"metadata.knots.stage: {stage} is retired for new flows (stage_retired); use normalise"
        )
        yield Hit(
            STAGE_RETIRED,
            Location(path="metadata.knots.stage"),
            f"metadata.knots.stage is {stage}, a stage retired for new flows",
            LintProblem(legacy, STAGE_RETIRED_CODE),
        )


def _not_python(kind: ContentKind, unit: PythonUnit) -> Hit:
    what = "the script" if kind is ContentKind.ACTION_SCRIPT else "the cell"
    legacy = None
    if unit.cell is not None:
        legacy = LintProblem(LEGACY_NOT_PYTHON, None, unit.cell, unit.error_line)
    return Hit(
        NOT_PYTHON,
        Location(unit.cell, unit.error_line),
        f"{what} is not plain Python: a syntax error, an IPython magic or a shell escape",
        legacy,
    )


def _notebook_imports(unit: PythonUnit, tree: ast.Module) -> Iterator[Hit]:
    for node in ast.walk(tree):
        names: list[str] = []
        line = 0
        if isinstance(node, ast.Import):
            names, line = [alias.name for alias in node.names], node.lineno
        elif isinstance(node, ast.ImportFrom):
            names, line = ["." if node.level else (node.module or "")], node.lineno
        for name in names:
            legacy = LintProblem(LEGACY_IMPORT, None, unit.cell, line)
            where = Location(unit.cell, line)
            if host_module(name):
                yield Hit(HOST_MODULE, where, _host_message(name), legacy)
            elif name.split(".", 1)[0] not in ALLOWED_IMPORTS:
                yield Hit(
                    IMPORT_REFUSED,
                    where,
                    f"the import of {module_label(name)} is outside the modules a notebook "
                    f"may import: {NOTEBOOK_MODULES}",
                    legacy,
                )


def _host_message(name: str) -> str:
    return f"the import of {module_label(name)} reaches platform code of the host"


def script_import_allowed(name: str, names: tuple[str, ...], level: int) -> bool:
    """``ImportGuard.allowed`` as a static check of one import statement."""
    if level != 0:
        return False
    if name == SDK_MODULE:
        return bool(names) and set(names) <= SDK_NAMES
    if name in ALLOWED_MODULES:
        return True
    return bool(names) and all(f"{name}.{item}" in ALLOWED_MODULES for item in names)


def _script_imports(tree: ast.Module) -> Iterator[Hit]:
    for node in ast.walk(tree):
        statements: list[tuple[str, tuple[str, ...], int]] = []
        if isinstance(node, ast.Import):
            statements = [(alias.name, (), 0) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = tuple(alias.name for alias in node.names)
            module = "." if node.level else (node.module or "")
            statements = [(module, names, node.level)]
        else:
            continue
        where = Location(line=node.lineno)
        for name, names, level in statements:
            if host_module(name):
                yield Hit(HOST_MODULE, where, _host_message(name))
            elif not script_import_allowed(name, names, level):
                yield Hit(
                    IMPORT_REFUSED,
                    where,
                    f"the import of {module_label(name)} is outside the modules an action "
                    f"script may import: {SCRIPT_MODULES}",
                )
