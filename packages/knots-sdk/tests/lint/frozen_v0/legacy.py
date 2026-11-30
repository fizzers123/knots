"""The checks of ``knots.notebook`` as they were before AN-070 (main 05b8ab60), frozen:
``test_equivalence.py`` runs them beside the engine over every notebook of the
repository. Never edit this copy; it is the behaviour the engine must keep."""

import ast
from typing import Final

from knots.notebook import (
    DATASET,
    NAME,
    KnotsMeta,
    LintProblem,
    Notebook,
    NotebookError,
    expected_stem,
    kind_of_stem,
)
from knots.protocol import Kind, Refusal

ALLOWED_IMPORTS: Final = frozenset(
    {
        "base64",
        "collections",
        "dataclasses",
        "datetime",
        "decimal",
        "enum",
        "functools",
        "hashlib",
        "ipaddress",
        "itertools",
        "json",
        "knots",
        "math",
        "operator",
        "pydantic",
        "re",
        "statistics",
        "string",
        "textwrap",
        "typing",
        "unicodedata",
        "uuid",
    }
)
FORBIDDEN_KNOTS: Final = frozenset(
    {
        "knots.sandbox",
        "knots.repository",
        "knots.testing",
        "knots.decisions",
        "knots.scenario",
        "knots.kernel",
        "knots.datasets",
    }
)
RETIRED_STAGES: Final = frozenset({"ingest"})
FETCH: Final = "fetch"
READ: Final = "read"
EMIT: Final = "emit"


def legacy_lint(self: Notebook, stem: str | None = None) -> list[str]:
    """Static problems: syntax errors (IPython magics and shell escapes are not Python,
    so they are syntax errors too), imports outside :data:`ALLOWED_IMPORTS`, and a
    retired stage (:data:`RETIRED_STAGES`). Names cells and lines, never content.

    For a notebook of ADR 0021 (``metadata.knots.kind``) also the checks of
    :meth:`problems`; ``stem`` is the file name without ``.ipynb``, for the prefix."""
    problems = _flow_lint(self)
    if self.is_knots_notebook:
        problems.extend(str(p) for p in legacy_problems(self, stem))
    return problems


def legacy_problems(self: Notebook, stem: str | None = None) -> list[LintProblem]:
    """The checks of a notebook of ADR 0021, with their codes: the metadata, the file
    prefix against the kind (``kind_mismatch``), and the names its calls use."""
    try:
        meta = self.knots_meta()
    except NotebookError as error:
        return [LintProblem(str(error))]
    found: list[LintProblem] = []
    if stem is not None:
        expected = expected_stem(meta)
        if kind_of_stem(stem) is not meta.kind or (expected is not None and stem != expected):
            found.append(
                LintProblem(
                    f"metadata.knots.kind: {meta.kind.value} does not match the file name "
                    "(kind_mismatch)",
                    Refusal.KIND_MISMATCH.value,
                )
            )
    trees: list[tuple[int, ast.Module]] = []
    for cell in self.code_cells:
        try:
            trees.append((cell.index, ast.parse(cell.source)))
        except SyntaxError:
            continue
    found.extend(_CallCheck(meta).run(trees))
    return found


def _flow_lint(self: Notebook) -> list[str]:
    problems: list[str] = []
    knots = self.metadata.get("knots")
    stage = knots.get("stage") if isinstance(knots, dict) else None
    if isinstance(stage, str) and stage in RETIRED_STAGES:
        problems.append(
            f"metadata.knots.stage: {stage} is retired for new flows (stage_retired); use normalise"
        )
    for cell in self.code_cells:
        try:
            tree = ast.parse(cell.source)
        except SyntaxError as error:
            problems.append(
                f"cell {cell.index}: line {error.lineno}: not plain Python "
                "(syntax error, magic or shell escape)"
            )
            continue
        for node in ast.walk(tree):
            names: list[str] = []
            line = 0
            if isinstance(node, ast.Import):
                names, line = [alias.name for alias in node.names], node.lineno
            elif isinstance(node, ast.ImportFrom):
                names, line = ["." if node.level else (node.module or "")], node.lineno
            for name in names:
                top = name.split(".", 1)[0]
                banned = any(name == f or name.startswith(f + ".") for f in FORBIDDEN_KNOTS)
                if top not in ALLOWED_IMPORTS or banned:
                    problems.append(
                        f"cell {cell.index}: line {line}: import outside the allowed modules"
                    )
    return problems


class _CallCheck:
    """The names the SDK calls of a notebook use: ``knots.fetch`` (and an Act notebook's
    ``.request``) only with a declared request name as a string literal; literal datasets
    of ``knots.read`` and ``knots.emit`` among the declared inputs and outputs. The SDK
    module and ``fetch`` may only be used by calling them: an alias passed on or a
    ``getattr`` could send any name, so they count as a name that is not a literal.

    Imports count across cells, as the kernel runs them in one namespace; the name
    ``knots`` is the SDK whether a cell imports it or not. ``functions`` maps a local name
    to its SDK function (``from knots import fetch as f``)."""

    def __init__(self, meta: KnotsMeta) -> None:
        self.meta = meta
        self.cell = 0
        self.modules: set[str] = {"knots"}
        self.functions: dict[str, str] = {}
        self.problems: list[LintProblem] = []

    def problem(self, node: ast.AST, message: str, code: Refusal) -> None:
        line = getattr(node, "lineno", 0)
        self.problems.append(LintProblem(f"{message} ({code.value})", code.value, self.cell, line))

    def imports(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "knots":
                        self.modules.add(alias.asname or "knots")
            elif isinstance(node, ast.ImportFrom) and node.module == "knots" and not node.level:
                for alias in node.names:
                    if alias.name == "*":
                        self.problem(
                            node,
                            "a star import of the SDK hides which calls it makes",
                            Refusal.REQUEST_NAME_NOT_LITERAL,
                        )
                    elif alias.name in (FETCH, READ, EMIT):
                        self.functions[alias.asname or alias.name] = alias.name

    def run(self, trees: list[tuple[int, ast.Module]]) -> list[LintProblem]:
        for index, tree in trees:
            self.cell = index
            self.imports(tree)
        for index, tree in trees:
            self.cell = index
            self.check(tree)
        return self.problems

    def check(self, tree: ast.Module) -> None:
        called: set[int] = set()
        attribute_values: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                called.add(id(node.func))
                self.call(node)
            elif isinstance(node, ast.Attribute):
                attribute_values.add(id(node.value))
        not_literal = Refusal.REQUEST_NAME_NOT_LITERAL
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id in self.modules and id(node) not in attribute_values:
                    self.problem(
                        node, "the SDK module is used other than by its calls", not_literal
                    )
                elif self.functions.get(node.id) == FETCH and id(node) not in called:
                    self.problem(node, "knots.fetch is used without calling it", not_literal)
            elif (
                isinstance(node, ast.Attribute)
                and node.attr == FETCH
                and self.sdk(node.value)
                and id(node) not in called
            ):
                self.problem(node, "knots.fetch is used without calling it", not_literal)

    def sdk(self, node: ast.expr) -> bool:
        return isinstance(node, ast.Name) and node.id in self.modules

    def function(self, call: ast.Call) -> str | None:
        func = call.func
        if (
            isinstance(func, ast.Attribute)
            and self.sdk(func.value)
            and func.attr in (FETCH, READ, EMIT)
        ):
            return func.attr
        if isinstance(func, ast.Name):
            return self.functions.get(func.id)
        return None

    @staticmethod
    def literal(call: ast.Call) -> str | None:
        if not call.args or any(isinstance(a, ast.Starred) for a in call.args[:1]):
            return None
        first = call.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value
        return None

    def call(self, call: ast.Call) -> None:
        function = self.function(call)
        act_request = (
            self.meta.kind is Kind.ACT
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "request"
        )
        if function == FETCH or act_request:
            what = "knots.fetch" if function == FETCH else "an action's request"
            name = self.literal(call)
            if name is None:
                self.problem(
                    call,
                    f"{what} needs a request name as a string literal",
                    Refusal.REQUEST_NAME_NOT_LITERAL,
                )
            elif name not in self.meta.requests:
                self.problem(
                    call,
                    f"request {name if NAME.match(name) else '(not a request name)'} is not "
                    "declared in metadata.knots.requests",
                    Refusal.REQUEST_UNDECLARED,
                )
        elif function == READ:
            dataset = self.literal(call)
            if dataset is not None and all(dataset != d for d, _ in self.meta.inputs):
                self.problem(
                    call,
                    f"dataset {dataset if DATASET.match(dataset) else '(not a dataset)'} is not "
                    "declared in metadata.knots.inputs",
                    Refusal.INPUT_UNDECLARED,
                )
        elif function == EMIT:
            dataset = self.literal(call)
            if dataset is not None and dataset not in self.meta.outputs:
                self.problem(
                    call,
                    f"dataset {dataset if DATASET.match(dataset) else '(not a dataset)'} is not "
                    "declared in metadata.knots.outputs",
                    Refusal.OUTPUT_UNDECLARED,
                )
