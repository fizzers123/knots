"""The checks of a notebook of ADR 0021 (NB-010), as ``Notebook.problems`` ran them before
AN-070: the metadata (KL-5), the file name against the kind (KL-6), and the names the SDK
calls use (KL-7 to KL-10). Each hit keeps the old problem word for word."""

import ast
import re
from collections.abc import Iterable, Iterator
from typing import Final

from knots.lint._model import Content, ContentKind, Hit, Location, PythonUnit
from knots.notebook import (
    DATASET,
    EMIT,
    FETCH,
    KIND_PREFIXES,
    NAME,
    READ,
    KnotsMeta,
    LintProblem,
    Notebook,
    NotebookError,
    expected_stem,
    kind_of_stem,
)
from knots.protocol import Kind, Refusal

METADATA_INVALID: Final = "KL-5"
KIND_MISMATCH: Final = "KL-6"
NAME_NOT_LITERAL: Final = "KL-7"
REQUEST_UNDECLARED: Final = "KL-8"
INPUT_UNDECLARED: Final = "KL-9"
OUTPUT_UNDECLARED: Final = "KL-10"

RULE_OF_REFUSAL: Final = {
    Refusal.REQUEST_NAME_NOT_LITERAL: NAME_NOT_LITERAL,
    Refusal.REQUEST_UNDECLARED: REQUEST_UNDECLARED,
    Refusal.INPUT_UNDECLARED: INPUT_UNDECLARED,
    Refusal.OUTPUT_UNDECLARED: OUTPUT_UNDECLARED,
}
METADATA_PATH: Final = re.compile(r"^metadata\.knots(\.[A-Za-z0-9_]+)*")
FILE_STEM: Final = re.compile(r"^[a-z0-9][a-z0-9-]{0,159}$")


def check_knots(content: Content) -> Iterator[Hit]:
    if content.kind is ContentKind.NOTEBOOK and content.notebook is not None:
        yield from knots_hits(content.notebook, content.stem, content.units)


def knots_hits(notebook: Notebook, stem: str | None, units: Iterable[PythonUnit]) -> list[Hit]:
    """Every hit of ``Notebook.problems``, in its order."""
    try:
        meta = notebook.knots_meta()
    except NotebookError as error:
        text = str(error)
        path = METADATA_PATH.match(text)
        where = Location(path=path.group(0) if path else "metadata.knots")
        return [Hit(METADATA_INVALID, where, text, LintProblem(text))]
    found: list[Hit] = []
    if stem is not None:
        expected = expected_stem(meta)
        if kind_of_stem(stem) is not meta.kind or (expected is not None and stem != expected):
            found.append(_kind_mismatch(meta, expected))
    trees = [(unit.cell or 0, unit.tree) for unit in units if unit.tree is not None]
    found.extend(_CallCheck(meta).run(trees))
    return found


def _kind_mismatch(meta: KnotsMeta, expected: str | None) -> Hit:
    kind = meta.kind.value
    if expected is not None and FILE_STEM.fullmatch(expected):
        named = f"{expected}.ipynb"
    elif meta.kind is Kind.GOLD:
        named = "gold.ipynb"
    else:
        named = f"{KIND_PREFIXES[meta.kind]}<name>.ipynb"
    legacy = LintProblem(
        f"metadata.knots.kind: {kind} does not match the file name (kind_mismatch)",
        Refusal.KIND_MISMATCH.value,
    )
    return Hit(
        KIND_MISMATCH,
        Location(path="metadata.knots.kind"),
        f"metadata.knots.kind is {kind} and the file name does not say so; a {kind} "
        f"notebook here is named {named}",
        legacy,
    )


def _declared(names: Iterable[str]) -> str:
    listed = sorted(set(names))
    return ", ".join(listed) if listed else "none"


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
        self.hits: list[Hit] = []

    def problem(self, node: ast.AST, legacy: str, message: str, code: Refusal) -> None:
        line = getattr(node, "lineno", 0)
        problem = LintProblem(f"{legacy} ({code.value})", code.value, self.cell, line)
        self.hits.append(Hit(RULE_OF_REFUSAL[code], Location(self.cell, line), message, problem))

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
                            "a star import of the SDK hides which requests the notebook makes",
                            Refusal.REQUEST_NAME_NOT_LITERAL,
                        )
                    elif alias.name in (FETCH, READ, EMIT):
                        self.functions[alias.asname or alias.name] = alias.name

    def run(self, trees: list[tuple[int, ast.Module]]) -> list[Hit]:
        for index, tree in trees:
            self.cell = index
            self.imports(tree)
        for index, tree in trees:
            self.cell = index
            self.check(tree)
        return self.hits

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
                        node,
                        "the SDK module is used other than by its calls",
                        "the SDK module is passed on or stored instead of being called",
                        not_literal,
                    )
                elif self.functions.get(node.id) == FETCH and id(node) not in called:
                    self.not_called(node)
            elif (
                isinstance(node, ast.Attribute)
                and node.attr == FETCH
                and self.sdk(node.value)
                and id(node) not in called
            ):
                self.not_called(node)

    def not_called(self, node: ast.AST) -> None:
        self.problem(
            node,
            "knots.fetch is used without calling it",
            "knots.fetch is passed on or stored instead of being called",
            Refusal.REQUEST_NAME_NOT_LITERAL,
        )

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
            self.request(call, "knots.fetch" if function == FETCH else "an action's request")
        elif function == READ:
            dataset = self.literal(call)
            if dataset is not None and all(dataset != d for d, _ in self.meta.inputs):
                self.problem(
                    call,
                    f"dataset {_dataset(dataset)} is not declared in metadata.knots.inputs",
                    "knots.read names a dataset that metadata.knots.inputs does not declare "
                    f"(declared: {_declared(d for d, _ in self.meta.inputs)})",
                    Refusal.INPUT_UNDECLARED,
                )
        elif function == EMIT:
            dataset = self.literal(call)
            if dataset is not None and dataset not in self.meta.outputs:
                self.problem(
                    call,
                    f"dataset {_dataset(dataset)} is not declared in metadata.knots.outputs",
                    "knots.emit names a dataset that metadata.knots.outputs does not declare "
                    f"(declared: {_declared(self.meta.outputs)})",
                    Refusal.OUTPUT_UNDECLARED,
                )

    def request(self, call: ast.Call, what: str) -> None:
        name = self.literal(call)
        if name is None:
            self.problem(
                call,
                f"{what} needs a request name as a string literal",
                f"{what} names its request with an expression, not a string literal",
                Refusal.REQUEST_NAME_NOT_LITERAL,
            )
        elif name not in self.meta.requests:
            shown = name if NAME.match(name) else "(not a request name)"
            self.problem(
                call,
                f"request {shown} is not declared in metadata.knots.requests",
                f"{what} names a request that metadata.knots.requests does not declare "
                f"(declared: {_declared(self.meta.requests)})",
                Refusal.REQUEST_UNDECLARED,
            )


def _dataset(name: str) -> str:
    """The old message's form; the new message never quotes the literal."""
    return name if DATASET.match(name) else "(not a dataset)"
