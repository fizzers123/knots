"""What the safety rules (KL-12 to KL-20, AN-072) share: the Python units of a content
item with their trees, dotted call names with the imports resolved, and a walk that stays
inside one function body."""

import ast
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Final

from knots.lint._model import Content, Hit, Location, PythonUnit

SCOPES: Final = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


@dataclass(frozen=True)
class Tree:
    cell: int | None
    module: ast.Module

    def at(self, node: ast.stmt | ast.expr | ast.excepthandler | ast.arg) -> Location:
        return Location(self.cell, node.lineno)


def trees(content: Content) -> list[Tree]:
    return [Tree(unit.cell, unit.tree) for unit in content.units if unit.tree is not None]


def parsed_units(content: Content) -> list[PythonUnit]:
    return [unit for unit in content.units if unit.tree is not None]


def dotted(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return None if base is None else f"{base}.{node.attr}"
    return None


def imported_names(content: Content) -> dict[str, str]:
    """Local name to the qualified name it stands for, over every unit: ``import time as
    t`` maps ``t`` to ``time``, ``from time import sleep`` maps ``sleep`` to
    ``time.sleep``."""
    names: dict[str, str] = {}
    for tree in trees(content):
        for node in ast.walk(tree.module):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".", 1)[0]
                    names[local] = alias.name if alias.asname else local
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for alias in node.names:
                    names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return names


def qualified(node: ast.expr, names: dict[str, str]) -> str | None:
    """The dotted name of ``node`` with its first part resolved through the imports."""
    name = dotted(node)
    if name is None:
        return None
    head, _, rest = name.partition(".")
    resolved = names.get(head, head)
    return f"{resolved}.{rest}" if rest else resolved


def own_nodes(nodes: list[ast.stmt] | list[ast.expr]) -> Iterator[ast.AST]:
    """Every node below ``nodes`` that runs in the same scope: nested functions, classes
    and lambdas are left out (their bodies run when they are called)."""
    stack: list[ast.AST] = list(reversed(nodes))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, SCOPES):
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def docstring_nodes(module: ast.Module) -> set[int]:
    """The ids of the docstring constants of the module, its classes and functions."""
    found: set[int] = set()
    holders: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [module]
    holders += [
        node
        for node in ast.walk(module)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    ]
    for holder in holders:
        first = holder.body[0] if holder.body else None
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            found.add(id(first.value))
    return found


def unique(hits: Iterable[Hit]) -> list[Hit]:
    """One hit per rule, place and message, in the order found."""
    seen: set[tuple[str, Location, str]] = set()
    kept: list[Hit] = []
    for hit in hits:
        key = (hit.rule_id, hit.location, hit.message)
        if key not in seen:
            seen.add(key)
            kept.append(hit)
    return kept


def string_constants(module: ast.Module) -> Iterator[tuple[ast.Constant, str]]:
    for node in ast.walk(module):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node, node.value


def blocks(statement: ast.stmt) -> Iterator[list[ast.stmt]]:
    """The statement lists directly inside a compound statement."""
    if isinstance(statement, (ast.If, ast.For, ast.AsyncFor, ast.While)):
        yield statement.body
        yield statement.orelse
    elif isinstance(statement, (ast.With, ast.AsyncWith)):
        yield statement.body
    elif isinstance(statement, (ast.Try, ast.TryStar)):
        yield statement.body
        for handler in statement.handlers:
            yield handler.body
        yield statement.orelse
        yield statement.finalbody
    elif isinstance(statement, ast.Match):
        for case in statement.cases:
            yield case.body
