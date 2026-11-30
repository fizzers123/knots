import ast
from collections.abc import Iterator
from itertools import pairwise

type Documented = ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef


def string_statement(node: ast.stmt) -> ast.Expr | None:
    if not isinstance(node, ast.Expr):
        return None
    value = node.value
    is_text = isinstance(value, ast.JoinedStr) or (
        isinstance(value, ast.Constant) and isinstance(value.value, str)
    )
    return node if is_text else None


def statements(node: ast.AST) -> Iterator[ast.stmt]:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.stmt):
            yield child
        if isinstance(child, ast.stmt | ast.excepthandler | ast.match_case):
            yield from statements(child)


def is_assignment(node: ast.stmt) -> bool:
    return isinstance(node, ast.Assign | ast.AnnAssign | ast.TypeAlias)


def docstring_positions(owner: Documented) -> Iterator[ast.Expr]:
    body = owner.body
    first = string_statement(body[0]) if body else None
    if first is not None:
        yield first
    if isinstance(owner, ast.FunctionDef | ast.AsyncFunctionDef):
        return
    for before, after in pairwise(body):
        found = string_statement(after)
        if found is not None and is_assignment(before):
            yield found


def documented(tree: ast.Module) -> Iterator[Documented]:
    yield tree
    for node in statements(tree):
        if isinstance(node, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            yield node


def stray_strings(tree: ast.Module) -> list[ast.Expr]:
    docstrings = {id(doc) for owner in documented(tree) for doc in docstring_positions(owner)}
    return [
        found
        for node in statements(tree)
        if (found := string_statement(node)) is not None and id(found) not in docstrings
    ]
