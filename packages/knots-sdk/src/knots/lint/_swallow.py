"""KL-16: an error swallowed. A bare ``except``, ``except Exception`` or ``except
BaseException`` whose handler never raises (ruff S110 and S112, raised to blocking), and
a ``return``, ``break`` or ``continue`` in a ``finally`` block, which drops the error that
is on its way out (ruff B012, raised to blocking)."""

import ast
from collections.abc import Iterator
from typing import Final

from knots.lint import _paved as p
from knots.lint._model import Content, Hit, Rule, Severity
from knots.lint._walk import Tree, blocks, own_nodes, trees, unique

SWALLOWED: Final = "KL-16"
BROAD: Final = frozenset({"Exception", "BaseException", "builtins.Exception"})
LOOPS: Final = (ast.For, ast.AsyncFor, ast.While)

HANDLER: Final = "a broad except catches every error and never raises it again"
FINALLY: Final = "a finally block ends with a jump that drops the error being raised"


def broad(handler: ast.ExceptHandler) -> bool:
    caught = handler.type
    if caught is None:
        return True
    options = caught.elts if isinstance(caught, ast.Tuple) else [caught]
    return any(ast.unparse(option) in BROAD for option in options)


def _raises(handler: ast.ExceptHandler) -> bool:
    return any(isinstance(inner, ast.Raise) for inner in own_nodes(handler.body))


def check(content: Content) -> list[Hit]:
    return unique(hit for tree in trees(content) for hit in _hits(tree))


def _hits(tree: Tree) -> Iterator[Hit]:
    for node in ast.walk(tree.module):
        if isinstance(node, ast.ExceptHandler) and broad(node) and not _raises(node):
            yield Hit(SWALLOWED, tree.at(node), HANDLER)
        if isinstance(node, (ast.Try, ast.TryStar)):
            for jump in _jumps(node.finalbody, in_loop=False):
                yield Hit(SWALLOWED, tree.at(jump), FINALLY)


def _jumps(body: list[ast.stmt], *, in_loop: bool) -> Iterator[ast.stmt]:
    for statement in body:
        if isinstance(statement, ast.Return):
            yield statement
        elif isinstance(statement, (ast.Break, ast.Continue)):
            if not in_loop:
                yield statement
        elif isinstance(statement, LOOPS):
            yield from _jumps(statement.body, in_loop=True)
            yield from _jumps(statement.orelse, in_loop=in_loop)
        elif not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for block in blocks(statement):
                yield from _jumps(block, in_loop=in_loop)


RULE: Final = Rule(
    id=SWALLOWED,
    source="AN-072",
    severity=Severity.BLOCKING,
    title="An error swallowed by a broad except",
    applies_to=p.EVERYTHING,
    fix=(
        "Let the error raise, or catch only the errors you expect by name and handle "
        "each: knots.normalise.RejectedError or ValueError around one record (then "
        "knots.skip with its reason code), knots.connector.Unavailable or Refused around "
        "a request. A handler that cannot handle the error ends with raise."
    ),
    example=p.NAMED_ERRORS_EXAMPLE,
    script_example=p.SCRIPT_EXAMPLE,
    why=(
        "A swallowed error turns a failed request, a broken record or a refused action "
        "into a run that looks successful: the ticket shows nothing and no one retries."
    ),
    origin="AN-072; ruff S110, S112 and B012 raised to blocking",
    bad=p.silver(
        p.SILVER_HEAD + "    try:\n"
        '        knots.emit("silver.signals", alert)\n'
        "    except Exception:\n"
        "        pass\n"
    ),
    good=p.silver(p.SILVER_CODE),
)
