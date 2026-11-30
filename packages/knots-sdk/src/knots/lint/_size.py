"""KL-19 (warning): a function longer than 60 lines, or blocks nested deeper than 4
levels. Clean code: a step reads as a few named functions, each short enough to review."""

import ast
from collections.abc import Iterator
from typing import Final

from knots.lint import _paved as p
from knots.lint._model import Content, Hit, Rule, Severity
from knots.lint._walk import Tree, blocks, trees, unique

SIZE: Final = "KL-19"
MAX_FUNCTION_LINES: Final = 60
MAX_DEPTH: Final = 4
BLOCKS: Final = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.Try,
    ast.TryStar,
    ast.Match,
)
FUNCTIONS: Final = (ast.FunctionDef, ast.AsyncFunctionDef)

LONG: Final = f"a function is longer than {MAX_FUNCTION_LINES} lines"
DEEP: Final = f"blocks are nested deeper than {MAX_DEPTH} levels"


def check(content: Content) -> list[Hit]:
    return unique(hit for tree in trees(content) for hit in (*_long(tree), *_deep(tree)))


def _long(tree: Tree) -> Iterator[Hit]:
    for node in ast.walk(tree.module):
        if isinstance(node, FUNCTIONS):
            end = node.end_lineno or node.lineno
            if end - node.lineno + 1 > MAX_FUNCTION_LINES:
                yield Hit(SIZE, tree.at(node), LONG)


def _deep(tree: Tree) -> Iterator[Hit]:
    yield from _nested(tree, tree.module.body, 0)


def _nested(tree: Tree, body: list[ast.stmt], depth: int) -> Iterator[Hit]:
    for statement in body:
        if isinstance(statement, (*FUNCTIONS, ast.ClassDef)):
            yield from _nested(tree, statement.body, 0)
            continue
        if not isinstance(statement, BLOCKS):
            continue
        level = depth + 1
        if level > MAX_DEPTH:
            yield Hit(SIZE, tree.at(statement), DEEP)
            continue
        for child in _children(statement):
            yield from _nested(tree, child, level)
        if isinstance(statement, ast.If) and _is_elif(statement.orelse):
            yield from _nested(tree, statement.orelse, depth)


def _is_elif(orelse: list[ast.stmt]) -> bool:
    return len(orelse) == 1 and isinstance(orelse[0], ast.If)


def _children(statement: ast.stmt) -> Iterator[list[ast.stmt]]:
    if isinstance(statement, ast.If):
        yield statement.body
        if not _is_elif(statement.orelse):
            yield statement.orelse
    else:
        yield from blocks(statement)


DEEP_CODE: Final = (
    p.SILVER_HEAD + "    if alert:\n"
    '        for entity in alert["entities"]:\n'
    "            if entity:\n"
    '                if entity.get("kind"):\n'
    '                    if entity.get("id"):\n'
    '                        knots.emit("silver.signals", alert)\n'
)

RULE: Final = Rule(
    id=SIZE,
    source="AN-072",
    severity=Severity.WARNING,
    title="A function too long or blocks nested too deep",
    applies_to=p.EVERYTHING,
    fix=(
        "Split the step into named functions: one per thing the step does, each under "
        "60 lines, and return early (or continue) instead of nesting another if. A name "
        "says what a block does better than a comment."
    ),
    example=p.DECIDE_EXAMPLE,
    script_example=p.SCRIPT_EXAMPLE,
    why=(
        "Long functions and deep nesting are where agents and people both lose track of "
        "the case they are in; the four-eyes review of a promotion has to read them."
    ),
    origin="AN-072 (clean code, the user's decision 2 of 2026-11-23)",
    bad=p.silver(DEEP_CODE),
    good=p.silver(p.SILVER_CODE),
)
