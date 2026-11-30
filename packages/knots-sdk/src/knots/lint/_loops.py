"""KL-14: a request (``knots.fetch``, a ``knots.lookup_*``, ``ctx.request``) inside a loop
that has no end: ``while`` on a constant, a ``for`` over an endless iterator
(``itertools.count``, ``cycle``, ``repeat`` without a count, ``iter(f, sentinel)``), or
a recursion without a depth limit."""

import ast
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Final

from knots.lint import _paved as p
from knots.lint._model import Content, Hit, Rule, Severity
from knots.lint._walk import Tree, imported_names, own_nodes, qualified, trees, unique

UNBOUNDED: Final = "KL-14"

SDK_REQUESTS: Final = frozenset(
    {
        "knots.fetch",
        "knots.lookup_hosts",
        "knots.lookup_service",
        "knots.lookup_entity",
        "knots.neighbours",
        "knots.lookup_rulebase",
        "knots.lookup_entitlements",
    }
)
REQUEST_METHODS: Final = frozenset({"request", "fetch"})
ENDLESS: Final = frozenset({"itertools.count", "itertools.cycle"})
REPEAT: Final = "itertools.repeat"

WHILE: Final = "a request runs inside a while loop whose condition never changes"
FOR: Final = "a request runs inside a for loop over an endless iterator"
RECURSION: Final = "a request runs inside a recursion that has no depth limit"

type FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


def is_request(node: ast.AST, names: dict[str, str]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    if qualified(node.func, names) in SDK_REQUESTS:
        return True
    return (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in REQUEST_METHODS
        and bool(node.args)
    )


def endless_loop(node: ast.AST, names: dict[str, str]) -> str | None:
    if isinstance(node, ast.While):
        test = node.test
        if isinstance(test, ast.Constant) and bool(test.value):
            return WHILE
    if isinstance(node, (ast.For, ast.AsyncFor)) and isinstance(node.iter, ast.Call):
        call = node.iter
        name = qualified(call.func, names)
        positional = len(call.args) + len(call.keywords)
        if name in ENDLESS or (name == REPEAT and positional < 2):
            return FOR
        if name == "iter" and len(call.args) == 2:
            return FOR
    return None


def check(content: Content) -> list[Hit]:
    names = imported_names(content)
    found: list[Hit] = []
    for tree in trees(content):
        found.extend(_loops(tree, names))
    found.extend(_recursions(trees(content), names))
    return unique(found)


def _loops(tree: Tree, names: dict[str, str]) -> Iterator[Hit]:
    for node in ast.walk(tree.module):
        message = endless_loop(node, names)
        if message is None or not isinstance(node, (ast.While, ast.For, ast.AsyncFor)):
            continue
        for inner in own_nodes(node.body):
            if is_request(inner, names) and isinstance(inner, ast.Call):
                yield Hit(UNBOUNDED, tree.at(inner), message)


@dataclass
class Function:
    tree: Tree
    node: FunctionNode
    calls: set[str] = field(default_factory=set)
    requests: list[ast.Call] = field(default_factory=list)


def _functions(all_trees: list[Tree], names: dict[str, str]) -> dict[str, Function]:
    functions: dict[str, Function] = {}
    for tree in all_trees:
        for node in ast.walk(tree.module):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function = Function(tree, node)
                for inner in own_nodes(node.body):
                    if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name):
                        function.calls.add(inner.func.id)
                    if isinstance(inner, ast.Call) and is_request(inner, names):
                        function.requests.append(inner)
                functions[node.name] = function
    return functions


def _reaches(functions: dict[str, Function], start: str) -> set[str]:
    seen: set[str] = set()
    todo = list(functions[start].calls)
    while todo:
        name = todo.pop()
        if name in seen or name not in functions:
            continue
        seen.add(name)
        todo.extend(functions[name].calls)
    return seen


def _recursions(all_trees: list[Tree], names: dict[str, str]) -> Iterator[Hit]:
    functions = _functions(all_trees, names)
    for name, function in functions.items():
        if not function.requests or name not in _reaches(functions, name):
            continue
        if name in function.calls and limited(function.node):
            continue
        for call in function.requests:
            yield Hit(UNBOUNDED, function.tree.at(call), RECURSION)


def limited(node: FunctionNode) -> bool:
    """A depth limit: a parameter that an ``if`` compares with an integer before it
    returns or raises, and that every call of the function to itself passes on changed by
    an integer (``depth - 1``, ``depth + 1``)."""
    parameters = [a.arg for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]]
    guarded = {name for name in parameters if _guard(node, name)}
    if not guarded:
        return False
    calls = [
        inner
        for inner in own_nodes(node.body)
        if isinstance(inner, ast.Call)
        and isinstance(inner.func, ast.Name)
        and inner.func.id == node.name
    ]
    return any(all(_passes_stepped(call, name, parameters) for call in calls) for name in guarded)


def _guard(node: FunctionNode, name: str) -> bool:
    for inner in own_nodes(node.body):
        if not isinstance(inner, ast.If) or not isinstance(inner.test, ast.Compare):
            continue
        operands = [inner.test.left, *inner.test.comparators]
        names = {o.id for o in operands if isinstance(o, ast.Name)}
        integers = [o for o in operands if isinstance(o, ast.Constant) and type(o.value) is int]
        ends = any(isinstance(s, (ast.Return, ast.Raise)) for s in inner.body)
        if name in names and integers and ends:
            return True
    return False


def _stepped(value: ast.expr, name: str) -> bool:
    return (
        isinstance(value, ast.BinOp)
        and isinstance(value.op, (ast.Add, ast.Sub))
        and isinstance(value.left, ast.Name)
        and value.left.id == name
        and isinstance(value.right, ast.Constant)
        and type(value.right.value) is int
        and value.right.value != 0
    )


def _passes_stepped(call: ast.Call, name: str, parameters: list[str]) -> bool:
    for keyword in call.keywords:
        if keyword.arg == name:
            return _stepped(keyword.value, name)
    position = parameters.index(name)
    return position < len(call.args) and _stepped(call.args[position], name)


RULE: Final = Rule(
    id=UNBOUNDED,
    source="AN-072",
    severity=Severity.BLOCKING,
    title="A request inside a loop that has no end",
    applies_to=p.EVERYTHING,
    fix=(
        "Page with the SDK's cursor instead of looping: one knots.fetch per tick with "
        "since=knots.cursor() (the broker follows the declared paging and the next tick "
        "continues), and in a script one ctx.request per item of ctx.params. Where a "
        "recursion is needed, give it a depth parameter that a guard checks and every "
        "call passes on as depth - 1."
    ),
    example=p.BRONZE_EXAMPLE,
    script_example=p.SCRIPT_EXAMPLE,
    why=(
        "A request in an endless loop calls the product until the run's timeout: it uses "
        "the source's rate limit and the bank's quota, and seals the same items into "
        "Bronze again and again."
    ),
    origin="AN-072",
    bad=p.bronze(
        'import knots\n\nwhile True:\n    alerts = knots.fetch("alerts", since=knots.cursor())\n'
    ),
    good=p.bronze(p.BRONZE_CODE),
)
