"""KL-17: code built at run time (``exec``, ``eval``, ``compile``, ``__import__``; ruff
S102 and S307, raised to blocking). The lint, the review and the import guard read the
code as written; code built from a string at run time escapes all three."""

import ast
from typing import Final

from knots.lint import _paved as p
from knots.lint._model import Content, Hit, Rule, Severity
from knots.lint._walk import trees, unique

DYNAMIC: Final = "KL-17"
BUILTINS: Final = frozenset({"exec", "eval", "compile", "__import__"})
MESSAGE: Final = "a call runs code that is built from a string at run time"


def dynamic_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name):
        return func.id in BUILTINS
    return (
        isinstance(func, ast.Attribute)
        and func.attr in BUILTINS
        and isinstance(func.value, ast.Name)
        and func.value.id in {"builtins", "__builtins__"}
    )


def check(content: Content) -> list[Hit]:
    return unique(
        Hit(DYNAMIC, tree.at(node), MESSAGE)
        for tree in trees(content)
        for node in ast.walk(tree.module)
        if dynamic_call(node) and isinstance(node, ast.Call)
    )


RULE: Final = Rule(
    id=DYNAMIC,
    source="AN-072",
    severity=Severity.BLOCKING,
    title="Code built and run at run time",
    applies_to=p.EVERYTHING,
    fix=(
        "Write the code itself: a function per case and a dict from the case's name to "
        "the function instead of eval or exec, json.loads for data, and a plain import at "
        "the top for a module."
    ),
    example=p.SILVER_EXAMPLE,
    script_example=p.SCRIPT_EXAMPLE,
    why=(
        "The lint's request and import checks and the four-eyes review read the code as "
        "written; a string run as code can call any request and import any module."
    ),
    origin="AN-072; ruff S102 and S307 raised to blocking",
    bad=p.silver(
        p.SILVER_HEAD + '    record = eval(alert["expression"])\n'
        '    knots.emit("silver.signals", record)\n'
    ),
    good=p.silver(p.SILVER_CODE),
)
