"""KL-18 (warning): a sleep. A notebook runs per tick, which KNOTS schedules; a script
waits through ``ctx.wait``, which the action's timeout bounds. ``time`` and ``asyncio``
are outside both allowlists already (KL-2), so this rule names the paved road."""

import ast
from typing import Final

from knots.lint import _paved as p
from knots.lint._model import Content, Hit, Rule, Severity
from knots.lint._walk import imported_names, qualified, trees, unique

SLEEP: Final = "KL-18"
SLEEPS: Final = frozenset({"time.sleep", "asyncio.sleep"})
MESSAGE: Final = "a sleep call holds the run without doing work"


def check(content: Content) -> list[Hit]:
    names = imported_names(content)
    return unique(
        Hit(SLEEP, tree.at(node), MESSAGE)
        for tree in trees(content)
        for node in ast.walk(tree.module)
        if isinstance(node, ast.Call) and qualified(node.func, names) in SLEEPS
    )


RULE: Final = Rule(
    id=SLEEP,
    source="AN-072",
    severity=Severity.WARNING,
    title="A sleep in content",
    applies_to=p.EVERYTHING,
    fix=(
        "Do not wait in a notebook: return, and the next tick continues from "
        "knots.cursor(). In a script call ctx.wait(seconds), which the worker bounds by "
        "the action's timeout."
    ),
    example=p.BRONZE_EXAMPLE,
    script_example=p.SCRIPT_EXAMPLE,
    why=(
        "A sleeping run holds a sandbox and a kernel while it does nothing, and a sleep "
        "the platform does not see cannot be bounded or cancelled."
    ),
    origin="AN-072",
    bad=p.bronze(
        "import time\n\nimport knots\n\ntime.sleep(30)\n"
        'alerts = knots.fetch("alerts", since=knots.cursor())\n'
    ),
    good=p.bronze(p.BRONZE_CODE),
)
