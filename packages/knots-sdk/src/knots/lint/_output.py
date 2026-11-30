"""KL-15: ``print`` in content. It writes to the run's log, where whatever it prints (an
item, a field value, a client's name) stays outside the classification of the data
(NFR-15, NFR-07). Every ``print`` is refused, a constant text too: the paved road reports
codes, counts and field names through the SDK."""

import ast
from typing import Final

from knots.lint import _paved as p
from knots.lint._model import Content, Hit, Rule, Severity
from knots.lint._walk import trees, unique

PRINTED: Final = "KL-15"
MESSAGE: Final = "a print call writes to the run's log"


def check(content: Content) -> list[Hit]:
    return unique(
        Hit(PRINTED, tree.at(node), MESSAGE)
        for tree in trees(content)
        for node in ast.walk(tree.module)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "print"
    )


RULE: Final = Rule(
    id=PRINTED,
    source="AN-072",
    severity=Severity.BLOCKING,
    title="Data written to the log with print",
    applies_to=p.EVERYTHING,
    fix=(
        "Delete the print. Report through the SDK with codes and field names only: in a "
        'notebook knots.skip(item.id, "<reason code>", fields=["<field name>"]) for an '
        "item that yields no record, in a script ctx.result(targets=..., message=..., "
        "data={<codes and counts>}). Never a value of the data (NFR-15)."
    ),
    example=p.NAMED_ERRORS_EXAMPLE,
    script_example=p.SCRIPT_EXAMPLE,
    why=(
        "The run's log is read by operators and shipped to the bank's log platform; a "
        "printed record would carry client data and indicators past the ticket's "
        "classification (NFR-07, NFR-15)."
    ),
    origin="AN-072, NFR-15",
    bad=p.silver(
        p.SILVER_HEAD + "    print(alert)\n" + '    knots.emit("silver.signals", alert)\n'
    ),
    good=p.silver(p.SILVER_CODE),
)
