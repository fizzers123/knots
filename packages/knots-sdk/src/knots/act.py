"""The entry point of an Act notebook (ADR 0021 NB6, ND9, NB-010).

```python
from knots.act import action
from knots.connector import Refused

ctx = action()  # the run's knots.connector.ActionContext (CN-023)
```

It lives apart from ``knots`` on purpose: the calls of a flow or a data notebook include
no action. Outside an action run (the action mode of the sandbox, or
``knots.testing.ActReplay``) it raises ``knots.NotebookRefused("not_in_this_kind")``.

Standard library only: this module is imported inside the sandbox.
"""

from knots._backend import current
from knots.connector import ActionContext

__all__ = ["action"]


def action() -> ActionContext:
    """The run's action context: ``params``, ``dry_run``, ``request``, ``entity_key``,
    ``wait`` and ``result``, with the guardrails of an action script."""
    return current().action()
