"""The console scripts ``vs-signals`` and ``vs-inventory`` (AN-084).

A console script imports its module before it calls it, and importing a feature package
(``vibesoar_worker.signals``, ``vibesoar_worker.inventory``) registers its tasks, which
loads the worker's settings: a mistyped database URL would be refused before any log
setup. This module imports nothing of the worker. Each command first sets up AN-080's
value-free logs (``vibesoar_db.logs``) on stderr, so stdout stays the command's output,
and only then imports its feature module. A plain module, not a subpackage: the worker's
discovery (``vibesoar_worker.discovery``) never imports it as a task module.
"""

import sys

from vibesoar_db.logs import configure_process_logging


def signals() -> int:
    """``vs-signals``: ``vibesoar_worker.signals.__main__``."""
    configure_process_logging(stream=sys.stderr)
    from vibesoar_worker.signals.__main__ import main

    return main(sys.argv[1:])


def inventory() -> int:
    """``vs-inventory``: ``vibesoar_worker.inventory.__main__``."""
    configure_process_logging(stream=sys.stderr)
    from vibesoar_worker.inventory.__main__ import main

    return main(sys.argv[1:])
