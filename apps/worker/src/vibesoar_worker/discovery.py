"""Find every feature module, so feature issues never edit ``main.py``."""

import pkgutil
from types import ModuleType


def discover_task_modules(package: ModuleType) -> list[str]:
    """Return the dotted names of the direct subpackages of ``package``, sorted.

    Procrastinate imports them when the worker starts, which registers their tasks.
    """
    return sorted(
        f"{package.__name__}.{info.name}"
        for info in pkgutil.iter_modules(package.__path__)
        if info.ispkg
    )
