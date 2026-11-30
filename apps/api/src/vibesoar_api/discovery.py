"""Find the router of every feature module, so feature issues never edit ``main.py``."""

import importlib
import pkgutil
from collections.abc import Callable
from types import ModuleType

from fastapi import APIRouter, FastAPI

SetupHook = Callable[[FastAPI], None]


def discover_routers(package: ModuleType) -> list[APIRouter]:
    """Return the ``router`` of each direct subpackage of ``package``, sorted by name.

    Plain modules (``main``, ``settings``, ...) are skipped. A subpackage without a
    ``router`` attribute is skipped too, so shared helpers can live next to features.
    """
    routers: list[APIRouter] = []
    for info in sorted(pkgutil.iter_modules(package.__path__), key=lambda i: i.name):
        if not info.ispkg:
            continue
        module = importlib.import_module(f"{package.__name__}.{info.name}")
        router = getattr(module, "router", None)
        if isinstance(router, APIRouter):
            routers.append(router)
    return routers


def discover_setup_hooks(package: ModuleType) -> list[SetupHook]:
    """Return the optional ``setup(app)`` of each direct subpackage, sorted by name.

    Modules use it for middleware, exception handlers or startup work.
    """
    hooks: list[SetupHook] = []
    for info in sorted(pkgutil.iter_modules(package.__path__), key=lambda i: i.name):
        if not info.ispkg:
            continue
        module = importlib.import_module(f"{package.__name__}.{info.name}")
        hook = getattr(module, "setup", None)
        if callable(hook):
            hooks.append(hook)
    return hooks
