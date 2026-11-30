"""Seed scenarios. Each scenario is a subpackage that exports ``seed(session)``.

A scenario runs in one transaction and must be idempotent: running it twice leaves the
database as running it once. Scenarios use fictional data only (NFR-07).
"""

import importlib
import pkgutil
from collections.abc import Callable
from typing import cast

from sqlalchemy.orm import Session

SeedFunction = Callable[[Session], None]


class UnknownScenarioError(LookupError):
    pass


def available_scenarios() -> list[str]:
    return sorted(info.name for info in pkgutil.iter_modules(__path__) if info.ispkg)


def load_scenario(name: str) -> SeedFunction:
    if name not in available_scenarios():
        msg = f"unknown scenario {name!r}, choose from {', '.join(available_scenarios())}"
        raise UnknownScenarioError(msg)
    module = importlib.import_module(f"{__name__}.{name}")
    seed = getattr(module, "seed", None)
    if not callable(seed):
        msg = f"scenario {name!r} has no seed(session) function"
        raise UnknownScenarioError(msg)
    return cast("SeedFunction", seed)


def run_scenario(name: str, session: Session) -> None:
    load_scenario(name)(session)
