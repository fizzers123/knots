"""The planter registry behind ``POST /_world/plant`` (LV-010).

A planter writes one story into a world: ``fn(suite, sources, start)``, synchronous or
async, using the in-process classes (``emit``, ``publish``, the mocks' own helpers). The
story catalog (LV-011) and its wiring (LV-020) register theirs, either directly::

    from vibesoar_mockworld import planting
    planting.register("sec-inc-48240", plant_payments_beacon)

or, so the mock-world process finds them without code changes, through the entry point
group ``vibesoar_mockworld.planters`` in their ``pyproject.toml``::

    [project.entry-points."vibesoar_mockworld.planters"]
    demo-stories = "vibesoar_demo_stories.mockworld:install"

where ``install(register)`` calls ``register(name, fn)`` for each story. The app loads
the group once at start-up. This module ships the registry and one test planter,
``selftest``: a single Defender XDR alert at ``start``.
"""

import random
import re
from collections.abc import Awaitable, Callable
from datetime import datetime
from importlib.metadata import entry_points

from vibesoar_connectors_mock import MockSuite
from vibesoar_connectors_mock.sources import SourceSuite, products

Planter = Callable[[MockSuite, SourceSuite, datetime], Awaitable[None] | None]
Register = Callable[[str, Planter], None]

ENTRY_POINT_GROUP = "vibesoar_mockworld.planters"
NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")

_planters: dict[str, Planter] = {}


def register(name: str, fn: Planter, *, replace: bool = False) -> None:
    """Register ``fn`` as the planter of story ``name``. A second registration of the same
    name is refused unless ``replace``."""
    if NAME_PATTERN.fullmatch(name) is None:
        msg = f"invalid planter name {name!r}"
        raise ValueError(msg)
    if name in _planters and not replace:
        msg = f"planter {name!r} is already registered"
        raise ValueError(msg)
    _planters[name] = fn


def unregister(name: str) -> None:
    _planters.pop(name, None)


def get(name: str) -> Planter:
    """The planter of ``name``; ``KeyError`` if none is registered."""
    return _planters[name]


def names() -> list[str]:
    return sorted(_planters)


def _register_quietly(name: str, fn: Planter) -> None:
    register(name, fn, replace=True)


def load_entry_points(group: str = ENTRY_POINT_GROUP) -> list[str]:
    """Call ``install(register)`` of every installed entry point of ``group``.

    Returns the entry point names loaded. Only installed (locked) packages can provide
    one; nothing is imported from configuration.
    """
    loaded: list[str] = []
    for point in entry_points(group=group):
        install = point.load()
        if not callable(install):
            msg = f"entry point {point.name!r} of {group} is not callable"
            raise TypeError(msg)
        install(_register_quietly)
        loaded.append(point.name)
    return loaded


SELFTEST = "selftest"


def plant_selftest(suite: MockSuite, sources: SourceSuite, start: datetime) -> None:
    """One Defender XDR alert, seen and published at ``start`` (fictional, deterministic)."""
    del suite
    item = products.defender_xdr(random.Random(f"selftest-{start.isoformat()}"), start, start)  # noqa: S311 - test data
    sources.defender_xdr.publish(
        item.kind,
        item.payload,
        entity_ids=item.entity_ids,
        at=start,
        event_id=f"selftest-{start:%Y%m%dT%H%M%S}",
    )


register(SELFTEST, plant_selftest)
