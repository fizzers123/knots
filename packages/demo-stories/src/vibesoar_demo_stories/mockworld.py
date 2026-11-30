"""The stories in the mock world's planter registry (LV-020, entry point
``vibesoar_mockworld.planters``).

The mock-world process calls ``install(register)`` once at start-up. Each story is
registered three times, so the live reset can plant it in one go or in two steps:

- ``<story id>``: the whole story (world, product events, source items);
- ``<story id>.world``: products only (``include_signals=False``), for a work item that
  stays seeded, for a detection-created case before its signals, and to re-plant the
  world after a reset of the mock world;
- ``<story id>.signals``: the source items only, after ``.world``.

Only this module and the catalog are imported here: no database, no worker.
"""

from collections.abc import Callable
from datetime import datetime

from vibesoar_connectors_mock import MockSuite
from vibesoar_connectors_mock.sources import SourceSuite
from vibesoar_demo_stories.catalog import load_stories
from vibesoar_demo_stories.plant import PART_SUFFIX, planter, planter_name

Register = Callable[[str, Callable[[MockSuite, SourceSuite, datetime], None]], None]


def install(register: Register) -> list[str]:
    """Register every story and its parts; returns the planter names, in planting order."""
    names: list[str] = []
    for story in load_stories():
        for part in PART_SUFFIX:
            name = planter_name(story.id, part)
            register(name, planter(story, part))
            names.append(name)
    return names
