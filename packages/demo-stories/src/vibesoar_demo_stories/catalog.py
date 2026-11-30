"""The story catalog: ``stories/*.yaml``, validated, in planting order.

Planting order is the order of the ticket numbers: all work item types share one number
sequence (ADR 0014), so the live demo creates them in that order and every ID matches the
seed it replaces.
"""

import functools
import re
from datetime import datetime, timedelta
from importlib import resources

import yaml

from vibesoar_demo_stories.model import Story

LIVE_START = 48213
"""Where live numbers start (``ticket_numbers_start_at``, LV-001): SEC-INC-48213."""

_STORY_KEY = re.compile(r"story-((?:sec|fw|acc|svc)-[a-z]{3}-[0-9]{4,9})-[a-z0-9]")


def parse_story(text: str) -> Story:
    return Story.model_validate(yaml.safe_load(text))


@functools.cache
def _catalog() -> tuple[Story, ...]:
    folder = resources.files(__package__).joinpath("stories")
    stories = [
        parse_story(entry.read_text(encoding="utf-8"))
        for entry in folder.iterdir()
        if entry.name.endswith(".yaml")
    ]
    stories.sort(key=lambda story: story.ticket.number)
    ids = [story.id for story in stories]
    if len(ids) != len(set(ids)):
        msg = "story ids must be unique"
        raise ValueError(msg)
    known = set(ids)
    for index, story in enumerate(stories):
        earlier = set(ids[:index])
        for required in story.requires:
            if required not in known or required not in earlier:
                msg = f"{story.id} requires {required}, which must be planted before it"
                raise ValueError(msg)
    return tuple(stories)


def load_stories() -> list[Story]:
    """Every story, in planting order (ascending ticket number)."""
    return list(_catalog())


def planting_order() -> list[str]:
    return [story.id for story in _catalog()]


def get_story(story_id: str) -> Story:
    for story in _catalog():
        if story.id == story_id:
            return story
    msg = f"unknown story {story_id!r}"
    raise KeyError(msg)


def story_key(external_id: str) -> str | None:
    """The story key a planted item carries (``da-story-sec-inc-48240-beacon`` ->
    ``sec-inc-48240``), else ``None``. Works on external ids and Message-IDs."""
    match = _STORY_KEY.search(external_id)
    return match.group(1) if match else None


def live(story: Story) -> bool:
    """Whether the work item's number lies in the live range (at or above 48213)."""
    return story.ticket.number >= LIVE_START


def schedule(
    end: datetime, stories: list[Story] | None = None, *, gap: timedelta = timedelta(minutes=31)
) -> list[tuple[Story, datetime]]:
    """Start times for planting everything at once: in planting order, each story ends
    ``gap`` before the next begins (longer than the 30-minute correlation window, so two
    stories never correlate or aggregate into one case) and the last ends at ``end``."""
    chosen = stories if stories is not None else load_stories()
    starts: list[datetime] = []
    cursor = end
    for story in reversed(chosen):
        start = cursor - story.duration
        starts.append(start)
        cursor = start + story.signals_from - gap
    starts.reverse()
    return list(zip(chosen, starts, strict=True))
