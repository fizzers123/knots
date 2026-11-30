"""LV-020: the stories in the mock world's planter registry, whole and in parts."""

from collections.abc import Callable
from datetime import datetime
from importlib.metadata import entry_points

from vibesoar_connectors_mock import MockSuite, build_suite
from vibesoar_connectors_mock.sources import SourceSuite, build_sources
from vibesoar_db.seed.demo import live as seed_live
from vibesoar_demo_stories import LIVE_START, get_story, load_stories, plant
from vibesoar_demo_stories.mockworld import install
from vibesoar_demo_stories.plant import planter, planter_name

from .support import NOW, START

Planter = Callable[[MockSuite, SourceSuite, datetime], None]


def test_install_registers_every_story_and_its_parts() -> None:
    registered: dict[str, Planter] = {}

    def register(name: str, fn: Planter) -> None:
        assert name not in registered
        registered[name] = fn

    names = install(register)
    stories = load_stories()
    assert len(names) == 3 * len(stories)
    for story in stories:
        assert {story.id, f"{story.id}.world", f"{story.id}.signals"} <= set(registered)
    assert names[:3] == ["sec-vul-45518", "sec-vul-45518.world", "sec-vul-45518.signals"]


def test_the_entry_point_is_declared_for_the_mock_world() -> None:
    points = {p.name: p for p in entry_points(group="vibesoar_mockworld.planters")}
    assert points["demo-stories"].value == "vibesoar_demo_stories.mockworld:install"
    assert points["demo-stories"].load() is install


def _fresh() -> tuple[MockSuite, SourceSuite]:
    return build_suite(now=lambda: NOW), build_sources(now=lambda: NOW, generate=False)


async def test_world_then_signals_is_the_whole_story() -> None:
    """SEC-INC-48213 in two steps (the reset's order) writes what one plant writes, and no
    source item comes before the case exists."""
    story = get_story("sec-inc-48213")
    whole_suite, whole_sources = _fresh()
    whole = plant(story, START, whole_suite, whole_sources)

    suite, sources = _fresh()
    planter(story, "world")(suite, sources, START)
    since = START.replace(year=2020)
    for source in sources.all():
        assert await source.fetch_events(since) == [], source.connector_id
    assert suite.defender_endpoint.alerts, "the Defender alert that opens the case is there"
    planter(story, "signals")(suite, sources, START)
    for source in sources.all():
        got = [e.id for e in await source.fetch_events(since)]
        want = [e.id for e in await whole_sources.get(source.connector_id).fetch_events(since)]
        assert got == want, source.connector_id
    assert {source for source, _ in whole.source_items} == {
        "defender-office",
        "entra-id-protection",
    }


def test_planter_names() -> None:
    assert planter_name("sec-inc-48240") == "sec-inc-48240"
    assert planter_name("sec-inc-48240", "world") == "sec-inc-48240.world"
    assert planter_name("sec-inc-48240", "signals") == "sec-inc-48240.signals"


def test_the_seed_and_the_catalog_agree_on_the_live_start() -> None:
    assert seed_live.LIVE_START == LIVE_START
    seeded = {t.id for t in seed_live.HISTORY}
    for story in load_stories():
        assert (story.ticket_id in seeded) == (story.ticket.number < LIVE_START), story.id
