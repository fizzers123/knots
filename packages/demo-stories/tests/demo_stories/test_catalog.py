"""The catalog: one story per open or recent case of the seed, coherent and fictional."""

from collections.abc import MutableMapping
from datetime import UTC, datetime, timedelta
from itertools import pairwise

import pytest
import yaml
from pydantic import ValidationError

from vibesoar_connectors_mock.servicenow_cmdb import OWNERS
from vibesoar_connectors_mock.sources import SourceSuite
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.enums import TicketType
from vibesoar_db.seed.demo import cases, org
from vibesoar_db.seed.demo.model import DEMO_DAY, replay
from vibesoar_db.seed.demo.tickets import TICKETS
from vibesoar_demo_stories import (
    LIVE_START,
    Planter,
    Story,
    get_story,
    live,
    load_stories,
    planting_order,
    register_all,
    schedule,
    story_key,
)
from vibesoar_demo_stories.catalog import parse_story
from vibesoar_demo_stories.coherence import (
    DEMO_PEOPLE,
    REALM_LOGINS,
    coherence_problems,
    fictional_problems,
    people_problems,
    strings,
)
from vibesoar_demo_stories.model import parse_offset

STORIES = load_stories()
USERS = {u.id: u.display_name for u in org.USERS}
GROUPS = {g.id: g.name for g in org.GROUPS}
TASKS = {TicketType.INCIDENT, TicketType.THREAT_HUNT, TicketType.PROBLEM, TicketType.VULNERABILITY}
RECENT = DEMO_DAY - timedelta(days=6)
"""Recent: the work week of the scenario (from Saturday 10-24, the lost laptop)."""


def seed_cases() -> dict[str, tuple[str, str]]:
    """Open or recent incidents, hunts, problems and vulnerabilities of today's seed:
    id -> (final state, title)."""
    found: dict[str, tuple[str, str]] = {}
    for ticket in TICKETS:
        if ticket.type not in TASKS:
            continue
        result = replay(ticket, USERS, GROUPS)
        if result.state not in ("resolved", "closed") or ticket.created_at >= RECENT:
            found[ticket.id] = (result.state, ticket.title)
    return found


def test_one_story_per_open_or_recent_case() -> None:
    cases = seed_cases()
    assert {story.ticket_id for story in STORIES} == set(cases)
    assert len(STORIES) == 26


@pytest.mark.parametrize("story", STORIES, ids=lambda s: s.id)
def test_story_matches_the_seed(story: Story) -> None:
    seed = next(t for t in TICKETS if t.id == story.ticket_id)
    result = replay(seed, USERS, GROUPS)
    assert story.ticket.title == seed.title
    assert story.ticket.priority == seed.priority
    assert story.ticket.classification == seed.classification
    assert story.ticket.team == result.group
    assert story.ticket.assignee == result.assignee
    assert story.stage == result.state
    assert story.ticket.parent_id == seed.parent
    if seed.source is not None:
        assert (story.ticket.seed_source or story.ticket.source) == seed.source
    transitions = [s.state for s in story.steps if s.action == "transition"]
    assert transitions == [state for _, state in result.states]
    assert (transitions[-1] if transitions else None) in (None, story.stage)


def test_planting_order_is_the_number_order() -> None:
    numbers = [story.ticket.number for story in STORIES]
    assert numbers == sorted(numbers)
    assert planting_order()[:4] == [
        "sec-vul-45518",
        "sec-inc-48180",
        "sec-inc-48198",
        "sec-inc-48213",
    ]
    assert [s.id for s in STORIES if not live(s)] == planting_order()[:3]
    assert get_story("sec-inc-48213").ticket.number == LIVE_START


def test_the_history_stories_plant_every_entity_their_seeded_incidents_name() -> None:
    """FT-094: the seed links SEC-INC-48198 and SEC-INC-48180 to entities it does not write
    (``cases.STORY_ENTITY_REFS``); each is a person or a host of a story below the live start,
    which the reset plants and the worker resolves into the graph."""
    planted = {
        ref
        for story in STORIES
        if not live(story)
        for ref in (
            *(f"user:{person.login}" for person in story.people),
            *(host.device for host in story.hosts),
        )
    }
    assert planted >= cases.STORY_ENTITY_REFS


def test_requirements_come_first() -> None:
    order = planting_order()
    for story in STORIES:
        for required in story.requires:
            assert order.index(required) < order.index(story.id)


def test_unknown_story() -> None:
    with pytest.raises(KeyError):
        get_story("sec-inc-99999")


def test_story_key_of_external_ids() -> None:
    assert story_key("da-story-sec-inc-48240-xdr-beacon") == "sec-inc-48240"
    assert story_key("<story-sec-inc-48219-report@invoices-portal.example>") == "sec-inc-48219"
    assert story_key("da638662145103912345_1827364591") is None


def test_register_all_with_a_mapping_and_a_registry() -> None:
    mapping: MutableMapping[str, Planter] = {}
    assert register_all(mapping) == planting_order()
    assert set(mapping) == set(planting_order())

    class Registry:
        def __init__(self) -> None:
            self.seen: list[str] = []

        def register(self, story_id: str, planter: Planter) -> None:
            assert callable(planter)
            self.seen.append(story_id)

    registry = Registry()
    register_all(registry, STORIES[:2])
    assert registry.seen == planting_order()[:2]


def test_a_registered_planter_plants(suite: MockSuite, sources: SourceSuite) -> None:
    mapping: dict[str, Planter] = {}
    register_all(mapping)
    mapping["sec-inc-48240"](suite, sources, datetime(2026, 10, 30, 6, 0, tzinfo=UTC))
    assert "device:pay-zh-t-app01" in suite.defender_endpoint.machines


def test_schedule_keeps_stories_apart_within_a_day() -> None:
    end = datetime(2026, 10, 31, 12, 0, tzinfo=UTC)
    planned = schedule(end)
    assert [story.id for story, _ in planned] == planting_order()
    last_story, last_start = planned[-1]
    assert last_start + last_story.duration == end
    for (before, start_a), (after, start_b) in pairwise(planned):
        assert start_a + before.duration + timedelta(minutes=30) < start_b + after.signals_from
    first_story, first_start = planned[0]
    assert end - (first_start + first_story.signals_from) < timedelta(hours=24), (
        "the intake reads at most 24 hours back on its first poll"
    )


def test_the_catalog_is_coherent() -> None:
    assert coherence_problems(STORIES) == []


@pytest.mark.parametrize("story", STORIES, ids=lambda s: s.id)
def test_every_value_is_fictional(story: Story) -> None:
    assert fictional_problems(list(strings(story.model_dump(mode="json"))), story.id) == []
    assert people_problems(story) == []


@pytest.mark.parametrize(
    "bad",
    [
        ("ip", "8.8.8.8"),
        ("x", "a@example.com"),
        ("x", "https://evil.com/x"),
        ("sender", "cfo.no-such-bank.ch"),
        ("mac", "3C:22:FB:01:02:03"),
        ("x", "see www.example.org"),
    ],
)
def test_the_fictional_checker_rejects_real_data(bad: tuple[str, str]) -> None:
    assert fictional_problems([bad], "test") != []


def test_the_people_checker_rejects_strangers() -> None:
    story = get_story("sec-inc-48180")
    data = story.model_dump(mode="json", by_alias=True)
    data["people"][0]["login"] = "u20001"
    assert people_problems(Story.model_validate(data))
    data["people"][0]["login"] = "u10318"
    data["people"][0]["displayName"] = "Hans Muster"
    assert people_problems(Story.model_validate(data))


def test_the_cast_is_the_seeds() -> None:
    seed = {u.id: u.display_name for u in org.USERS if u.id != "vibesoar"}
    assert {k: v for k, v in DEMO_PEOPLE.items() if k not in OWNERS} == {
        k: v for k, v in seed.items() if k not in OWNERS
    }
    assert all(OWNERS[k] == seed[k] for k in OWNERS)
    assert {u.id for u in org.REALM_USERS} == REALM_LOGINS


def test_every_operator_acts_in_the_teams_of_the_story() -> None:
    for story in STORIES:
        assert "vibesoar" not in story.operators
        for login in story.operators:
            assert login in DEMO_PEOPLE


def test_yaml_files_round_trip() -> None:
    for story in STORIES:
        again = parse_story(yaml.safe_dump(story.model_dump(mode="json", by_alias=True)))
        assert again.id == story.id


@pytest.mark.parametrize(
    ("text", "seconds"),
    [("6m10s", 370), ("-7d", -7 * 86400), ("1h5m", 3900), ("0m", 0), (90, 90)],
)
def test_offsets(text: str | int, seconds: int) -> None:
    value = parse_offset(text)
    assert isinstance(value, timedelta)
    assert value.total_seconds() == seconds


@pytest.mark.parametrize("text", ["", "5", "10x", "1m1h"])
def test_bad_offsets(text: str) -> None:
    with pytest.raises(ValueError, match="duration"):
        parse_offset(text)


def test_the_model_refuses_inconsistent_stories() -> None:
    data = get_story("sec-inc-48240").model_dump(mode="json", by_alias=True)
    wrong_stage = {**data, "stage": "contained_somewhere"}
    with pytest.raises(ValidationError, match="stage"):
        Story.model_validate(wrong_stage)
    wrong_id = {**data, "id": "sec-inc-48241"}
    with pytest.raises(ValidationError, match="lower-case ticket id"):
        Story.model_validate(wrong_id)
    no_creator = {**data, "creation": {**data["creation"], "signal": "faz-cnc"}}
    with pytest.raises(ValidationError, match="creation signal"):
        Story.model_validate(no_creator)
    step = {"action": "transition", "actor": "pfrei"}
    with pytest.raises(ValidationError, match="needs state"):
        Story.model_validate({**data, "steps": [step]})


def test_a_finding_is_never_first_found_after_its_hosts_last_scan() -> None:
    """Silver refuses a finding whose lastFound (the host's last scan) is before its
    firstFound, so the vulnerabilities section on Gold would lack it (NB-092)."""
    from vibesoar_demo_stories.model import TenableSpec

    finding = {
        "pluginId": 241877,
        "pluginName": "Synthetic finding",
        "entityId": "vulnerability:cve-2026-27481",
        "severity": "critical",
        "firstFound": "2026-10-28T03:00:00Z",
    }
    host = {"operatingSystem": "Linux", "acr": 5, "aes": 500, "findings": [finding]}
    TenableSpec.model_validate({**host, "lastScan": "2026-10-28T03:00:00Z"})
    with pytest.raises(ValidationError, match="first found after the host's last scan"):
        TenableSpec.model_validate({**host, "lastScan": "2026-10-26T01:30:00Z"})
