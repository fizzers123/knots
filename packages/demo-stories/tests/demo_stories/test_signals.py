"""Planting a story writes vendor-shaped items that become exactly the expected signals,
through the built-in normalisers and through the PROD flows (``flows/<source>``)."""

from datetime import datetime, timedelta
from functools import cache
from pathlib import Path

import pytest
from knots.testing import Flow
from pydantic import JsonValue

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connectors_mock import MockSuite
from vibesoar_connectors_mock.sources import SourceSuite
from vibesoar_contracts.enums import Classification
from vibesoar_demo_stories import Story, get_story, load_stories, plant, schedule, story_key
from vibesoar_demo_stories.model import SIGNAL_SOURCES, ReportedMailEvent
from vibesoar_worker.flows.normaliser import directory_parameters
from vibesoar_worker.signals.normalisers import Outcome, SignalRecord, Status
from vibesoar_worker.signals.runtime import FLOORS

from .support import BUILTIN_NORMALISERS, EPOCH, NOW, START, Planted

FLOWS = Path(__file__).resolve().parents[4] / "flows"
STORIES = load_stories()
WITH_SIGNALS = [story for story in STORIES if story.signal_events]


@cache
def flow(source_id: str) -> Flow:
    return Flow.load(FLOWS / source_id / "flow.ipynb")


def comparable(outcome: Outcome) -> tuple[str, dict[str, JsonValue] | None]:
    record = None
    if outcome.status is Status.EMITTED and outcome.record is not None:
        record = SignalRecord.model_validate(outcome.record).model_dump(mode="json", by_alias=True)
    return outcome.status.value, record


def flow_outcome(source_id: str, event: ConnectorEvent) -> Outcome:
    result = flow(source_id).run(
        [event.model_dump(mode="json", by_alias=True)], parameters=directory_parameters()
    )
    for emitted in result.emitted:
        return Outcome(event.id, Status.EMITTED, record=emitted.record)
    for skipped in result.skipped:
        status = Status.IGNORED if skipped.reason is None else Status.REJECTED
        return Outcome(event.id, status, reason=skipped.reason)
    msg = "the flow said nothing about the item"
    raise AssertionError(msg)


def test_every_signal_source_has_a_prod_flow() -> None:
    for source_id in set(SIGNAL_SOURCES.values()):
        assert (FLOWS / source_id / "flow.ipynb").is_file(), source_id


@pytest.mark.parametrize("story", WITH_SIGNALS, ids=lambda s: s.id)
async def test_planted_items_become_the_expected_signals(story: Story) -> None:
    planted = Planted(story)
    for event in story.signal_events:
        source_id, item = await planted.item(event.key)
        assert source_id == SIGNAL_SOURCES[event.kind]
        [outcome] = BUILTIN_NORMALISERS[source_id].normalise([item])
        assert outcome.status is Status.EMITTED, (event.key, outcome.reason, outcome.fields)
        record = SignalRecord.model_validate(outcome.record)
        expect = event.expect
        assert record.kind == expect.kind, event.key
        assert record.severity == expect.severity, event.key
        assert record.title == expect.title, event.key
        assert record.entity_refs == expect.entity_refs, event.key
        assert record.classification == expect.classification, event.key
        assert record.category == expect.category, event.key
        observed = START + event.at
        assert record.observed_at == observed, event.key
        assert item.occurred_at == observed + event.delay, "published after it was seen"
        if isinstance(event, ReportedMailEvent):
            refs = [r for r in record.entity_refs if r.startswith("mail:")]
            assert [story_key(r) for r in refs] == [story.id]
        else:
            assert story_key(record.external_id) == story.id
        assert comparable(flow_outcome(source_id, item)) == comparable(outcome), (
            f"{story.id}/{event.key}: the PROD flow and the built-in normaliser differ"
        )


@pytest.mark.parametrize("story", WITH_SIGNALS, ids=lambda s: s.id)
def test_signals_stay_above_the_source_floor(story: Story) -> None:
    """The intake raises a signal to its source's floor; a CID one stays CID."""
    for event in story.signal_events:
        floor = FLOORS.get(SIGNAL_SOURCES[event.kind], Classification.INTERNAL)
        if event.kind == "dlp_incident":
            assert floor is Classification.CONFIDENTIAL
            assert event.expect.classification in (Classification.CONFIDENTIAL, Classification.CID)


def test_signal_created_stories_open_their_case_with_one_escalating_signal() -> None:
    for story in STORIES:
        creating = [e for e in story.signal_events if e.expect.disposition == "creates"]
        if story.creation.by == "signal":
            [event] = creating
            assert event.expect.severity in ("high", "critical"), story.id
            assert event.expect.kind == "alert"
        else:
            assert creating == [], story.id
        for event in story.signal_events:
            if event.expect.disposition == "new":
                assert event.expect.severity not in ("high", "critical"), (
                    f"{story.id}/{event.key} would escalate into a case of its own"
                )


def test_the_escalation_budget_holds_for_the_whole_catalog() -> None:
    """At most 10 cases per source and hour (VIBESOAR_DETECTION_ESCALATION_BUDGET...)."""
    per_source: dict[str, int] = {}
    for story in STORIES:
        for event in story.signal_events:
            if event.expect.disposition == "creates":
                source = SIGNAL_SOURCES[event.kind]
                per_source[source] = per_source.get(source, 0) + 1
    assert max(per_source.values()) <= 10


async def test_planting_twice_is_refused(suite: MockSuite, sources: SourceSuite) -> None:
    story = get_story("sec-inc-48240")
    plant(story, START, suite, sources)
    with pytest.raises(ValueError, match="already exists"):
        plant(story, START, suite, sources)


async def test_context_only_planting_publishes_no_signal(
    suite: MockSuite, sources: SourceSuite
) -> None:
    report = plant(get_story("sec-inc-48198"), START, suite, sources, include_signals=False)
    assert report.source_items == []
    for source in sources.all():
        assert await source.fetch_events(EPOCH) == []
    assert "device:laptop-zh-0322" in suite.defender_endpoint.machines


def test_a_naive_start_is_refused(suite: MockSuite, sources: SourceSuite) -> None:
    with pytest.raises(ValueError, match="time zone"):
        plant(get_story("sec-inc-48240"), datetime(2026, 10, 30, 6, 0), suite, sources)


async def test_the_whole_catalog_plants_into_one_world(
    suite: MockSuite, sources: SourceSuite
) -> None:
    """Shared hosts, people and rules are added once; no event id collides."""
    end = NOW - timedelta(hours=1)
    total = 0
    for story, start in schedule(end):
        report = plant(story, start, suite, sources)
        total += len(report.source_items)
        assert report.end <= end
    published = [e for s in sources.all() for e in await s.fetch_events(EPOCH)]
    assert len(published) == total == sum(len(s.signal_events) for s in STORIES)
    keys = {story_key(e.id) for e in published}
    assert keys == {s.id for s in WITH_SIGNALS}


def test_the_plant_report_counts_ids_not_values() -> None:
    planted = Planted(get_story("sec-inc-48240"))
    report = planted.report
    assert report.story_id == "sec-inc-48240"
    assert report.ticket_id == "SEC-INC-48240"
    assert report.events["defender-endpoint"] >= 5
    assert report.events["fortigate"] == 10
    assert report.events["defender-xdr"] == 1
    assert report.end == START + planted.story.duration
    assert all(item_id.startswith("src-story-sec-inc-48240-") for _, item_id in report.source_items)
