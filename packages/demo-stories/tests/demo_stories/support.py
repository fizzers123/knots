"""Helpers of the story tests: a fresh world per story, normalising, in-memory enrichment."""

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from vibesoar_connector_sdk import ConnectorEvent, ConnectorRegistry, ConnectorRunner
from vibesoar_connector_sdk.runner import fetch_context_section
from vibesoar_connectors_mock import MockSuite, build_suite
from vibesoar_connectors_mock.sources import SourceSuite, build_sources
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.context import ContextSection
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus, EntityKind
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_demo_stories import PlantReport, Story, checks, get_story, plant
from vibesoar_worker.detection.models import Alert
from vibesoar_worker.detection.normalize import normalize_defender
from vibesoar_worker.detection.signals import CorrelationInput, to_alert
from vibesoar_worker.detection.store import description
from vibesoar_worker.enrichment.pipeline import combine
from vibesoar_worker.enrichment.sections import SECTIONS, Item, Part, SectionSpec
from vibesoar_worker.enrichment.store import text_candidates
from vibesoar_worker.enrichment.subjects import Subjects, normalise
from vibesoar_worker.signals.normalisers import BUILTIN, Normaliser, Status
from vibesoar_worker.signals.runtime import LABELS

START = datetime(2026, 10, 30, 6, 0, tzinfo=UTC)
NOW = START + timedelta(days=1)
EPOCH = START - timedelta(days=30)
"""The suites' clock: after every planted item, so every item is published."""

Record = dict[str, JsonValue]
BUILTIN_NORMALISERS: dict[str, Normaliser] = {n.source_id: n for n in BUILTIN}
"""The Python normalisers, never the registry: importing ``vibesoar_worker.flows`` swaps
in the flow normalisers, which read the flow store (a database)."""


def chain(story: Story) -> list[Story]:
    """The story and everything it requires, in planting order."""
    ordered: list[Story] = []
    for required in story.requires:
        for item in chain(get_story(required)):
            if item not in ordered:
                ordered.append(item)
    ordered.append(story)
    return ordered


class Planted:
    """One story planted into a fresh world (with what it requires, a day earlier)."""

    def __init__(self, story: Story, now: Callable[[], datetime] = lambda: NOW) -> None:
        self.story = story
        self.suite: MockSuite = build_suite(now=now)
        self.sources: SourceSuite = build_sources(now=now, generate=False)
        for required in chain(story)[:-1]:
            plant(required, START - timedelta(days=1), self.suite, self.sources)
        self.report: PlantReport = plant(story, START, self.suite, self.sources)

    async def item(self, key: str) -> tuple[str, ConnectorEvent]:
        """(source id, transport event) of a source event of the story."""
        suffix = f"-story-{self.story.id}-{key}"
        for source_id, item_id in self.report.source_items:
            if item_id.endswith(suffix):
                events = await self.sources.get(source_id).fetch_events(EPOCH)
                return source_id, next(e for e in events if e.id == item_id)
        msg = f"{self.story.id}: no source item {key}"
        raise KeyError(msg)

    async def record(self, key: str) -> Record:
        source_id, event = await self.item(key)
        [outcome] = BUILTIN_NORMALISERS[source_id].normalise([event])
        assert outcome.status is Status.EMITTED, (self.story.id, key, outcome.reason)
        assert outcome.record is not None
        return outcome.record

    async def registry(self) -> ConnectorRegistry:
        registry = ConnectorRegistry()
        await self.suite.register(registry)
        return registry


async def alert_of(planted: Planted) -> Alert | None:
    """The alert that opens the story's work item (signal intake or VS-020), if any."""
    story = planted.story
    if story.creation.by == "signal":
        assert story.creation.signal is not None
        source_id = (await planted.item(story.creation.signal))[0]
        record = await planted.record(story.creation.signal)
        refs = record["entityRefs"]
        assert isinstance(refs, list)
        signal = CorrelationInput(
            id="test",
            source_id=source_id,
            external_id=str(record["externalId"]),
            kind=SignalKind(str(record["kind"])),
            severity=SignalSeverity(str(record["severity"])),
            title=str(record["title"]),
            observed_at=START,
            entity_refs=tuple(str(r) for r in refs),
            classification=story.ticket.classification,
            category=str(record["category"]) if record.get("category") else None,
        )
        return to_alert(signal, signal.entity_refs)
    if story.creation.by == "detection":
        mock = planted.suite.defender_endpoint
        for event in await mock.fetch_events(EPOCH):
            if event.kind == "alert":
                return normalize_defender(event, mock.connector_id)
    return None


async def subjects_of(planted: Planted) -> list[str]:
    """What enrichment looks up for the story's work item: the alert's entities and the
    identifiers in the title and description (as detection writes them), or, for a work
    item an operator opens, those of the create step. Host names and mail addresses count
    when the world knows them (the inventory sync and the directory)."""
    story = planted.story
    alert = await alert_of(planted)
    given: list[str] = []
    texts: list[str] = []
    if alert is not None:
        given = list(alert.entity_ids)
        texts = [alert.title, description(alert, LABELS.get(alert.via, alert.via))]
    else:
        create = next(s for s in story.steps if s.action in ("create", "convert"))
        if create.entity_ref is not None:
            given.append(create.entity_ref)
        texts = [create.title or "", create.description_md or ""]
    explicit, aliases = text_candidates(*texts)
    hosts = {f"device:{str(h['name']).lower()}" for h in planted.suite.servicenow_cmdb.hosts}
    users = {
        f"user:{login}@privatbank.example": f"user:{login}"
        for login in planted.suite.active_directory.users
    }
    found: dict[str, None] = {}
    for entity_id in [*given, *explicit]:
        canonical = normalise(entity_id)
        if canonical is not None:
            found[canonical] = None
    for alias in aliases:
        resolved = alias if alias in hosts else users.get(alias)
        if resolved is not None:
            found[resolved] = None
    return list(found)


ORDER: tuple[ContextSectionKind, ...] = (
    ContextSectionKind.ENDPOINT,
    ContextSectionKind.EMAIL,
    ContextSectionKind.SANDBOX,
    ContextSectionKind.NETWORK,
    ContextSectionKind.IDENTITY_RISK,
    ContextSectionKind.VULNERABILITIES,
    ContextSectionKind.ACCESS,
)
"""The pipeline's dependencies, sequentially: the endpoint section first (its discoveries
feed the others), the sandbox after the email section (attachment hashes)."""


async def enrich(registry: ConnectorRegistry, subject_ids: list[str]) -> dict[str, ContextSection]:
    """The worker's section specs run against the in-process suite, without a database."""
    subjects = Subjects(subject_ids)
    specs: dict[ContextSectionKind, SectionSpec] = {spec.kind: spec for spec in SECTIONS}
    found: dict[str, ContextSection] = {}
    for kind in ORDER:
        spec = specs[kind]
        if not subjects.ids(spec.needs):
            found[kind.value] = ContextSection(
                kind=kind, status=ContextStatus.UNAVAILABLE, message=spec.nothing_message
            )
            continue
        parts = [await _part(registry, kind, part, subjects) for part in spec.parts]
        found[kind.value] = combine(kind, parts)
    return found


async def _part(
    registry: ConnectorRegistry, kind: ContextSectionKind, part: Part, subjects: Subjects
) -> ContextSection:
    async def fetch(runner: ConnectorRunner) -> Item:
        async with asyncio.timeout(10):
            return await part.fetch(runner, subjects)

    return await fetch_context_section(kind, registry.runner(part.connector_id), fetch)


def has_data(section: ContextSection) -> bool:
    """Whether a section shows something for the analyst (not only "not found")."""
    return checks.has_data(section.kind, section.data)


def kind_of(entity_id: str) -> EntityKind:
    return EntityKind(entity_id.split(":", 1)[0])
