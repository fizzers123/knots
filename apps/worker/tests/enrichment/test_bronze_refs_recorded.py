"""NB-024 (part 4): the sealed items a requests notebook's answer cited reach the context
section (``ContextSection.bronzeRefs``, ND8). Here Defender for Endpoint answers as a
``NotebookConnector`` would, noting the ids its notebook cited
(``vibesoar_worker.connectors.notebooks.note_refs``); the section keeps them once each, in
the order cited, at most 64. A section that is not OK keeps none, and a connector that does
not note refs (a declarative or code connector) leaves the section as it was."""

import uuid
from collections.abc import Mapping
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorDescription,
    ConnectorEvent,
    ConnectorRegistry,
    ConnectorUnavailableError,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
)
from vibesoar_connectors_mock import MockConnector
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.context import MAX_BRONZE_REFS
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus
from vibesoar_db.models import ContextSection as ContextRow
from vibesoar_worker.connectors.notebooks import note_refs, recording_seal
from vibesoar_worker.enrichment import EnrichmentService

from .conftest import World

ENDPOINT = "defender-endpoint"
REFS = [str(uuid.uuid5(uuid.NAMESPACE_URL, f"nb024-part4-{n}")) for n in range(80)]


class Citing:
    """A product whose every query answer cites ``refs`` (with repeats), as a requests
    notebook's answer does; ``fail`` makes every query an outage."""

    def __init__(self, inner: MockConnector, refs: list[str], *, fail: bool = False) -> None:
        self._inner = inner
        self._refs = refs
        self._fail = fail
        self.queries = 0

    async def describe(self) -> ConnectorDescription:
        return await self._inner.describe()

    async def health(self) -> HealthReport:
        return await self._inner.health()

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        return await self._inner.fetch_events(since)

    async def fetch_inventory(self) -> list[InventoryItem]:
        return await self._inner.fetch_inventory()

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        self.queries += 1
        if self._fail:
            raise ConnectorUnavailableError(f"{ENDPOINT}: connector_unavailable (timeout)")
        note_refs(self._refs)
        a_second_answer_citing_the_same_items = self._refs[:3]
        note_refs(a_second_answer_citing_the_same_items)
        return await self._inner.query(kind, params)

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        return await self._inner.execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )


async def registry_with(world: World, endpoint: Citing | None) -> ConnectorRegistry:
    registry = ConnectorRegistry()
    for mock in world.suite.all():
        if mock.connector_id == ENDPOINT and endpoint is not None:
            await registry.register(endpoint)
        else:
            await registry.register(mock)
    return registry


async def refs_of(
    sessions: async_sessionmaker[AsyncSession], ticket_id: str
) -> dict[ContextSectionKind, tuple[ContextStatus, list[str]]]:
    async with sessions() as session:
        rows = await session.execute(
            select(ContextRow.kind, ContextRow.status, ContextRow.bronze_refs).where(
                ContextRow.ticket_id == ticket_id
            )
        )
        return {kind: (status, [str(r) for r in refs]) for kind, status, refs in rows}


async def test_the_cited_refs_reach_the_section_once_in_order_and_at_most_64(
    sessions: async_sessionmaker[AsyncSession], world: World, incident: str
) -> None:
    endpoint = Citing(world.suite.defender_endpoint, REFS)
    service = EnrichmentService(sessions, await registry_with(world, endpoint), budget_seconds=5.0)

    await service.enrich(incident, entity_ids=world.alert_entity_ids)

    found = await refs_of(sessions, incident)
    status, refs = found[ContextSectionKind.ENDPOINT]
    assert endpoint.queries > 0
    assert status is ContextStatus.OK
    assert refs == REFS[:MAX_BRONZE_REFS]
    others = {k: r for k, (_, r) in found.items() if k is not ContextSectionKind.ENDPOINT}
    assert all(r == [] for r in others.values()), "only the citing product's sections"


async def test_a_section_that_is_not_ok_keeps_no_refs(
    sessions: async_sessionmaker[AsyncSession], world: World, incident: str
) -> None:
    endpoint = Citing(world.suite.defender_endpoint, REFS[:5], fail=True)
    service = EnrichmentService(sessions, await registry_with(world, endpoint), budget_seconds=5.0)

    await service.enrich(incident, entity_ids=world.alert_entity_ids)

    status, refs = (await refs_of(sessions, incident))[ContextSectionKind.ENDPOINT]
    assert status is ContextStatus.DEGRADED
    assert refs == []


async def test_without_citing_connectors_nothing_changes(
    sessions: async_sessionmaker[AsyncSession], world: World, incident: str
) -> None:
    service = EnrichmentService(sessions, await registry_with(world, None), budget_seconds=5.0)

    await service.enrich(incident, entity_ids=world.alert_entity_ids)

    found = await refs_of(sessions, incident)
    assert found
    assert all(status is ContextStatus.OK and refs == [] for status, refs in found.values())


def test_refs_outside_a_recording_are_dropped_and_inside_kept_once() -> None:
    """With no recording open there is nothing to keep, and nothing is raised."""
    note_refs(REFS[:2])
    with recording_seal() as recording:
        note_refs([REFS[1], REFS[0], REFS[1]])
        note_refs([REFS[2], REFS[0]])
    assert recording.refs == [REFS[1], REFS[0], REFS[2]]
    with recording_seal() as later:
        pass
    assert later.refs == []
