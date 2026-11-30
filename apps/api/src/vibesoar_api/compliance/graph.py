"""Collect the facts of one ticket for the compliance functions.

The ticket's entity graph starts at the entities the ticket references (activity
``entityRef``, action run targets, entity ids in context section data) and follows edges
in both directions for ``GRAPH_DEPTH`` hops. Like the entity API, it never shows or
traverses an entity the caller may not see (``VisibilityRule``). The caller must already
be allowed to read the ticket.
"""

import logging
import re
from collections.abc import Iterable

from pydantic import JsonValue, TypeAdapter, ValidationError
from sqlalchemy import ColumnElement, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.compliance.privacy import breach_records
from vibesoar_api.entities.service import normalize_ref
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_compliance import MeasureFact, TicketFacts
from vibesoar_contracts.entities import Edge, Entity
from vibesoar_contracts.enums import EntityKind, TicketType
from vibesoar_db.models import ActionRun as ActionRunRow
from vibesoar_db.models import ActivityEntry as ActivityRow
from vibesoar_db.models import ContextSection as ContextRow
from vibesoar_db.models import Edge as EdgeRow
from vibesoar_db.models import Entity as EntityRow
from vibesoar_db.models import EntityAlias as AliasRow

log = logging.getLogger(__name__)

GRAPH_DEPTH = 2
MAX_SEEDS = 200
MAX_NODES = 300
_KINDS = "|".join(k.value for k in EntityKind)
_JSON_OBJECT: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])
_ENTITY_REF = re.compile(rf"^({_KINDS}):[^\s/]{{1,250}}$", re.IGNORECASE)


def _refs_in(value: JsonValue, found: list[str]) -> None:
    if isinstance(value, str):
        if _ENTITY_REF.match(value):
            found.append(value)
    elif isinstance(value, list):
        for item in value:
            _refs_in(item, found)
    elif isinstance(value, dict):
        for item in value.values():
            _refs_in(item, found)


async def _seeds(session: AsyncSession, ticket_id: str, context: Iterable[JsonValue]) -> set[str]:
    refs: list[str] = []
    refs += [
        r
        for r in await session.scalars(
            select(ActivityRow.entity_ref).where(
                ActivityRow.ticket_id == ticket_id, ActivityRow.entity_ref.is_not(None)
            )
        )
        if r is not None
    ]
    for targets in await session.scalars(
        select(ActionRunRow.targets).where(ActionRunRow.ticket_id == ticket_id)
    ):
        refs += list(targets)
    for data in context:
        _refs_in(data, refs)
    keys = list(dict.fromkeys(normalize_ref(r) for r in refs if _ENTITY_REF.match(r)))[:MAX_SEEDS]
    if not keys:
        return set()
    by_alias = await session.scalars(select(AliasRow.entity_id).where(AliasRow.alias.in_(keys)))
    by_id = await session.scalars(select(EntityRow.id).where(EntityRow.id.in_(keys)))
    return set(by_alias) | set(by_id)


def _attribute_refs(rows: Iterable[EntityRow]) -> set[str]:
    """Entities named in attributes: ids such as ``zoneId``, and a mail's sender domain
    and IP. They join the graph without further traversal."""
    refs: list[str] = []
    for row in rows:
        _refs_in(_JSON_OBJECT.validate_python(row.attributes), refs)
        if row.kind is EntityKind.MAIL:
            sender = row.attributes.get("senderFromAddress")
            if isinstance(sender, str) and "@" in sender:
                refs.append(f"domain:{sender.rpartition('@')[2]}")
            sender_ip = row.attributes.get("senderIPv4")
            if isinstance(sender_ip, str):
                refs.append(f"ip:{sender_ip}")
    return {normalize_ref(r) for r in refs if _ENTITY_REF.match(r)}


def _entity(row: EntityRow) -> Entity | None:
    try:
        return Entity.model_validate(
            {
                "id": row.id,
                "kind": row.kind,
                "displayName": row.display_name,
                "attributes": row.attributes,
                "sources": row.sources,
            }
        )
    except ValidationError:
        log.warning("entity skipped in compliance graph, invalid row")
        return None


async def _graph(
    session: AsyncSession, seeds: set[str], visible: ColumnElement[bool]
) -> tuple[list[Entity], list[Edge]]:
    if not seeds:
        return [], []
    nodes: dict[str, EntityRow] = {
        row.id: row
        for row in await session.scalars(
            select(EntityRow).where(EntityRow.id.in_(seeds), visible).limit(MAX_NODES)
        )
    }
    frontier = set(nodes)
    for _ in range(GRAPH_DEPTH):
        if not frontier or len(nodes) >= MAX_NODES:
            break
        level = await session.scalars(
            select(EdgeRow).where(or_(EdgeRow.from_id.in_(frontier), EdgeRow.to_id.in_(frontier)))
        )
        candidates = {end for e in level for end in (e.from_id, e.to_id)} - nodes.keys()
        frontier = set()
        if candidates:
            stmt = (
                select(EntityRow)
                .where(EntityRow.id.in_(candidates), visible)
                .order_by(EntityRow.id)
                .limit(MAX_NODES - len(nodes))
            )
            for row in await session.scalars(stmt):
                nodes[row.id] = row
                frontier.add(row.id)
    referenced = _attribute_refs(nodes.values()) - nodes.keys()
    if referenced and len(nodes) < MAX_NODES:
        stmt = (
            select(EntityRow)
            .where(EntityRow.id.in_(referenced), visible)
            .order_by(EntityRow.id)
            .limit(MAX_NODES - len(nodes))
        )
        for row in await session.scalars(stmt):
            nodes[row.id] = row
    ids = list(nodes)
    edge_rows = await session.scalars(
        select(EdgeRow)
        .where(EdgeRow.from_id.in_(ids), EdgeRow.to_id.in_(ids))
        .order_by(EdgeRow.from_id, EdgeRow.to_id, EdgeRow.kind)
    )
    entities = [e for row in sorted(nodes.values(), key=lambda r: r.id) if (e := _entity(row))]
    edges = [
        Edge.model_validate(
            {"from": row.from_id, "to": row.to_id, "kind": row.kind, "sources": row.sources}
        )
        for row in edge_rows
    ]
    return entities, edges


async def ticket_facts(
    session: AsyncSession, ticket: LoadedTicket, visible: ColumnElement[bool]
) -> TicketFacts:
    model = ticket.model
    context_rows = list(
        await session.scalars(select(ContextRow).where(ContextRow.ticket_id == model.id))
    )
    context: dict[str, dict[str, JsonValue]] = {}
    for row in context_rows:
        try:
            context[row.kind.value] = _JSON_OBJECT.validate_python(row.data)
        except ValidationError:
            log.warning("context section skipped in compliance graph, invalid data")
    seeds = await _seeds(session, model.id, context.values())
    entities, edges = await _graph(session, seeds, visible)
    runs = await session.scalars(
        select(ActionRunRow)
        .where(ActionRunRow.ticket_id == model.id)
        .order_by(ActionRunRow.created_at, ActionRunRow.id)
    )
    measures = [
        MeasureFact(
            action_id=run.action_id,
            status=run.status,
            targets=[normalize_ref(t) for t in run.targets],
            finished_at=run.finished_at,
        )
        for run in runs
    ]
    return TicketFacts(
        ticket_id=model.id,
        ticket_type=model.type,
        state=model.state,
        priority=ticket.row.priority,
        classification=model.classification,
        title=model.title,
        created_at=model.created_at,
        cid_fields=list(model.cid_fields),
        discovered_at=ticket.row.discovered_at,
        entities=entities,
        edges=edges,
        context=context,
        measures=measures,
        breach=(
            await breach_records().breach_facts(session, ticket)
            if model.type is TicketType.DATA_BREACH
            else None
        ),
    )
