"""Entity graph: upsert with source attribution, identity resolution and permission-aware reads.

Identity resolution: every entity has one node. Each name a source knows for it is an
alias row ``<kind>:<value>`` (lower case) pointing to that node, so ``user:jmeier``,
``user:jmeier@corp.example`` and the Entra object id resolve to the same user. An
observation whose aliases point to two different nodes is refused with
``IdentityConflictError``: merging two identities is a decision for a person, not for
a connector.
"""

from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import NamedTuple

from sqlalchemy import ColumnElement, case, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.entities.observations import EdgeObservation, EntityObservation
from vibesoar_api.entities.visibility import CLASSIFICATION_RANK
from vibesoar_api.kernel.events import emit
from vibesoar_contracts import entities as contract
from vibesoar_contracts.approvals import Approval as ApprovalModel
from vibesoar_contracts.enums import (
    ApprovalSubjectType,
    Classification,
    SearchResultKind,
    TicketType,
)
from vibesoar_contracts.ids import ticket_type_for_id
from vibesoar_contracts.platform import SearchQuery, SearchResult, SearchResultMaskedField
from vibesoar_db.models import Approval, Edge, Entity, EntityAlias, Provenance, Ticket
from vibesoar_policy import CID_MASK

MAX_NEIGHBOURHOOD_NODES = 500
"""Upper bound for one neighbourhood answer, so a hub node cannot exhaust the API."""

_UNKNOWN_RANK = 99


class IdentityConflictError(Exception):
    """The aliases of one observation already belong to different entities."""

    def __init__(self, entity_ids: Sequence[str]) -> None:
        super().__init__(f"aliases resolve to {len(entity_ids)} different entities")
        self.entity_ids = list(entity_ids)


class UnknownEntityError(Exception):
    """An edge names an entity that is not in the graph."""

    def __init__(self, ref: str) -> None:
        super().__init__(f"unknown entity {ref}")
        self.ref = ref


@dataclass(frozen=True)
class EntityUpsertResult:
    entity_id: str
    created: bool
    changed: bool


@dataclass(frozen=True)
class EdgeUpsertResult:
    from_id: str
    to_id: str
    created: bool
    changed: bool


def normalize_ref(ref: str) -> str:
    """``Device:LAPTOP-ZH-0412`` -> ``device:laptop-zh-0412``."""
    kind, _, key = ref.strip().partition(":")
    return f"{kind.lower()}:{key.strip().lower()}"


def alias_key(kind: str, value: str) -> str:
    """The alias row for ``value`` within ``kind``. A value that already has the prefix keeps it."""
    value = value.strip().lower()
    prefix = f"{kind}:"
    return value if value.startswith(prefix) else prefix + value


async def resolve_entity_id(session: AsyncSession, ref: str) -> str | None:
    """The canonical id of the entity that ``ref`` (an id or an alias, any case) names."""
    key = normalize_ref(ref)
    via_alias = await session.scalar(select(EntityAlias.entity_id).where(EntityAlias.alias == key))
    if via_alias is not None:
        return via_alias
    return await session.scalar(select(Entity.id).where(Entity.id == key))


async def _matching_entities(session: AsyncSession, keys: Iterable[str]) -> set[str]:
    keys = list(keys)
    by_alias = await session.scalars(
        select(EntityAlias.entity_id).where(EntityAlias.alias.in_(keys))
    )
    by_id = await session.scalars(select(Entity.id).where(Entity.id.in_(keys)))
    return set(by_alias) | set(by_id)


def _rank(value: object) -> int:
    try:
        return CLASSIFICATION_RANK[Classification(str(value))]
    except ValueError:
        return _UNKNOWN_RANK


def _merge_attributes(old: dict[str, object], new: dict[str, object]) -> dict[str, object]:
    """Newer values win, except that a classification never goes down."""
    merged = {**old, **new}
    if "classification" in old and "classification" in new:
        merged["classification"] = max(old["classification"], new["classification"], key=_rank)
    return merged


async def upsert_entity(
    session: AsyncSession, observation: EntityObservation, *, actor_id: str | None = None
) -> EntityUpsertResult:
    """Create or merge an entity, record its aliases and the source that reported it.

    Emits ``entity.upserted`` to the outbox when anything changed. The event carries no
    attribute values, which may be sensitive. An entity deleted between the insert and the
    lock is unknown; an alias a concurrent upsert claimed first is an identity conflict.
    """
    kind = observation.kind
    canonical = normalize_ref(observation.id)
    keys = {canonical} | {alias_key(kind.value, a) for a in observation.aliases}

    matches = await _matching_entities(session, keys)
    if len(matches) > 1:
        raise IdentityConflictError(sorted(matches))
    target = next(iter(matches), canonical)

    attributes: dict[str, object] = dict(observation.attributes)
    inserted = await session.scalar(
        pg_insert(Entity)
        .values(
            id=target,
            kind=kind,
            display_name=observation.display_name,
            attributes=attributes,
            sources=[observation.source],
        )
        .on_conflict_do_nothing(index_elements=[Entity.id])
        .returning(Entity.id)
    )
    created = inserted is not None
    changed = created
    if not created:
        row = await session.scalar(
            select(Entity)
            .where(Entity.id == target)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if row is None:
            raise UnknownEntityError(target)
        merged = _merge_attributes(row.attributes, attributes)
        sources = (
            row.sources
            if observation.source in row.sources
            else [
                *row.sources,
                observation.source,
            ]
        )
        if (
            merged != row.attributes
            or sources != row.sources
            or row.display_name != observation.display_name
        ):
            row.attributes = merged
            row.sources = sources
            row.display_name = observation.display_name
            row.updated_at = datetime.now(UTC)
            changed = True

    added = await session.scalars(
        pg_insert(EntityAlias)
        .values([{"alias": k, "entity_id": target, "source": observation.source} for k in keys])
        .on_conflict_do_nothing(index_elements=[EntityAlias.alias])
        .returning(EntityAlias.alias)
    )
    aliases_added = len(list(added))
    taken = await session.scalars(
        select(EntityAlias.entity_id).where(
            EntityAlias.alias.in_(keys), EntityAlias.entity_id != target
        )
    )
    claimed_concurrently = set(taken)
    if claimed_concurrently:
        raise IdentityConflictError(sorted({target, *claimed_concurrently}))

    changed = changed or aliases_added > 0
    if changed:
        await session.flush()
        emit(
            session,
            event_type="entity.upserted",
            aggregate_type="entity",
            aggregate_id=target,
            actor_id=actor_id,
            payload={
                "source": observation.source,
                "created": created,
                "aliasesAdded": aliases_added,
            },
        )
    return EntityUpsertResult(entity_id=target, created=created, changed=changed)


async def upsert_edge(
    session: AsyncSession, observation: EdgeObservation, *, actor_id: str | None = None
) -> EdgeUpsertResult:
    """Create an edge between two known entities or add the source to an existing one."""
    from_id = await resolve_entity_id(session, observation.from_)
    if from_id is None:
        raise UnknownEntityError(observation.from_)
    to_id = await resolve_entity_id(session, observation.to)
    if to_id is None:
        raise UnknownEntityError(observation.to)
    if from_id == to_id:
        msg = "an edge must link two different entities"
        raise ValueError(msg)

    inserted = await session.scalar(
        pg_insert(Edge)
        .values(from_id=from_id, to_id=to_id, kind=observation.kind, sources=[observation.source])
        .on_conflict_do_nothing(index_elements=[Edge.from_id, Edge.to_id, Edge.kind])
        .returning(Edge.id)
    )
    created = inserted is not None
    changed = created
    if not created:
        row = await session.scalar(
            select(Edge)
            .where(Edge.from_id == from_id, Edge.to_id == to_id, Edge.kind == observation.kind)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if row is None:
            raise UnknownEntityError(from_id)
        if observation.source not in row.sources:
            row.sources = [*row.sources, observation.source]
            changed = True

    if changed:
        await session.flush()
        emit(
            session,
            event_type="entity.edge_upserted",
            aggregate_type="entity",
            aggregate_id=from_id,
            actor_id=actor_id,
            payload={
                "to": to_id,
                "kind": observation.kind.value,
                "source": observation.source,
                "created": created,
            },
        )
    return EdgeUpsertResult(from_id=from_id, to_id=to_id, created=created, changed=changed)


def _entity_model(row: Entity) -> contract.Entity:
    return contract.Entity.model_validate(
        {
            "id": row.id,
            "kind": row.kind,
            "displayName": row.display_name,
            "attributes": row.attributes,
            "sources": row.sources,
        }
    )


def _edge_model(row: Edge) -> contract.Edge:
    return contract.Edge.model_validate(
        {"from": row.from_id, "to": row.to_id, "kind": row.kind, "sources": row.sources}
    )


async def _visible_entity(
    session: AsyncSession, ref: str, visible: ColumnElement[bool]
) -> Entity | None:
    entity_id = await resolve_entity_id(session, ref)
    if entity_id is None:
        return None
    return await session.scalar(select(Entity).where(Entity.id == entity_id, visible))


async def get_entity(
    session: AsyncSession, ref: str, visible: ColumnElement[bool]
) -> contract.Entity | None:
    """The entity ``ref`` names, or ``None`` if it is unknown or hidden from the caller."""
    row = await _visible_entity(session, ref, visible)
    return None if row is None else _entity_model(row)


async def get_neighbourhood(
    session: AsyncSession,
    ref: str,
    query: contract.NeighbourhoodQuery,
    visible: ColumnElement[bool],
) -> contract.Neighbourhood | None:
    """Entities linked to ``ref`` within ``query.depth`` hops, in either direction.

    ``query.kinds`` restricts every node except the root, and traversal only continues
    through nodes that pass both the kind filter and ``visible``, so a hidden node never
    reveals what lies behind it.
    """
    root = await _visible_entity(session, ref, visible)
    if root is None:
        return None
    nodes: dict[str, Entity] = {root.id: root}
    edges: dict[int, Edge] = {}
    frontier = {root.id}
    for _ in range(query.depth):
        if not frontier or len(nodes) >= MAX_NEIGHBOURHOOD_NODES:
            break
        found = await session.scalars(
            select(Edge).where(or_(Edge.from_id.in_(frontier), Edge.to_id.in_(frontier)))
        )
        level = list(found)
        candidates = {end for e in level for end in (e.from_id, e.to_id)} - nodes.keys()
        frontier = set()
        if candidates:
            stmt = select(Entity).where(Entity.id.in_(candidates), visible)
            if query.kinds:
                stmt = stmt.where(Entity.kind.in_(query.kinds))
            stmt = stmt.order_by(Entity.id).limit(MAX_NEIGHBOURHOOD_NODES - len(nodes))
            for entity in await session.scalars(stmt):
                nodes[entity.id] = entity
                frontier.add(entity.id)
        for edge in level:
            if edge.from_id in nodes and edge.to_id in nodes:
                edges[edge.id] = edge

    ordered = [root, *sorted((n for n in nodes.values() if n is not root), key=lambda n: n.id)]
    return contract.Neighbourhood(
        root=root.id,
        depth=query.depth,
        entities=[_entity_model(n) for n in ordered],
        edges=[
            _edge_model(e)
            for e in sorted(edges.values(), key=lambda e: (e.from_id, e.to_id, e.kind.value))
        ],
    )


def _approval_model(row: Approval) -> ApprovalModel:
    return ApprovalModel.model_validate(
        {
            "id": str(row.id),
            "subjectType": row.subject_type,
            "subjectId": row.subject_id,
            "step": row.step,
            "requestedBy": row.requested_by,
            "approverGroupId": row.approver_group_id,
            "approverId": row.approver_id,
            "decision": row.decision,
            "note": row.note,
            "decidedAt": row.decided_at,
        }
    )


async def get_provenance(
    session: AsyncSession,
    ref: str,
    entity_visible: ColumnElement[bool],
    may_read_ticket: Callable[[str], Awaitable[bool]],
    reason_masked: Callable[[str], Awaitable[bool]],
    next_review_masked: Callable[[contract.Entity, str], Awaitable[bool]],
) -> contract.Provenance | None:
    """Request ticket, owners, reason, approvals and next review behind a rule or permission.

    ``None`` if the entity is unknown, hidden, or has no provenance record. The approvals
    are those whose subject is the request ticket; they are left out unless
    ``may_read_ticket(request_ticket_id)``: the same read decision as ``getTicket``. There
    is no path from an object of the graph to an insider case (ADR 0029 IR4, AN-023): such
    a request ticket is left out.

    ``reason_masked(request_ticket_id)``: the reason is the request's justification, so it
    keeps the marker where the request ticket masks it for the caller (NFR-07, AN-109),
    decided on the stored request ticket, an insider case included. An empty reason and the
    reason of an orphaned object are left as they are.

    ``next_review_masked(entity, request_ticket_id)``: the next review is withheld
    (``null``) where it follows the request ticket's masked dates (a membership, AN-118),
    decided on the stored request ticket like the reason.
    """
    entity = await _visible_entity(session, ref, entity_visible)
    if entity is None:
        return None
    row = await session.scalar(select(Provenance).where(Provenance.object_id == entity.id))
    if row is None:
        return None
    approvals: list[ApprovalModel] = []
    ticket_id = row.request_ticket_id
    masked = bool(row.reason) and ticket_id is not None and await reason_masked(ticket_id)
    review_masked = (
        row.next_review_at is not None
        and ticket_id is not None
        and await next_review_masked(_entity_model(entity), ticket_id)
    )
    if ticket_id is not None and _insider_case_id(ticket_id):
        ticket_id = None
    if ticket_id is not None and await may_read_ticket(ticket_id):
        found = await session.scalars(
            select(Approval)
            .where(
                Approval.subject_type == ApprovalSubjectType.TICKET,
                Approval.subject_id == ticket_id,
            )
            .order_by(Approval.step, Approval.created_at)
        )
        approvals = [_approval_model(a) for a in found]
    return contract.Provenance(
        object_id=entity.id,
        request_ticket_id=ticket_id,
        business_owner_id=row.business_owner_id,
        technical_owner_group_id=row.technical_owner_group_id,
        reason=CID_MASK if masked else row.reason,
        approvals=approvals,
        next_review_at=None if review_masked else row.next_review_at,
        masked_fields=[
            name
            for name, withheld in (
                (contract.ProvenanceMaskedField.REASON, masked),
                (contract.ProvenanceMaskedField.NEXT_REVIEW_AT, review_masked),
            )
            if withheld
        ],
    )


def _insider_case_id(ticket_id: str) -> bool:
    try:
        return ticket_type_for_id(ticket_id) is TicketType.INSIDER_CASE
    except ValueError:
        return False


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _like_pattern(q: str) -> str:
    return f"%{_escape_like(q)}%"


class ShownTitle(NamedTuple):
    """A ticket hit's title as the caller sees it, and whether the ticket's serialization
    masked it (its ``maskedFields``, AN-083; never decided from the value)."""

    text: str
    masked: bool


TicketTitles = Callable[[str, Sequence[Ticket]], Awaitable[dict[str, ShownTitle]]]
"""Decides which candidate tickets a search shows and with which title: ``(q, rows)`` to
``{ticket id: title as the caller sees it}``. Tickets left out are not shown."""

SEARCH_CANDIDATE_FACTOR = 4
"""Ticket candidates fetched per result slot, since the read policy drops some of them."""
SEARCH_MAX_CANDIDATES = 200


async def search(
    session: AsyncSession,
    query: SearchQuery,
    entity_visible: ColumnElement[bool],
    ticket_visible: ColumnElement[bool],
    ticket_titles: TicketTitles,
) -> list[SearchResult]:
    """Tickets and entities matching ``query.q``; exact matches first.

    Visibility is part of the SQL ``WHERE``, so hidden rows never reach Python. Ticket
    rows are only candidates: ``ticket_titles`` applies the ticket read policy and masks
    titles (KN-033 KT-F1). Tickets match on id and title, entities on id, display name and
    aliases. Never an insider case, for any reader (ADR 0029 IR4, AN-023): not even a
    candidate, so a case takes no result slot either.
    """
    q = query.q.strip()
    pattern = _like_pattern(q)
    lowered = q.lower()

    ticket_exact = case((Ticket.id == q.upper(), 0), else_=1)
    candidates = await session.execute(
        select(Ticket, ticket_exact)
        .where(
            or_(Ticket.id.ilike(pattern, escape="\\"), Ticket.title.ilike(pattern, escape="\\")),
            Ticket.type != TicketType.INSIDER_CASE,
            ticket_visible,
        )
        .order_by(ticket_exact, Ticket.created_at.desc(), Ticket.id)
        .limit(min(query.limit * SEARCH_CANDIDATE_FACTOR, SEARCH_MAX_CANDIDATES))
    )
    rows = list(candidates)
    shown = await ticket_titles(q, [ticket for ticket, _ in rows])
    tickets = [(ticket, exact) for ticket, exact in rows if ticket.id in shown][: query.limit]

    alias_match = select(EntityAlias.entity_id).where(EntityAlias.alias.ilike(pattern, escape="\\"))
    alias_exact = select(EntityAlias.entity_id).where(
        EntityAlias.alias.ilike("%:" + _escape_like(lowered), escape="\\")
    )
    entity_exact = case(
        (
            or_(
                Entity.id == lowered,
                func.lower(Entity.display_name) == lowered,
                Entity.id.in_(alias_exact),
            ),
            0,
        ),
        else_=1,
    )
    entities = await session.execute(
        select(Entity, entity_exact)
        .where(
            or_(
                Entity.id.ilike(pattern, escape="\\"),
                Entity.display_name.ilike(pattern, escape="\\"),
                Entity.id.in_(alias_match),
            ),
            entity_visible,
        )
        .order_by(entity_exact, Entity.display_name, Entity.id)
        .limit(query.limit)
    )

    ranked: list[tuple[int, SearchResult]] = [
        (
            exact,
            SearchResult(
                kind=SearchResultKind.TICKET,
                id=ticket.id,
                title=shown[ticket.id].text,
                subtitle=f"{ticket.type.value} · {ticket.state}",
                masked_fields=[SearchResultMaskedField.TITLE] if shown[ticket.id].masked else [],
            ),
        )
        for ticket, exact in tickets
    ]
    ranked += [
        (
            exact,
            SearchResult(
                kind=SearchResultKind.ENTITY,
                id=entity.id,
                title=entity.display_name,
                subtitle=entity.kind.value,
            ),
        )
        for entity, exact in entities
    ]
    ranked.sort(key=lambda pair: pair[0])
    return [result for _, result in ranked[: query.limit]]
