"""HTTP routes of the entity graph: getEntity, getEntityNeighbourhood, getEntityProvenance, search.

Paths, operation ids and models come from ``vibesoar_contracts.routes``. A hidden entity
answers 404 like an unknown one, so the response never confirms that it exists.

The graph is staff data (KN-033 KT-F2): a caller without a business role (``employee``
only, ``platform_admin``) gets 404 on the entity routes and nothing from ``search``. Search
shows a ticket only when the ticket read policy shows it (KT-F1).
"""

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Request
from sqlalchemy import ColumnElement, and_
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import apply_row_security
from vibesoar_api.entities import service
from vibesoar_api.entities.masking import dates_masked, load_tickets, reason_masked
from vibesoar_api.entities.memberships import is_membership, mask_memberships
from vibesoar_api.entities.restricted import redact_entities
from vibesoar_api.entities.visibility import VisibilityRule, get_visibility_rule
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.tickets import service as tickets_service
from vibesoar_api.tickets.tagging import tagged_none
from vibesoar_contracts.entities import Entity, Neighbourhood, NeighbourhoodQuery, Provenance
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.ids import EntityId
from vibesoar_contracts.platform import SearchQuery, SearchResult
from vibesoar_contracts.routes import API_PREFIX, ROUTES
from vibesoar_contracts.tickets import TicketMaskedField
from vibesoar_db.models import Ticket
from vibesoar_policy.classification import has_business_role
from vibesoar_policy.testing import excluded_tags

_ROUTES = {r.operation_id: r for r in ROUTES}
_TAG = _ROUTES["getEntity"].tag

router = APIRouter(prefix=API_PREFIX, tags=[_TAG])

SessionDep = Annotated[AsyncSession, Depends(get_session, scope="function")]
PrincipalDep = Annotated[Principal, Depends(get_principal)]
RuleDep = Annotated[VisibilityRule, Depends(get_visibility_rule)]
EntityIdPath = Annotated[EntityId, Path(alias="entityId")]


def _not_found(what: str) -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, f"{what} not found")


def _summary(operation_id: str) -> str:
    return _ROUTES[operation_id].summary


async def _masked_records(
    session: AsyncSession, principal: Principal, request: Request, entities: Sequence[Entity]
) -> list[Entity]:
    """The firewall records among ``entities`` masked like their tickets (NFR-07, AN-109),
    and the memberships like the identity answer (AN-118), read under the caller's row level
    security, every ticket once; one read audit per ``cid`` change shown unmasked, as
    ``search`` does. An answer without either runs no statement. The firewall module is
    imported in the call: it imports this package at load."""
    from vibesoar_api.firewall import record_masking

    has_records = any(record_masking.record_kind(e) is not None for e in entities)
    has_memberships = any(is_membership(e) for e in entities)
    if not has_records and not has_memberships:
        return list(entities)
    await apply_row_security(session, principal, keep=True)
    now = datetime.now(UTC)
    result = list(entities)
    if has_records:
        masked = await record_masking.mask_records(session, principal, result, now)
        await tickets_service.audit_reads(session, principal, request, masked.unmasked_cid)
        result = masked.entities
    if has_memberships:
        result = await mask_memberships(session, principal, result, now)
    return result


def _require_staff(principal: Principal) -> None:
    """The entity graph is staff data: 404 without a business role, like a hidden entity."""
    if not has_business_role(principal):
        raise _not_found("Entity")


@router.get(
    _ROUTES["getEntity"].path,
    operation_id="getEntity",
    summary=_summary("getEntity"),
    response_model=Entity,
)
async def get_entity(
    entity_id: EntityIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    rule: RuleDep,
) -> Entity:
    _require_staff(principal)
    entity = await service.get_entity(session, entity_id, rule.entities(principal))
    if entity is None:
        raise _not_found("Entity")
    redacted = await redact_entities(session, principal, [entity], request=request)
    (masked,) = await _masked_records(session, principal, request, redacted)
    return masked


@router.get(
    _ROUTES["getEntityNeighbourhood"].path,
    operation_id="getEntityNeighbourhood",
    summary=_summary("getEntityNeighbourhood"),
    response_model=Neighbourhood,
)
async def get_entity_neighbourhood(
    entity_id: EntityIdPath,
    query: Annotated[NeighbourhoodQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    rule: RuleDep,
) -> Neighbourhood:
    _require_staff(principal)
    result = await service.get_neighbourhood(session, entity_id, query, rule.entities(principal))
    if result is None:
        raise _not_found("Entity")
    entities = await redact_entities(session, principal, result.entities, request=request)
    masked = await _masked_records(session, principal, request, entities)
    return result.model_copy(update={"entities": masked})


@router.get(
    _ROUTES["getEntityProvenance"].path,
    operation_id="getEntityProvenance",
    summary=_summary("getEntityProvenance"),
    response_model=Provenance,
)
async def get_entity_provenance(
    entity_id: EntityIdPath, session: SessionDep, principal: PrincipalDep, rule: RuleDep
) -> Provenance:
    _require_staff(principal)
    await apply_row_security(session, principal, keep=True)
    now = datetime.now(UTC)
    loaded: dict[str, tickets_service.LoadedTicket | None] = {}

    async def request_ticket(ticket_id: str) -> tickets_service.LoadedTicket | None:
        """The request ticket under the caller's row level security, loaded once."""
        if ticket_id not in loaded:
            loaded[ticket_id] = (await load_tickets(session, [ticket_id], now)).get(ticket_id)
        return loaded[ticket_id]

    async def may_read_ticket(ticket_id: str) -> bool:
        """The approvals belong to the request ticket: shown exactly when ``getTicket``
        would show the ticket unmasked (row level security plus ``can(ticket.read)``,
        bug 3). The request ticket id and the owners are part of the rule's provenance and
        always shown."""
        ticket = await request_ticket(ticket_id)
        return ticket is not None and tickets_service.readable_unmasked(principal, ticket)

    async def masks_reason(ticket_id: str) -> bool:
        """The reason follows the request ticket's description (AN-109)."""
        return reason_masked(principal, await request_ticket(ticket_id))

    async def masks_next_review(entity: Entity, ticket_id: str) -> bool:
        """A membership's next review is the instant the pass implemented its request plus
        the review interval: withheld where the request masks its dates, as the identity
        answer does (AN-112, AN-118). A firewall rule's follows its recertification
        (:func:`_without_next_review`)."""
        return is_membership(entity) and dates_masked(principal, await request_ticket(ticket_id))

    result = await service.get_provenance(
        session,
        entity_id,
        rule.entities(principal),
        may_read_ticket,
        masks_reason,
        masks_next_review,
    )
    if result is None:
        raise _not_found("Provenance")
    return await _without_next_review(session, principal, result, now)


async def _without_next_review(
    session: AsyncSession, principal: Principal, provenance: Provenance, now: datetime
) -> Provenance:
    """A rule's next review, withheld where the recertification that set it has masked
    dates (AN-109). The firewall module is imported in the call: it imports this package
    at load."""
    from vibesoar_api.firewall import record_masking

    return await record_masking.without_next_review(session, principal, provenance, now)


def _searchable_tickets(
    rule: VisibilityRule, principal: Principal, include_testing: bool
) -> ColumnElement[bool]:
    """The tickets a search may hit. Work items tagged ``testing`` are no search hit unless
    ``includeTesting`` (LV-014)."""
    visible = rule.tickets(principal)
    hidden_tags = excluded_tags((), include_testing=include_testing)
    if hidden_tags:
        visible = and_(visible, tagged_none(hidden_tags))
    return visible


@router.get(
    _ROUTES["search"].path,
    operation_id="search",
    summary=_summary("search"),
    response_model=list[SearchResult],
)
async def search(
    query: Annotated[SearchQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    rule: RuleDep,
) -> list[SearchResult]:
    if not has_business_role(principal):
        return []
    await apply_row_security(session, principal, keep=True)
    now = datetime.now(UTC)
    shown: list[tickets_service.LoadedTicket] = []

    async def ticket_titles(q: str, rows: Sequence[Ticket]) -> dict[str, service.ShownTitle]:
        """The read policy per candidate (as for ``getTicket``), the title as serialized
        for the caller. A masked title (the ticket's ``maskedFields`` names it, AN-083) is
        matched by its id only, never by its text. A ticket always has a title; one
        without is left out, never given an invented one."""
        titles: dict[str, service.ShownTitle] = {}
        for ticket in await tickets_service.hydrate(session, rows, now):
            if not tickets_service.readable(principal, ticket):
                continue
            serialized = tickets_service.serialize(principal, ticket)
            title = serialized.get("title")
            named = serialized.get("maskedFields")
            masked = isinstance(named, list) and TicketMaskedField.TITLE in named
            if not isinstance(title, str):
                continue
            if masked and q.lower() not in ticket.row.id.lower():
                continue
            titles[ticket.row.id] = service.ShownTitle(title, masked=masked)
            shown.append(ticket)
        return titles

    tickets_visible = _searchable_tickets(rule, principal, query.include_testing)
    results = await service.search(
        session, query, rule.entities(principal), tickets_visible, ticket_titles
    )
    returned = {r.id for r in results}
    await tickets_service.audit_reads(
        session, principal, request, [t for t in shown if t.row.id in returned]
    )
    return results
