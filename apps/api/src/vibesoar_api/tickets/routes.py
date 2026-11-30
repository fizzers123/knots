"""HTTP routes for tickets. Paths, operation ids and models come from the contract.

Responses are built by ``serialize_ticket`` (CID masked without need-to-know) and sent
as JSON directly, so a masked field never has to pass the response model's validators.
"""

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import JsonValue
from sqlalchemy import select

from vibesoar_api.authz import authorize
from vibesoar_api.authz.serializers import may_reveal_cid
from vibesoar_api.tickets import listing, mutations, service, stubs, watchers
from vibesoar_api.tickets.deps import CONTRACT, NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.context import ContextSection, ContextSectionMaskedField
from vibesoar_contracts.enums import Classification, ContextSectionKind
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.tickets import (
    AssignRequest,
    TicketCreate,
    TicketDecisionRequest,
    TicketQuery,
    TicketUpdate,
    TransitionRequest,
)
from vibesoar_db.models import ContextSection as ContextRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy import CID_MASK, Action, TicketView

router = APIRouter(prefix=API_PREFIX)

type Endpoint[**P, T] = Callable[P, Awaitable[T]]


def contract_route[**P, T](operation_id: str) -> Callable[[Endpoint[P, T]], Endpoint[P, T]]:
    """Register an endpoint under the contract's path, method, operation id and model."""
    route = CONTRACT[operation_id]
    return router.api_route(
        route.path,
        methods=[route.method],
        operation_id=operation_id,
        summary=route.summary,
        tags=[route.tag],
        status_code=route.status_code,
        response_model=route.response,
    )


async def _respond(
    session: SessionDep,
    principal: PrincipalDep,
    ticket_id: str,
    now: NowDep,
    status_code: int = 200,
    *,
    before: TicketView = TicketView.FULL,
) -> JSONResponse:
    """Re-read the ticket after a change and answer with it in the caller's view. The
    caller may have lost access through the change (unwatching, reassigning); they still
    see the result of their own action, in the view they had before (``before``)."""
    ticket = await service.load(session, ticket_id, now)
    if ticket is None:
        raise service.not_found()
    view = ticket.view(principal) or before
    return JSONResponse(service.serialize(principal, ticket, view), status_code=status_code)


@contract_route("listTickets")
async def list_tickets(
    query: Annotated[TicketQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    """Every sort and filter of ``TicketQuery`` (``listing``), keyset pagination."""
    body = await service.page(
        session,
        principal,
        listing.from_query(principal, query, now),
        now,
        cursor=query.cursor,
        limit=query.limit,
        request=request,
    )
    return JSONResponse(body)


@contract_route("listTicketStubs")
async def list_ticket_stubs(
    query: Annotated[TicketQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    """Insider risk cases as stubs (``stubs``): the only list that carries one."""
    return JSONResponse(await stubs.page(session, principal, query, now))


@contract_route("createTicket")
async def create_ticket(
    body: TicketCreate, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> JSONResponse:
    ticket_id = await mutations.create(session, principal, body, now)
    return await _respond(session, principal, ticket_id, now, status_code=201)


@contract_route("getTicket")
async def get_ticket(
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    ticket, view = await service.require_view(
        session, principal, ticket_id, now, requester_view=True
    )
    await service.audit_reads(session, principal, request, [ticket])
    return JSONResponse(service.serialize(principal, ticket, view))


@contract_route("updateTicket")
async def update_ticket(
    ticket_id: TicketIdPath,
    body: TicketUpdate,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    await mutations.update(session, principal, ticket_id, body, now, request=request)
    return await _respond(session, principal, ticket_id, now)


@contract_route("transitionTicket")
async def transition_ticket(
    ticket_id: TicketIdPath,
    body: TransitionRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    await mutations.transition(session, principal, ticket_id, body, now)
    return await _respond(session, principal, ticket_id, now)


@contract_route("assignTicket")
async def assign_ticket(
    ticket_id: TicketIdPath,
    body: AssignRequest,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    await mutations.assign(session, principal, ticket_id, body, now, request=request)
    return await _respond(session, principal, ticket_id, now)


@contract_route("decideTicket")
async def decide_ticket(
    ticket_id: TicketIdPath,
    body: TicketDecisionRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    view = await mutations.decide(session, principal, ticket_id, body, now)
    return await _respond(session, principal, ticket_id, now, before=view)


@contract_route("watchTicket")
async def watch_ticket(
    ticket_id: TicketIdPath, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> JSONResponse:
    view = await watchers.watch(session, principal, ticket_id, now)
    return await _respond(session, principal, ticket_id, now, before=view)


@contract_route("unwatchTicket")
async def unwatch_ticket(
    ticket_id: TicketIdPath, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> JSONResponse:
    view = await watchers.unwatch(session, principal, ticket_id, now)
    return await _respond(session, principal, ticket_id, now, before=view)


@contract_route("listChildTickets")
async def list_child_tickets(
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    await service.require_readable(session, principal, ticket_id, now)
    children, _ = await service.scan(session, principal, [TicketRow.parent_id == ticket_id], now)
    children.sort(key=lambda t: (t.row.created_at, t.row.id))
    await service.audit_reads(session, principal, request, children)
    return JSONResponse([service.serialize(principal, c) for c in children])


@contract_route("createChildTicket")
async def create_child_ticket(
    ticket_id: TicketIdPath,
    body: TicketCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    """A child task, usually for another group. Working the parent is required."""
    parent = await service.require_readable(session, principal, ticket_id, now)
    authorize(principal, Action.TICKET_UPDATE, parent.resource)
    child_id = await mutations.create(session, principal, body, now, parent=parent)
    return await _respond(session, principal, child_id, now, status_code=201)


_SECTION_ORDER = {kind: index for index, kind in enumerate(ContextSectionKind)}


@contract_route("getTicketContext")
async def get_ticket_context(
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    """Context sections filled by enrichment (VS-021). On a ``cid`` ticket without
    need-to-know the section data is withheld (fail closed, NFR-07)."""
    ticket = await service.require_readable(session, principal, ticket_id, now)
    masked = ticket.model.classification is Classification.CID and not may_reveal_cid(
        principal, ticket.resource
    )
    rows = await session.scalars(select(ContextRow).where(ContextRow.ticket_id == ticket_id))
    sections: list[JsonValue] = []
    for row in sorted(rows, key=lambda r: _SECTION_ORDER[r.kind]):
        section = ContextSection.model_validate(
            {
                "kind": row.kind,
                "status": row.status,
                "source": row.source,
                "fetched_at": row.fetched_at,
                "message": CID_MASK if masked else row.message,
                "data": {} if masked else row.data,
                "masked_fields": list(ContextSectionMaskedField) if masked else [],
            }
        )
        sections.append(section.model_dump(mode="json", by_alias=True))
    await service.audit_reads(session, principal, request, [ticket])
    return JSONResponse(sections)
