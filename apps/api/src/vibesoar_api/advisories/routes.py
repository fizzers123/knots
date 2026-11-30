"""HTTP routes of threat advisories. Paths, operation ids and models come from the contract."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from vibesoar_api.advisories import service
from vibesoar_api.entities.visibility import VisibilityRule, get_visibility_rule
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.ticket_details import AdvisoryApplicability, AdvisoryChildrenCreate

router = APIRouter(prefix=API_PREFIX)

VisibilityDep = Annotated[VisibilityRule, Depends(get_visibility_rule)]


@contract_route(router, "getAdvisoryApplicability")
async def get_advisory_applicability(
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> AdvisoryApplicability:
    ticket, result = await service.get(
        session, principal, ticket_id, now, visibility.entities(principal)
    )
    await tickets.audit_reads(session, principal, request, [ticket])
    return result


@contract_route(router, "checkAdvisoryApplicability")
async def check_advisory_applicability(
    ticket_id: TicketIdPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> AdvisoryApplicability:
    return await service.check(session, principal, ticket_id, now, visibility.entities(principal))


@contract_route(router, "createAdvisoryChildren")
async def create_advisory_children(
    ticket_id: TicketIdPath,
    body: AdvisoryChildrenCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    created = await service.create_children(session, principal, ticket_id, body, now)
    items = []
    for child_id in created:
        child = await tickets.load(session, child_id, now)
        if child is None:
            raise tickets.not_found()
        items.append(tickets.serialize(principal, child))
    return JSONResponse(items, status_code=201)
