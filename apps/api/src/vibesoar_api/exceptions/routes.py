"""HTTP routes of exception details. Paths, operation ids and models come from the contract."""

from fastapi import APIRouter, Request

from vibesoar_api.exceptions import service
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.ticket_details import ExceptionDetails, ExceptionDetailsUpdate

router = APIRouter(prefix=API_PREFIX)


@contract_route(router, "getExceptionDetails")
async def get_exception_details(
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> ExceptionDetails:
    ticket, details = await service.get(session, principal, ticket_id, now)
    await tickets.audit_reads(session, principal, request, [ticket])
    return details


@contract_route(router, "updateExceptionDetails")
async def update_exception_details(
    ticket_id: TicketIdPath,
    body: ExceptionDetailsUpdate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> ExceptionDetails:
    return await service.update(session, principal, ticket_id, body, now)
