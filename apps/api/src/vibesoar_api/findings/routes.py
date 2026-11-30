"""HTTP routes of finding details. Paths, operation ids and models come from the contract."""

from fastapi import APIRouter, Request

from vibesoar_api.findings import service
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.ticket_details import (
    FindingDetails,
    FindingDetailsCreate,
    FindingDetailsUpdate,
)

router = APIRouter(prefix=API_PREFIX)


@contract_route(router, "getFindingDetails")
async def get_finding_details(
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> FindingDetails:
    ticket, details = await service.get(session, principal, ticket_id, now)
    await tickets.audit_reads(session, principal, request, [ticket])
    return details


@contract_route(router, "createFindingDetails")
async def create_finding_details(
    ticket_id: TicketIdPath,
    body: FindingDetailsCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> FindingDetails:
    return await service.create(session, principal, ticket_id, body, now)


@contract_route(router, "updateFindingDetails")
async def update_finding_details(
    ticket_id: TicketIdPath,
    body: FindingDetailsUpdate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> FindingDetails:
    return await service.update(session, principal, ticket_id, body, now)
