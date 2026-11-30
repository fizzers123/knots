"""HTTP routes of security report triage. Paths, operation ids and models come from the
contract. Tickets in responses go through ``serialize_ticket`` (CID masked)."""

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.reports import service
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.ticket_details import SecurityReportClose, SecurityReportConvert

router = APIRouter(prefix=API_PREFIX)


@contract_route(router, "convertSecurityReport")
async def convert_security_report(
    ticket_id: TicketIdPath,
    body: SecurityReportConvert,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    result = await service.convert(session, principal, ticket_id, body, now)
    incident = await tickets.load(session, result.incident_id, now)
    if incident is None:
        raise tickets.not_found()
    return JSONResponse(
        {
            "reportId": result.report_id,
            "incident": tickets.serialize(principal, incident),
            "created": result.created,
            "signalIds": list(result.signal_ids),
        },
        status_code=201,
    )


@contract_route(router, "closeSecurityReport")
async def close_security_report(
    ticket_id: TicketIdPath,
    body: SecurityReportClose,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    await service.close(session, principal, ticket_id, body, now)
    report = await tickets.load(session, ticket_id, now)
    if report is None:
        raise tickets.not_found()
    return JSONResponse(tickets.serialize(principal, report))
