"""HTTP routes for queues: ``listQueues`` and ``listQueueTickets``."""

from typing import Annotated

from fastapi import APIRouter, Path, Query, Request
from fastapi.responses import JSONResponse

from vibesoar_api.queues import service
from vibesoar_api.tickets.deps import CONTRACT, NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.ids import Slug
from vibesoar_contracts.platform import Queue
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.tickets import TicketQuery

router = APIRouter(prefix=API_PREFIX)

_LIST = CONTRACT["listQueues"]
_TICKETS = CONTRACT["listQueueTickets"]


@router.get(
    _LIST.path,
    operation_id=_LIST.operation_id,
    summary=_LIST.summary,
    tags=[_LIST.tag],
    response_model=list[Queue],
)
async def list_queues(session: SessionDep, principal: PrincipalDep, now: NowDep) -> list[Queue]:
    return await service.list_queues(session, principal, now)


@router.get(
    _TICKETS.path,
    operation_id=_TICKETS.operation_id,
    summary=_TICKETS.summary,
    tags=[_TICKETS.tag],
    response_model=_TICKETS.response,
)
async def list_queue_tickets(
    queue_id: Annotated[Slug, Path(alias="queueId")],
    query: Annotated[TicketQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    body = await service.queue_page(session, principal, queue_id, query, now, request=request)
    return JSONResponse(body)
