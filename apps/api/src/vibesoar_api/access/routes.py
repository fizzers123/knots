"""The contract routes of JIT access (paths and models from ``vibesoar_contracts``)."""

from collections.abc import Awaitable, Callable
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Request
from fastapi.responses import JSONResponse

from vibesoar_api.access import service
from vibesoar_api.access.runtime import AccessRuntime, get_runtime
from vibesoar_api.audit import SensitiveResource, record_read
from vibesoar_api.entities import VisibilityRule, get_visibility_rule
from vibesoar_api.tickets.deps import CONTRACT, NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.access import AccessSessionCreate, AccessSessionExtend
from vibesoar_contracts.ids import Uuid
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_db.models import AccessSession as SessionRow

router = APIRouter(prefix=API_PREFIX)

RuntimeDep = Annotated[AccessRuntime, Depends(get_runtime)]
SessionIdPath = Annotated[Uuid, Path(alias="sessionId")]

type Endpoint[**P, T] = Callable[P, Awaitable[T]]


def contract_route[**P, T](operation_id: str) -> Callable[[Endpoint[P, T]], Endpoint[P, T]]:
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


def _json(row: SessionRow, status_code: int = 200) -> JSONResponse:
    body = service.to_contract(row).model_dump(mode="json", by_alias=True)
    return JSONResponse(body, status_code=status_code)


@contract_route("createAccessSession")
async def create_access_session(
    ticket_id: TicketIdPath,
    body: AccessSessionCreate,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    runtime: RuntimeDep,
    now: NowDep,
    visibility: Annotated[VisibilityRule, Depends(get_visibility_rule)],
) -> JSONResponse:
    row = await service.create(
        session, principal, runtime, request, ticket_id, body, now, visibility
    )
    return _json(row, 201)


@contract_route("listAccessSessions")
async def list_access_sessions(
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    sessions = await service.list_for_ticket(session, principal, request, ticket_id, now)
    return JSONResponse([s.model_dump(mode="json", by_alias=True) for s in sessions])


@contract_route("extendAccessSession")
async def extend_access_session(
    session_id: SessionIdPath,
    body: AccessSessionExtend,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    runtime: RuntimeDep,
    now: NowDep,
) -> JSONResponse:
    row = await service.extend(session, principal, runtime, request, UUID(session_id), body, now)
    return _json(row)


@contract_route("endAccessSession")
async def end_access_session(
    session_id: SessionIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    runtime: RuntimeDep,
    now: NowDep,
) -> JSONResponse:
    row = await service.end(session, principal, runtime, request, UUID(session_id), now)
    return _json(row)


@contract_route("listPendingAccessReviews")
async def list_pending_access_reviews(
    request: Request, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> JSONResponse:
    sessions = await service.pending_reviews(session, principal, now)
    for item in sessions:
        await record_read(
            session,
            principal,
            SensitiveResource.ACCESS_SESSION,
            item.id,
            request=request,
            details={"ticketId": item.ticket_id, "view": "pending_reviews"},
            commit=False,
        )
    if sessions:
        await session.commit()
    return JSONResponse([s.model_dump(mode="json", by_alias=True) for s in sessions])


@contract_route("reviewAccessSession")
async def review_access_session(
    session_id: SessionIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    runtime: RuntimeDep,
    now: NowDep,
) -> JSONResponse:
    row = await service.review(session, principal, runtime, request, UUID(session_id), now)
    return _json(row)
