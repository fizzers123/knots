"""HTTP routes of the staff portal. Paths, operation ids and models come from the contract.

Each route first passes the per-user portal limit (``ratelimit``), so even requests that
fail validation count. Cross-origin writes are refused by ``vibesoar_api.security``.
"""

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from vibesoar_api.portal import service
from vibesoar_api.portal.intake import SignalIntake, get_signal_intake
from vibesoar_api.portal.ratelimit import CREATE, READ, PortalLimiter, get_limiter
from vibesoar_api.tickets.deps import CONTRACT, NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.common import Page
from vibesoar_contracts.portal import (
    Entitlement,
    EntitlementQuery,
    FirewallObject,
    FirewallObjectQuery,
    MyRequest,
    MyRequestQuery,
    PortalAccessRequestCreate,
    PortalFirewallRequestCreate,
    SecurityReportCreate,
)
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

type Endpoint[**P, T] = Callable[P, Awaitable[T]]
LimiterDep = Annotated[PortalLimiter, Depends(get_limiter)]
IntakeDep = Annotated[SignalIntake, Depends(get_signal_intake)]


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


def create_limit(principal: PrincipalDep, limiter: LimiterDep) -> None:
    limiter.check(principal.user_id, CREATE)


def read_limit(principal: PrincipalDep, limiter: LimiterDep) -> None:
    limiter.check(principal.user_id, READ)


CreateLimit = Annotated[None, Depends(create_limit)]
ReadLimit = Annotated[None, Depends(read_limit)]


def _json(model: BaseModel, status_code: int = 200) -> JSONResponse:
    return JSONResponse(model.model_dump(mode="json", by_alias=True), status_code=status_code)


async def _created(
    session: SessionDep, principal: PrincipalDep, ticket_id: str, now: NowDep, request: Request
) -> JSONResponse:
    view = await service.get_my_request(session, principal, ticket_id, now, request)
    return _json(view, status_code=201)


@contract_route("createSecurityReport")
async def create_security_report(
    _: CreateLimit,
    body: SecurityReportCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    intake: IntakeDep,
    request: Request,
) -> JSONResponse:
    ticket_id = await service.create_security_report(session, principal, body, now, intake)
    return await _created(session, principal, ticket_id, now, request)


@contract_route("createAccessRequest")
async def create_access_request(
    _: CreateLimit,
    body: PortalAccessRequestCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    request: Request,
) -> JSONResponse:
    ticket_id = await service.create_access_request(session, principal, body, now)
    return await _created(session, principal, ticket_id, now, request)


@contract_route("createFirewallRequest")
async def create_firewall_request(
    _: CreateLimit,
    body: PortalFirewallRequestCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    request: Request,
) -> JSONResponse:
    ticket_id = await service.create_firewall_request(session, principal, body, now)
    return await _created(session, principal, ticket_id, now, request)


@contract_route("listEntitlements")
async def list_entitlements(
    _: ReadLimit,
    query: Annotated[EntitlementQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
) -> JSONResponse:
    items, following = await service.list_entitlements(session, principal, query)
    return _json(Page[Entitlement](items=items, next_cursor=following))


@contract_route("listFirewallObjects")
async def list_firewall_objects(
    _: ReadLimit,
    query: Annotated[FirewallObjectQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
) -> JSONResponse:
    items, following = await service.list_firewall_objects(session, principal, query)
    return _json(Page[FirewallObject](items=items, next_cursor=following))


@contract_route("listMyRequests")
async def list_my_requests(
    _: ReadLimit,
    query: Annotated[MyRequestQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    request: Request,
) -> JSONResponse:
    items, following = await service.list_my_requests(session, principal, query, now, request)
    return _json(Page[MyRequest](items=items, next_cursor=following))


@contract_route("getMyRequest")
async def get_my_request(
    _: ReadLimit,
    ticket_id: TicketIdPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    request: Request,
) -> JSONResponse:
    return _json(await service.get_my_request(session, principal, ticket_id, now, request))
