"""HTTP routes of lakehouse hunts. Paths, operation ids and models come from the contract
(``kernel.routes.contract_route``)."""

from typing import Annotated, Final

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import JSONResponse

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.lakehouse_hunts import runtime, service
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.lakehouse_hunts import LakehouseHuntRequest
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

RUN: Final = "lakehouse_hunt_run"
READ: Final = "lakehouse_hunt_read"
LIMITS: Final = {RUN: 10, READ: 120}
"""Requests per user and minute (NFR-11): a hunt asks the bank's warehouse, so a person
runs a few, never hundreds."""
STATE_KEY: Final = "lakehouse_hunts_rate_limiter"
NO_STORE: Final = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def install(app: FastAPI) -> None:
    setattr(app.state, STATE_KEY, RateLimiter(limits=dict(LIMITS)))


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = RateLimiter(limits=dict(LIMITS))
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
RegistryDep = Annotated[ConnectorRegistry, Depends(runtime.get_registry)]


def _json(value: object, status: int = 200) -> JSONResponse:
    return JSONResponse(value, status_code=status, headers=NO_STORE)


@contract_route(router, "listLakehouseHuntTemplates")
async def list_lakehouse_hunt_templates(
    ticket_id: TicketIdPath,
    session: SessionDep,
    principal: PrincipalDep,
    registry: RegistryDep,
    now: NowDep,
    limiter: LimiterDep,
) -> JSONResponse:
    limiter.check(principal.user_id, READ)
    found = await service.list_templates(session, principal, registry, ticket_id, now)
    return _json([t.model_dump(mode="json", by_alias=True) for t in found])


@contract_route(router, "runLakehouseHunt")
async def run_lakehouse_hunt(
    ticket_id: TicketIdPath,
    body: LakehouseHuntRequest,
    session: SessionDep,
    principal: PrincipalDep,
    registry: RegistryDep,
    now: NowDep,
    limiter: LimiterDep,
) -> JSONResponse:
    limiter.check(principal.user_id, RUN)
    result = await service.run_hunt(session, principal, registry, ticket_id, body, now)
    return _json(result.model_dump(mode="json", by_alias=True), status=201)


@contract_route(router, "listLakehouseHunts")
async def list_lakehouse_hunts(
    ticket_id: TicketIdPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> JSONResponse:
    limiter.check(principal.user_id, READ)
    found = await service.list_hunts(session, principal, ticket_id, now)
    return _json([h.model_dump(mode="json", by_alias=True) for h in found])
