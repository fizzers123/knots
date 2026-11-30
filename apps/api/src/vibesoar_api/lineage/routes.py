"""HTTP routes of the lineage and the raw view. Paths, operation ids and models come from
the contract (``kernel.routes.contract_route``)."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.authz import get_authorized_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.lineage import raw, service
from vibesoar_contracts.ids import TicketId, Uuid
from vibesoar_contracts.routes import API_PREFIX


def get_now() -> datetime:
    """The request's clock. Tests override it."""
    return datetime.now(UTC)


router = APIRouter(prefix=API_PREFIX)

LINEAGE = "ticket_lineage"
RAW = "signal_raw"
LIMITS = {LINEAGE: 120, RAW: 30}
"""Requests per user and minute (NFR-11). A raw view is a sensitive read of raw evidence:
an analyst opens a few, never hundreds."""
STATE_KEY = "lineage_rate_limiter"
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def install(app: FastAPI) -> None:
    setattr(app.state, STATE_KEY, RateLimiter(limits=dict(LIMITS)))


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = RateLimiter(limits=dict(LIMITS))
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
SessionDep = Annotated[AsyncSession, Depends(get_authorized_session, scope="function")]
PrincipalDep = Annotated[Principal, Depends(get_principal)]
NowDep = Annotated[datetime, Depends(get_now)]
TicketIdPath = Annotated[TicketId, Path(alias="ticketId")]
SignalIdPath = Annotated[Uuid, Path(alias="signalId")]


@contract_route(router, "getTicketLineage")
async def get_ticket_lineage(
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> JSONResponse:
    limiter.check(principal.user_id, LINEAGE)
    found = await service.lineage(session, principal, ticket_id, now, request)
    return JSONResponse(found.model_dump(mode="json", by_alias=True))


@contract_route(router, "getSignalRaw")
async def get_signal_raw(
    signal_id: SignalIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> JSONResponse:
    limiter.check(principal.user_id, RAW)
    item = await raw.raw_item(session, principal, signal_id, now, request)
    return JSONResponse(item.model_dump(mode="json", by_alias=True), headers=NO_STORE)
