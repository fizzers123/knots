"""HTTP routes for signals and source statistics. Paths, operation ids and models come
from the contract (``kernel.routes.contract_route``)."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.authz import get_authorized_session
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.signals import service, stats
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.ids import Uuid
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.signals import Signal, SignalQuery, SourceStatsQuery, SourceStatsReport
from vibesoar_policy import may_read_source_stats


def get_now() -> datetime:
    """The request's clock. Tests override it."""
    return datetime.now(UTC)


router = APIRouter(prefix=API_PREFIX)

LIST = "signal_list"
GET = "signal_get"
LIMITS = {LIST: 60, GET: 300}
"""Requests per user and minute (NFR-11): a list request scans up to 2,000 rows."""
STATE_KEY = "signals_rate_limiter"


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
SignalIdPath = Annotated[Uuid, Path(alias="signalId")]


@contract_route(router, "listSignals")
async def list_signals(
    query: Annotated[SignalQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> JSONResponse:
    limiter.check(principal.user_id, LIST)
    return JSONResponse(await service.page(session, principal, query, now, request))


@contract_route(router, "getSignal")
async def get_signal(
    signal_id: SignalIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> Signal:
    limiter.check(principal.user_id, GET)
    return await service.get(session, principal, signal_id, now, request)


@contract_route(router, "getSourceStats")
async def get_source_stats(
    query: Annotated[SourceStatsQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> SourceStatsReport:
    if not may_read_source_stats(principal):
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})
    return await stats.report(session, query, now)
