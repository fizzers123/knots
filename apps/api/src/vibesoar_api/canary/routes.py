"""HTTP routes of canaries and the flow rollback. Paths, operation ids and models come
from the contract.

The rollback commits before it answers, as ``stopSource`` does (BD-011, FT-002): the
session's own commit runs after the response, and the next request must find it."""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Query, Request

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.canary import service
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.common import Page
from vibesoar_contracts.content_tests import CanaryOverview, CanaryRun, CanaryRunQuery
from vibesoar_contracts.flows import Flow, FlowRollback
from vibesoar_contracts.ids import Slug
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

ROLLBACK = "flow_rollback"
ROLLBACKS_PER_MINUTE = 10
STATE_KEY = "canary_rate_limiter"

FlowIdPath = Annotated[Slug, Path(alias="flowId")]


def _limiter() -> RateLimiter:
    return RateLimiter(limits={ROLLBACK: ROLLBACKS_PER_MINUTE})


def install(app: FastAPI) -> None:
    setattr(app.state, STATE_KEY, _limiter())


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = _limiter()
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]


@contract_route(router, "listCanaryRuns")
async def list_canary_runs(
    query: Annotated[CanaryRunQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> Page[CanaryRun]:
    return await service.list_runs(session, principal, query, now)


@contract_route(router, "getCanaryOverview")
async def get_canary_overview(
    session: SessionDep, principal: PrincipalDep, now: NowDep
) -> CanaryOverview:
    return await service.overview(session, principal, now)


@contract_route(router, "rollbackFlow")
async def rollback_flow(
    flow_id: FlowIdPath,
    body: FlowRollback,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> Flow:
    limiter.check(principal.user_id, ROLLBACK)
    flow = await service.rollback(session, principal, flow_id, body, now)
    await session.commit()
    return flow
