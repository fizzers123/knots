"""HTTP routes of the risk page: ``getUserRisk`` and ``openUserRiskCase``.

Paths, operation ids and models come from ``vibesoar_contracts.routes``.
"""

from typing import Annotated, Final

from fastapi import APIRouter, Depends, Path, Request
from fastapi.responses import JSONResponse

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.entities.visibility import VisibilityRule, get_visibility_rule
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_api.ueba_risk import service
from vibesoar_contracts.ids import UserId
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.ueba import UserRisk, UserRiskCaseCreate
from vibesoar_policy import TicketView

router = APIRouter(prefix=API_PREFIX)

OPEN_CASE: Final = "ueba_case"
CASES_PER_MINUTE: Final = 10
"""Cases a person opens from risk pages per minute (NFR-11)."""
STATE_KEY: Final = "ueba_risk_rate_limiter"

UserIdPath = Annotated[UserId, Path(alias="userId")]
RuleDep = Annotated[VisibilityRule, Depends(get_visibility_rule)]


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = RateLimiter(limits={OPEN_CASE: CASES_PER_MINUTE})
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]


@contract_route(router, "getUserRisk")
async def get_user_risk(
    user_id: UserIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    rule: RuleDep,
    now: NowDep,
) -> UserRisk:
    return await service.user_risk(session, principal, user_id, rule, now, request)


@contract_route(router, "openUserRiskCase")
async def open_user_risk_case(
    user_id: UserIdPath,
    body: UserRiskCaseCreate,
    session: SessionDep,
    principal: PrincipalDep,
    rule: RuleDep,
    now: NowDep,
    limiter: LimiterDep,
) -> JSONResponse:
    limiter.check(principal.user_id, OPEN_CASE)
    ticket_id = await service.open_case(session, principal, user_id, body, rule, now)
    ticket = await tickets.load(session, ticket_id, now)
    if ticket is None:
        raise tickets.not_found()
    view = ticket.view(principal) or TicketView.FULL
    return JSONResponse(tickets.serialize(principal, ticket, view), status_code=201)
