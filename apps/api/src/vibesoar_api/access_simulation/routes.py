"""HTTP route of the simulation. Path, operation id and models come from the contract
(``vibesoar_contracts.routes``, ``simulateAccess``, tag ``config``)."""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Request

from vibesoar_api.access_simulation import service
from vibesoar_api.access_simulation.settings import (
    AccessSimulationSettings,
    get_simulation_settings,
)
from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.config.settings import ConfigApiSettings, get_config_settings
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.config import AccessSimulation, AccessSimulationRequest
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

SIMULATE = "access_simulate"
STATE_KEY = "access_simulation_rate_limiter"


def _limiter(settings: AccessSimulationSettings) -> RateLimiter:
    return RateLimiter(limits={SIMULATE: settings.per_minute})


def install(app: FastAPI) -> None:
    setattr(app.state, STATE_KEY, _limiter(AccessSimulationSettings()))


def get_rate_limiter(
    request: Request,
    settings: Annotated[AccessSimulationSettings, Depends(get_simulation_settings)],
) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = _limiter(settings)
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


ConfigSettingsDep = Annotated[ConfigApiSettings, Depends(get_config_settings)]
LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]


@contract_route(router, "simulateAccess")
async def simulate_access(
    body: AccessSimulationRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: ConfigSettingsDep,
    limiter: LimiterDep,
) -> AccessSimulation:
    limiter.check(principal.user_id, SIMULATE)
    return await service.simulate(session, principal, settings.owner_group, body, now)
