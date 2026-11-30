"""HTTP routes of role activation. Paths, operation ids and models come from the contract."""

from typing import Annotated, Final

from fastapi import APIRouter, Depends, Path, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.auth.runtime import AuthRuntime, get_runtime
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.roles import service
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import Role
from vibesoar_contracts.org import Session
from vibesoar_contracts.roles import RoleActivation, RoleActivationCreate, RoleActivationQuery
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

ROLE_CHANGE: Final = "role_change"
ROLE_CHANGES_PER_WINDOW: Final = 20
WINDOW_SECONDS: Final = 600.0
"""Activations and deactivations per person and 10 minutes (R7), on top of the global
mutation limits of ``vibesoar_api.security``."""
STATE_KEY: Final = "roles_rate_limiter"


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = RateLimiter(
            limits={ROLE_CHANGE: ROLE_CHANGES_PER_WINDOW}, window_seconds=WINDOW_SECONDS
        )
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
PrincipalDep = Annotated[Principal, Depends(get_principal)]
RuntimeDep = Annotated[AuthRuntime, Depends(get_runtime)]
DbDep = Annotated[AsyncSession, Depends(get_session, scope="function")]


@contract_route(router, "activateRole")
async def activate_role(
    request: Request,
    body: RoleActivationCreate,
    principal: PrincipalDep,
    runtime: RuntimeDep,
    db: DbDep,
    limiter: LimiterDep,
) -> Session:
    limiter.check(principal.user_id, ROLE_CHANGE)
    return await service.activate(request, runtime, principal, body, db)


@contract_route(router, "deactivateRole")
async def deactivate_role(
    request: Request,
    role: Annotated[Role, Path()],
    principal: PrincipalDep,
    runtime: RuntimeDep,
    db: DbDep,
    limiter: LimiterDep,
) -> Session:
    limiter.check(principal.user_id, ROLE_CHANGE)
    return await service.deactivate(request, runtime, role, db)


@contract_route(router, "listRoleActivations")
async def list_role_activations(
    query: Annotated[RoleActivationQuery, Query()],
    principal: PrincipalDep,
    runtime: RuntimeDep,
    db: DbDep,
) -> Page[RoleActivation]:
    return await service.history(runtime, principal, query, db)
