"""HTTP route of the directory. Path, operation id and models come from the contract."""

from typing import Annotated

from fastapi import APIRouter, Query

from vibesoar_api.directory import service
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import PrincipalDep, SessionDep
from vibesoar_contracts.common import Page
from vibesoar_contracts.org import UserQuery, UserSummary
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)


@contract_route(router, "listUsers")
async def list_users(
    query: Annotated[UserQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
) -> Page[UserSummary]:
    items, following = await service.list_users(session, principal, query)
    return Page[UserSummary](items=items, next_cursor=following)
