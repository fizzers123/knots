"""HTTP routes of shift handovers. Paths, operation ids and models come from the contract."""

from typing import Annotated

from fastapi import APIRouter, Path, Query

from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.shifts import service
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.common import Page
from vibesoar_contracts.ids import Uuid
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.shifts import ShiftHandover, ShiftHandoverCreate, ShiftHandoverQuery

router = APIRouter(prefix=API_PREFIX)

HandoverIdPath = Annotated[Uuid, Path(alias="handoverId")]


@contract_route(router, "listShiftHandovers")
async def list_shift_handovers(
    query: Annotated[ShiftHandoverQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> Page[ShiftHandover]:
    page = await service.list_handovers(session, principal, query, now)
    return Page[ShiftHandover](items=page.items, next_cursor=page.next_cursor)


@contract_route(router, "createShiftHandover")
async def create_shift_handover(
    body: ShiftHandoverCreate, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> ShiftHandover:
    row = await service.create(session, principal, body, now)
    [handover] = await service.serialize(session, principal, [row], now)
    return handover


@contract_route(router, "acknowledgeShiftHandover")
async def acknowledge_shift_handover(
    handover_id: HandoverIdPath, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> ShiftHandover:
    row = await service.acknowledge(session, principal, handover_id, now)
    [handover] = await service.serialize(session, principal, [row], now)
    return handover
