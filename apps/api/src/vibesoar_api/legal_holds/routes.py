"""HTTP routes of legal holds. Paths, operation ids and models come from the contract."""

from typing import Annotated

from fastapi import APIRouter, Path, Query, Request

from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.legal_holds import events, service
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.common import Page
from vibesoar_contracts.ids import Uuid
from vibesoar_contracts.legal_holds import (
    LegalHold,
    LegalHoldCreate,
    LegalHoldId,
    LegalHoldQuery,
    LegalHoldReleaseDecision,
    LegalHoldReleaseRequest,
    LegalHoldTaskConfirm,
    LegalHoldTaskCreate,
)
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

HoldIdPath = Annotated[LegalHoldId, Path(alias="legalHoldId")]
TaskIdPath = Annotated[Uuid, Path(alias="taskId")]


@contract_route(router, "orderLegalHold")
async def order_legal_hold(
    body: LegalHoldCreate, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> LegalHold:
    return await service.order(session, principal, body, now)


@contract_route(router, "listLegalHolds")
async def list_legal_holds(
    query: Annotated[LegalHoldQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
) -> Page[LegalHold]:
    result = await service.page(session, principal, query)
    await events.record_reads(session, principal, [h.id for h in result.items], request)
    return result


@contract_route(router, "addLegalHoldTask")
async def add_legal_hold_task(
    hold_id: HoldIdPath,
    body: LegalHoldTaskCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> LegalHold:
    return await service.add_task(session, principal, hold_id, body, now)


@contract_route(router, "confirmLegalHoldTask")
async def confirm_legal_hold_task(
    hold_id: HoldIdPath,
    task_id: TaskIdPath,
    body: LegalHoldTaskConfirm,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> LegalHold:
    return await service.confirm_task(session, principal, hold_id, task_id, body, now)


@contract_route(router, "requestLegalHoldRelease")
async def request_legal_hold_release(
    hold_id: HoldIdPath,
    body: LegalHoldReleaseRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> LegalHold:
    return await service.request_release(session, principal, hold_id, body, now)


@contract_route(router, "decideLegalHoldRelease")
async def decide_legal_hold_release(
    hold_id: HoldIdPath,
    body: LegalHoldReleaseDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> LegalHold:
    return await service.decide_release(session, principal, hold_id, body, now)
