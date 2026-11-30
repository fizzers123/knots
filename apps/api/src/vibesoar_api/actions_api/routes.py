"""The contract routes of actions, approvals and connector health.

``createActionRun`` commits before its 202, and ``decideApproval`` before its answer
(NB-026): the session's own commit runs after the response, and the requester's next
read, the approvals list, must find the run and its steps."""

from collections.abc import Callable
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Query, Request
from fastapi.responses import JSONResponse

from vibesoar_api.actions_api import inbox, service
from vibesoar_api.actions_api.runtime import get_registry
from vibesoar_api.actions_api.targets import with_target_details
from vibesoar_api.identity.deps import DeferrerDep
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.kernel.routes import Endpoint, contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.actions import ActionDefinition, ActionRun, ActionRunCreate
from vibesoar_contracts.approvals import Approval, ApprovalDecisionRequest, ApprovalQuery
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.ids import Uuid
from vibesoar_contracts.inbox import ApprovalInboxItem, ApprovalInboxQuery
from vibesoar_contracts.platform import ConnectorStatus
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

RegistryDep = Annotated[ConnectorRegistry, Depends(get_registry)]
RunIdPath = Annotated[Uuid, Path(alias="runId")]
ApprovalIdPath = Annotated[Uuid, Path(alias="approvalId")]


def route[**P, T](operation_id: str) -> Callable[[Endpoint[P, T]], Endpoint[P, T]]:
    return contract_route(router, operation_id)


def _json(value: list[ActionRun] | ActionRun, status_code: int = 200) -> JSONResponse:
    if isinstance(value, list):
        return JSONResponse([v.model_dump(mode="json") for v in value], status_code=status_code)
    return JSONResponse(value.model_dump(mode="json"), status_code=status_code)


def _signed_in(principal: Annotated[Principal, Depends(get_principal)]) -> Principal:
    """The catalog and connector health are for people with a role (deny by default)."""
    if not principal.roles:
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})
    return principal


@route("listActions")
async def list_actions(
    registry: RegistryDep, _principal: Annotated[Principal, Depends(_signed_in)]
) -> list[ActionDefinition]:
    return service.list_actions(registry)


@route("createActionRun")
async def create_action_run(
    ticket_id: TicketIdPath,
    body: ActionRunCreate,
    session: SessionDep,
    principal: PrincipalDep,
    registry: RegistryDep,
    now: NowDep,
    deferrer: DeferrerDep,
) -> JSONResponse:
    run = await service.request_run(session, principal, registry, ticket_id, body, now, deferrer)
    [labelled] = await with_target_details(session, principal, [run])
    await session.commit()
    return _json(labelled, 202)


@route("listActionRuns")
async def list_action_runs(
    ticket_id: TicketIdPath, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> JSONResponse:
    runs = await service.list_runs(session, principal, ticket_id, now)
    return _json(await with_target_details(session, principal, runs))


@route("getActionRun")
async def get_action_run(
    run_id: RunIdPath, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> JSONResponse:
    run = await service.get_run(session, principal, UUID(run_id), now)
    [labelled] = await with_target_details(session, principal, [run])
    return _json(labelled)


@route("listApprovals")
async def list_approvals(
    query: Annotated[ApprovalQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> Page[Approval]:
    items = await service.list_approvals(session, principal, query, now)
    return Page[Approval](items=items, next_cursor=None)


@route("listApprovalInbox")
async def list_approval_inbox(
    query: Annotated[ApprovalInboxQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    registry: RegistryDep,
    now: NowDep,
) -> Page[ApprovalInboxItem]:
    items = await inbox.list_inbox(session, principal, registry, query, now, request)
    return Page[ApprovalInboxItem](items=items, next_cursor=None)


@route("decideApproval")
async def decide_approval(
    approval_id: ApprovalIdPath,
    body: ApprovalDecisionRequest,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    registry: RegistryDep,
    now: NowDep,
    deferrer: DeferrerDep,
) -> Approval:
    decided = await service.decide_approval(
        session, principal, registry, request, UUID(approval_id), body, now, deferrer
    )
    await session.commit()
    return decided


@route("listConnectors")
async def list_connectors(
    registry: RegistryDep, _principal: Annotated[Principal, Depends(_signed_in)]
) -> list[ConnectorStatus]:
    """Health only, never configuration or secrets. Platform admins see it too."""
    return sorted(registry.statuses(), key=lambda s: s.id)
