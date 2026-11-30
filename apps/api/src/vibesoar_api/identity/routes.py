"""HTTP routes under ``/api/v1/identity``.

Paths, operation ids, summaries and models come from ``vibesoar_contracts.routes`` and
``vibesoar_contracts.identity``.
"""

from collections.abc import Callable
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Path

from vibesoar_api.identity import service, views
from vibesoar_api.identity.catalog import ROLE_TEMPLATES
from vibesoar_api.identity.deps import DeferrerDep
from vibesoar_api.kernel.routes import Endpoint, contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.approvals import ApprovalDecisionRequest
from vibesoar_contracts.identity import (
    AccessRequestCreate,
    AccessReview,
    AccessReviewCreate,
    GroupMembers,
    IdentityActionRun,
    JoinerCreate,
    LeaverCreate,
    LifecyclePlan,
    Membership,
    MoverCreate,
    ResponseActionCreate,
    ResponseOutcome,
    ReviewDecisionRequest,
    RoleTemplate,
    TemporaryRemovalCreate,
    UserIdentity,
)
from vibesoar_contracts.ids import GroupId, UserId, Uuid
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)


def route[**P, T](operation_id: str) -> Callable[[Endpoint[P, T]], Endpoint[P, T]]:
    return contract_route(router, operation_id)


UserIdPath = Annotated[UserId, Path(alias="userId")]
GroupIdPath = Annotated[GroupId, Path(alias="groupId")]
RunIdPath = Annotated[Uuid, Path(alias="runId")]


@route("listRoleTemplates")
async def list_role_templates(principal: PrincipalDep) -> list[RoleTemplate]:
    service.require_reader(principal)
    return list(ROLE_TEMPLATES)


@route("getUserIdentity")
async def get_user_identity(
    user_id: UserIdPath, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> UserIdentity:
    return await service.get_user(session, principal, user_id, now)


@route("getIdentityGroup")
async def get_identity_group(
    group_id: GroupIdPath, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> GroupMembers:
    group, memberships = await service.group_members(session, principal, group_id, now)
    return GroupMembers(group=views.group(group), memberships=memberships)


@route("submitAccessRequest")
async def submit_access_request(
    body: AccessRequestCreate, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> Membership:
    return await service.request_access(session, principal, body, now)


@route("planJoiner")
async def plan_joiner(
    body: JoinerCreate, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> LifecyclePlan:
    return await service.plan_joiner(session, principal, body, now)


@route("planMover")
async def plan_mover(
    body: MoverCreate, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> LifecyclePlan:
    return await service.plan_mover(session, principal, body, now)


@route("scheduleLeaver")
async def schedule_leaver(
    body: LeaverCreate, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> LifecyclePlan:
    return await service.schedule_leaver(session, principal, body, now)


@route("startAccessReview")
async def start_access_review(
    body: AccessReviewCreate, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> AccessReview:
    return await service.start_review(session, principal, body, now)


@route("getAccessReview")
async def get_access_review(
    ticket_id: TicketIdPath, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> AccessReview:
    return await service.get_review(session, principal, ticket_id, now)


@route("decideAccessReviewItem")
async def decide_access_review_item(
    ticket_id: TicketIdPath,
    body: ReviewDecisionRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    deferrer: DeferrerDep,
) -> AccessReview:
    return await service.decide_review(session, principal, ticket_id, body, now, deferrer)


@route("requestResponseAction")
async def request_response_action(
    body: ResponseActionCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    deferrer: DeferrerDep,
) -> ResponseOutcome:
    return await service.request_response_action(session, principal, body, now, deferrer)


@route("requestTemporaryRemoval")
async def request_temporary_removal(
    body: TemporaryRemovalCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    deferrer: DeferrerDep,
) -> ResponseOutcome:
    return await service.request_temporary_removal(session, principal, body, now, deferrer)


@route("listIdentityActionRuns")
async def list_identity_action_runs(
    ticket_id: TicketIdPath, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> list[IdentityActionRun]:
    return await service.ticket_runs(session, principal, ticket_id, now)


@route("decideIdentityActionRun")
async def decide_identity_action_run(
    run_id: RunIdPath,
    body: ApprovalDecisionRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    deferrer: DeferrerDep,
) -> IdentityActionRun:
    return await service.decide_run(
        session, principal, UUID(run_id), body.decision, body.note, now, deferrer
    )
