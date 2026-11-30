"""Use cases of the identity module. Each mutation emits exactly one identity event.

Order inside a mutation: lock and load the ticket (404 when hidden), check the caller
(403), validate the change (409 or 422), write, emit one event.
"""

from collections.abc import Sequence
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import action_run_resource, authorize
from vibesoar_api.identity import decisions, events, views
from vibesoar_api.identity.actions import (
    RunRequest,
    approval_rows,
    create_run,
    describe_runs,
    load_runs,
    run_contract,
    runs_of_ticket,
)
from vibesoar_api.identity.catalog import (
    ACTIONS,
    RESPONSE_ACTIONS,
    TEMPLATES_BY_ID,
    CloudGroupMemberParams,
    DirectoryGroupMemberParams,
    IdentityAction,
    IdentityParams,
    ResetPasswordParams,
    UsersParams,
    membership_action,
)
from vibesoar_api.identity.store import (
    GroupInfo,
    MembershipRecord,
    Operation,
    Pending,
    ScheduledRemoval,
    StoredLeaver,
    StoredMembership,
    StoredRemoval,
    StoredReview,
    attr,
    create_membership,
    ensure_user,
    find_memberships,
    load_group,
    load_groups,
    load_membership,
    load_user,
    nested,
    save_user_identity,
    set_next_review,
    set_provenance,
    user_entity_id,
    user_identity,
)
from vibesoar_api.identity.ticketflow import move
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.kernel.queue import Deferrer
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_api.tickets.service import LoadedTicket, require_readable
from vibesoar_api.tickets.service import load as load_ticket
from vibesoar_contracts.actions import ActionRun
from vibesoar_contracts.enums import (
    ActionRunStatus,
    ApprovalDecision,
    ErrorCode,
    Role,
    TicketType,
)
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.identity import (
    AccessRequestCreate,
    AccessReview,
    AccessReviewCreate,
    Directory,
    IdentityActionRun,
    JoinerCreate,
    LeaverCreate,
    LeaverStatus,
    LifecyclePlan,
    Membership,
    MembershipState,
    MoverCreate,
    ResponseActionCreate,
    ResponseActionKind,
    ResponseOutcome,
    ReviewDecision,
    ReviewDecisionRequest,
    TemporaryRemovalCreate,
    UserIdentity,
)
from vibesoar_db.models import Provenance as ProvenanceRow
from vibesoar_policy import Action, ApprovalRecord, Context, Reason, can
from vibesoar_policy.four_eyes import requirement_for_action

READ_ROLES = frozenset(
    {Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.APPROVER, Role.AUDITOR}
)
"""Who may read identity data. ``platform_admin`` sees no business data (NFR-04)."""

REVIEW_INTERVAL = timedelta(days=365)
"""Memberships are recertified yearly."""

HELD = frozenset(
    {
        MembershipState.REQUESTED,
        MembershipState.PROVISIONING,
        MembershipState.ACTIVE,
        MembershipState.SUSPENDING,
        MembershipState.SUSPENDED,
        MembershipState.RESTORING,
        MembershipState.REMOVING,
    }
)
"""States in which a user holds or is about to hold a membership."""

FINAL_TICKET_STATES = frozenset({"rejected", "closed", "implemented"})
INCIDENT_CLOSED = frozenset({"resolved"})
CONFLICT_REASONS = frozenset({Reason.NOT_WAITING, Reason.ALREADY_DECIDED, Reason.NOT_APPROVABLE})


def invalid(field: str, message: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, {"field": field})


def conflict(reason: str, message: str, **details: JsonValue) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason, **details})


def forbidden(reason: str) -> ApiError:
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": reason})


def not_found(what: str) -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, f"{what} not found")


def require_reader(principal: Principal) -> None:
    if not principal.roles & READ_ROLES:
        raise forbidden(Reason.NO_RULE.value)


async def _request_ticket(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    ticket_type: TicketType,
    now: datetime,
    *,
    states: frozenset[str] = frozenset({"open"}),
) -> LoadedTicket:
    """An identity request ticket the caller filed or works on, in one of ``states``."""
    ticket = await require_readable(session, principal, ticket_id, now, for_update=True)
    if ticket.row.type is not ticket_type:
        raise invalid("ticketId", f"The ticket must be of type {ticket_type.value}")
    is_requester = ticket.row.requester_id == principal.user_id
    if not is_requester:
        authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    if ticket.row.state not in states:
        raise conflict(
            "ticket_state", "The ticket is not in a state for this", state=ticket.row.state
        )
    return ticket


async def _incident(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> LoadedTicket:
    ticket = await require_readable(session, principal, ticket_id, now, for_update=True)
    if ticket.row.type is not TicketType.INCIDENT:
        raise invalid("ticketId", "Response actions belong to an incident")
    if ticket.row.state in INCIDENT_CLOSED:
        raise conflict("incident_resolved", "The incident is resolved", state=ticket.row.state)
    return ticket


async def _require_user(session: AsyncSession, user_id: str) -> str:
    user = await load_user(session, user_id)
    if user is None:
        raise invalid("userId", "Unknown user")
    return user.display_name


async def _groups(session: AsyncSession, group_ids: Sequence[str], field: str) -> list[GroupInfo]:
    found = await load_groups(session, list(group_ids))
    missing = [g for g in group_ids if g not in found]
    if missing:
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "Unknown group",
            {"field": field, "groupIds": list(missing)},
        )
    orphaned = [g for g in group_ids if found[g].owner_id is None]
    if orphaned:
        raise conflict(
            "group_has_no_owner",
            "A group without an owner needs recertification first",
            groupIds=list(orphaned),
        )
    return [found[g] for g in group_ids]


async def _provenance_exists(session: AsyncSession, ticket_id: str) -> bool:
    found = await session.scalar(
        select(ProvenanceRow.object_id).where(ProvenanceRow.request_ticket_id == ticket_id)
    )
    return found is not None


def _requested(user_id: str, group: GroupInfo, ticket_id: str, now: datetime) -> StoredMembership:
    return StoredMembership(
        user_id=user_id,
        group_id=group.id,
        group_name=group.display_name,
        directory=group.directory,
        state=MembershipState.REQUESTED,
        request_ticket_id=ticket_id,
        updated_at=now,
    )


async def _request_memberships(
    session: AsyncSession,
    user_id: str,
    groups: Sequence[GroupInfo],
    ticket_id: str,
    reason: str,
    now: datetime,
) -> list[MembershipRecord]:
    records: list[MembershipRecord] = []
    for group in groups:
        record = await create_membership(session, _requested(user_id, group, ticket_id, now))
        await set_provenance(
            session,
            object_id=record.row.id,
            request_ticket_id=ticket_id,
            owner_id=group.owner_id,
            technical_owner_group_id=group.technical_owner_group_id,
            reason=reason,
            next_review_at=None,
        )
        records.append(record)
    return records


def membership_params(
    data: StoredMembership, group: GroupInfo | None, *, ticket_id: str
) -> IdentityParams:
    """Connector params to add or remove ``data``. AD records ``ticket_id`` as provenance."""
    if data.directory is Directory.ENTRA_ID:
        cloud = None if group is None else group.cloud_object_id
        if cloud is None:
            raise conflict(
                "group_without_cloud_id", "The Entra group has no object id", groupId=data.group_id
            )
        return CloudGroupMemberParams(
            user_id=data.user_id, group_id=cloud, reason=f"Justified by {ticket_id}"
        )
    return DirectoryGroupMemberParams(
        user_id=data.user_id, group_id=data.group_id, request_ticket_id=ticket_id
    )


def _placeholder_run(
    action: IdentityAction,
    params: IdentityParams,
    ticket_id: str,
    principal: Principal,
    now: datetime,
) -> ActionRun:
    """The run as it would be stored, so the policy sees risk, targets and requester."""
    return ActionRun(
        id=str(uuid4()),
        action_id=action.id,
        ticket_id=ticket_id,
        params=params.model_dump(mode="json", by_alias=True),
        targets=params.targets(),
        status=ActionRunStatus.PENDING,
        requested_by=principal.user_id,
        idempotency_key=f"identity:{uuid4()}",
        created_at=now,
    )


def _approvals_needed(
    principal: Principal,
    action: IdentityAction,
    params: IdentityParams,
    ticket: LoadedTicket,
    now: datetime,
) -> int:
    """Check ``action_run.request`` (scope, risk ceiling) and return the four-eyes steps."""
    definition = action.definition()
    run = _placeholder_run(action, params, ticket.row.id, principal, now)
    authorize(
        principal, Action.ACTION_RUN_REQUEST, action_run_resource(run, definition, ticket.model)
    )
    requirement = requirement_for_action(
        action.risk_class,
        len(set(run.targets)),
        action.blast_radius_limit,
        destructive=action.supports_dry_run,
    )
    return requirement.approvals_needed


async def request_access(
    session: AsyncSession,
    principal: Principal,
    body: AccessRequestCreate,
    now: datetime,
) -> Membership:
    """Attach one membership to an open ACC-REQ ticket and submit it to its group owner."""
    ticket = await _request_ticket(
        session, principal, body.ticket_id, TicketType.ACCESS_REQUEST, now
    )
    [group] = await _groups(session, [body.group_id], "groupId")
    await _require_user(session, body.user_id)
    if group.owner_id == body.user_id:
        raise conflict(
            "beneficiary_is_group_owner", "The group owner cannot approve their own access"
        )
    if group.owner_id == ticket.row.requester_id:
        raise conflict(
            "requester_is_group_owner", "The group owner cannot approve their own request"
        )
    existing = await load_membership(session, body.user_id, body.group_id, for_update=True)
    if existing is not None and existing.data.state in HELD:
        raise conflict(
            "already_member", "The user holds or awaits this membership", state=existing.data.state
        )
    if await _provenance_exists(session, ticket.row.id):
        raise conflict("ticket_in_use", "The ticket already carries a request")
    await ensure_caller(session, principal)
    [record] = await _request_memberships(
        session, body.user_id, [group], ticket.row.id, body.reason, now
    )
    from_state = ticket.row.state
    met = await move(session, ticket.row, ["waiting_for_approval"], now)
    events.emit_identity_event(
        session,
        events.ACCESS_REQUESTED,
        ticket_id=ticket.row.id,
        aggregate_id=record.row.id,
        actor_id=principal.user_id,
        verb="requested",
        object_=f"membership of {body.user_id} in {group.display_name}",
        entity_ref=user_entity_id(body.user_id),
        payload={
            "membershipId": record.row.id,
            "userId": body.user_id,
            "groupId": group.id,
            "ownerId": group.owner_id,
            "fromState": from_state,
            "toState": ticket.row.state,
            "slaMet": list(met),
        },
    )
    await session.flush()
    [model] = await views.memberships(session, principal, [record], now)
    return model


def _template(template_id: str) -> list[str]:
    template = TEMPLATES_BY_ID.get(template_id)
    if template is None:
        raise invalid("templateId", "Unknown role template")
    return list(template.group_ids)


async def _plan(
    session: AsyncSession,
    principal: Principal,
    ticket: LoadedTicket,
    user_id: str,
    add: list[MembershipRecord],
    remove: list[MembershipRecord],
    effective_at: datetime | None,
    now: datetime,
) -> LifecyclePlan:
    return LifecyclePlan(
        ticket_id=ticket.row.id,
        user_id=user_id,
        ticket_state=ticket.row.state,
        add_group_ids=[r.data.group_id for r in add],
        remove_group_ids=[r.data.group_id for r in remove],
        effective_at=effective_at,
        memberships=await views.memberships(session, principal, [*add, *remove], now),
    )


async def _request_proposal(
    session: AsyncSession,
    principal: Principal,
    ticket: LoadedTicket,
    context: dict[str, JsonValue],
    now: datetime,
) -> None:
    """Ask KNOTS Simple Identity Governance for the proposal of the work item
    (``identity_jml``). It only informs the approver: the plan above is what KNOTS does
    once a person approves; nothing is granted or removed by the flow."""
    await decisions.request(
        session,
        DecisionPoint.IDENTITY_JML,
        ticket.row.id,
        context,
        now=now,
        requested_by=principal.user_id,
    )


async def plan_joiner(
    session: AsyncSession, principal: Principal, body: JoinerCreate, now: datetime
) -> LifecyclePlan:
    """A new person gets the groups of their role template once the joiner is approved."""
    ticket = await _request_ticket(session, principal, body.ticket_id, TicketType.JOINER, now)
    template = TEMPLATES_BY_ID.get(body.template_id)
    groups = await _groups(session, _template(body.template_id), "templateId")
    user = await ensure_user(session, body.user_id, body.display_name)
    identity = user_identity(user)
    if identity.template_id is not None:
        raise conflict(
            "already_joined", "The user already has a role", templateId=identity.template_id
        )
    if await _provenance_exists(session, ticket.row.id):
        raise conflict("ticket_in_use", "The ticket already carries a request")
    held = {
        r.data.group_id
        for r in await find_memberships(session, attr("userId") == body.user_id)
        if r.data.state in HELD
    }
    proposal = decisions.jml_context(
        TicketType.JOINER,
        await decisions.held_entitlements(session, body.user_id, now),
        template_id=body.template_id,
        template_groups=_template(body.template_id),
    )
    wanted = [g for g in groups if g.id not in held]
    await ensure_caller(session, principal)
    name = template.name if template is not None else body.template_id
    records = await _request_memberships(
        session, body.user_id, wanted, ticket.row.id, f"Joiner as {name}", now
    )
    save_user_identity(user, identity.model_copy(update={"template_id": body.template_id}))
    from_state = ticket.row.state
    met = await move(session, ticket.row, ["waiting_for_approval"], now)
    events.emit_identity_event(
        session,
        events.JOINER_PLANNED,
        ticket_id=ticket.row.id,
        aggregate_id=user_entity_id(body.user_id),
        actor_id=principal.user_id,
        verb="planned the joiner",
        object_=f"{body.user_id} as {name} ({len(records)} groups)",
        entity_ref=user_entity_id(body.user_id),
        payload={
            "userId": body.user_id,
            "templateId": body.template_id,
            "groupIds": [r.data.group_id for r in records],
            "membershipIds": [r.row.id for r in records],
            "fromState": from_state,
            "toState": ticket.row.state,
            "slaMet": list(met),
            "proposal": "pending",
        },
    )
    await _request_proposal(session, principal, ticket, proposal, now)
    await session.flush()
    return await _plan(session, principal, ticket, body.user_id, records, [], None, now)


async def plan_mover(
    session: AsyncSession, principal: Principal, body: MoverCreate, now: datetime
) -> LifecyclePlan:
    """New role: request the missing groups, drop the old role's extra groups once
    approved and effective. The new groups' owners approve (data owner step)."""
    ticket = await _request_ticket(session, principal, body.ticket_id, TicketType.MOVER, now)
    new_groups = _template(body.template_id)
    user = await load_user(session, body.user_id, for_update=True)
    if user is None:
        raise invalid("userId", "Unknown user")
    identity = user_identity(user)
    if identity.template_id == body.template_id:
        raise conflict("same_role", "The user already has this role")
    old_groups = set(_template(identity.template_id)) if identity.template_id else set()
    current = {
        r.data.group_id: r
        for r in await find_memberships(session, attr("userId") == body.user_id, for_update=True)
        if r.data.state in HELD
    }
    add_groups = await _groups(session, [g for g in new_groups if g not in current], "templateId")
    if not add_groups:
        raise conflict(
            "no_new_access",
            "A mover needs at least one new group, whose owner approves it",
        )
    if await _provenance_exists(session, ticket.row.id):
        raise conflict("ticket_in_use", "The ticket already carries a request")
    remove = [current[g] for g in sorted(old_groups - set(new_groups)) if g in current]
    proposal = decisions.jml_context(
        TicketType.MOVER,
        await decisions.held_entitlements(session, body.user_id, now),
        template_id=body.template_id,
        template_groups=new_groups,
        from_template_id=identity.template_id,
        from_groups=sorted(old_groups),
    )
    await ensure_caller(session, principal)
    added = await _request_memberships(
        session, body.user_id, add_groups, ticket.row.id, f"Mover to {body.template_id}", now
    )
    for record in remove:
        record.save(
            record.data.model_copy(
                update={
                    "scheduled_removal": ScheduledRemoval(
                        ticket_id=ticket.row.id, effective_at=body.effective_at
                    ),
                    "updated_at": now,
                }
            )
        )
    save_user_identity(user, identity.model_copy(update={"pending_template_id": body.template_id}))
    from_state = ticket.row.state
    met = await move(session, ticket.row, ["waiting_for_approval"], now)
    events.emit_identity_event(
        session,
        events.MOVER_PLANNED,
        ticket_id=ticket.row.id,
        aggregate_id=user_entity_id(body.user_id),
        actor_id=principal.user_id,
        verb="planned the move of",
        object_=f"{body.user_id} to {body.template_id} (+{len(added)} / -{len(remove)} groups)",
        entity_ref=user_entity_id(body.user_id),
        payload={
            "userId": body.user_id,
            "fromTemplateId": identity.template_id,
            "toTemplateId": body.template_id,
            "addGroupIds": [r.data.group_id for r in added],
            "removeGroupIds": [r.data.group_id for r in remove],
            "effectiveAt": None if body.effective_at is None else body.effective_at.isoformat(),
            "fromState": from_state,
            "toState": ticket.row.state,
            "slaMet": list(met),
            "proposal": "pending",
        },
    )
    await _request_proposal(session, principal, ticket, proposal, now)
    await session.flush()
    return await _plan(
        session, principal, ticket, body.user_id, added, remove, body.effective_at, now
    )


async def schedule_leaver(
    session: AsyncSession, principal: Principal, body: LeaverCreate, now: datetime
) -> LifecyclePlan:
    """Leavers need no approval (they only remove access). The reconciler runs the leaver
    at ``effectiveAt``: disable the AD account, revoke Entra sessions, remove every group."""
    ticket = await _request_ticket(session, principal, body.ticket_id, TicketType.LEAVER, now)
    user = await load_user(session, body.user_id, for_update=True)
    if user is None:
        raise invalid("userId", "Unknown user")
    identity = user_identity(user)
    if identity.leaver is not None and identity.leaver.status in {
        LeaverStatus.SCHEDULED,
        LeaverStatus.RUNNING,
    }:
        raise conflict(
            "leaver_scheduled", "A leaver is already scheduled", ticketId=identity.leaver.ticket_id
        )
    proposal = decisions.jml_context(
        TicketType.LEAVER, await decisions.held_entitlements(session, body.user_id, now)
    )
    await ensure_caller(session, principal)
    requester = ticket.row.requester_id or principal.user_id
    save_user_identity(
        user,
        identity.model_copy(
            update={
                "leaver": StoredLeaver(
                    ticket_id=ticket.row.id,
                    effective_at=body.effective_at,
                    status=LeaverStatus.SCHEDULED,
                    requested_by=requester,
                )
            }
        ),
    )
    from_state = ticket.row.state
    met = await move(session, ticket.row, ["waiting_for_approval", "approved"], now)
    events.emit_identity_event(
        session,
        events.LEAVER_SCHEDULED,
        ticket_id=ticket.row.id,
        aggregate_id=user_entity_id(body.user_id),
        actor_id=principal.user_id,
        verb="scheduled the leaver of",
        object_=f"{body.user_id} for {body.effective_at.isoformat()}",
        entity_ref=user_entity_id(body.user_id),
        payload={
            "userId": body.user_id,
            "effectiveAt": body.effective_at.isoformat(),
            "fromState": from_state,
            "toState": ticket.row.state,
            "slaMet": list(met),
            "proposal": "pending",
        },
    )
    await _request_proposal(session, principal, ticket, proposal, now)
    await session.flush()
    held = [
        r
        for r in await find_memberships(session, attr("userId") == body.user_id)
        if r.data.state in HELD
    ]
    return await _plan(session, principal, ticket, body.user_id, [], held, body.effective_at, now)


async def start_review(
    session: AsyncSession, principal: Principal, body: AccessReviewCreate, now: datetime
) -> AccessReview:
    ticket = await _request_ticket(
        session,
        principal,
        body.ticket_id,
        TicketType.ACCESS_REVIEW,
        now,
        states=frozenset({"open", "waiting_for_approval"}),
    )
    [group] = await _groups(session, [body.group_id], "groupId")
    items = [
        r
        for r in await find_memberships(session, attr("groupId") == group.id, for_update=True)
        if r.data.state in {MembershipState.ACTIVE, MembershipState.SUSPENDED}
    ]
    if not items:
        raise conflict("nothing_to_review", "The group has no members to review")
    if any(r.data.review is not None and r.data.review.ticket_id == ticket.row.id for r in items):
        raise conflict("review_started", "This review has already started")
    await ensure_caller(session, principal)
    for record in items:
        record.save(
            record.data.model_copy(
                update={"review": StoredReview(ticket_id=ticket.row.id), "updated_at": now}
            )
        )
    events.emit_identity_event(
        session,
        events.REVIEW_STARTED,
        ticket_id=ticket.row.id,
        aggregate_id=group.entity_id,
        actor_id=principal.user_id,
        verb="started the access review of",
        object_=f"{group.display_name} ({len(items)} members) for its owner {group.owner_id}",
        entity_ref=group.entity_id,
        payload={
            "groupId": group.id,
            "ownerId": group.owner_id,
            "membershipIds": [r.row.id for r in items],
        },
    )
    await session.flush()
    return await get_review(session, principal, ticket.row.id, now)


async def _review_items(
    session: AsyncSession, ticket_id: str, *, for_update: bool = False
) -> list[MembershipRecord]:
    return await find_memberships(
        session, nested("review", "ticketId") == ticket_id, for_update=for_update
    )


async def _load_review(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    *,
    for_update: bool = False,
) -> tuple[LoadedTicket, list[MembershipRecord], GroupInfo | None]:
    """The review ticket, its items and group. Readable by whoever may read the ticket
    and by the group owner, who decides it (row level security still applies)."""
    ticket = await load_ticket(session, ticket_id, now, for_update=for_update)
    if ticket is None or ticket.row.type is not TicketType.ACCESS_REVIEW:
        raise not_found("Access review")
    items = await _review_items(session, ticket_id, for_update=for_update)
    if not items:
        raise not_found("Access review")
    group = await load_group(session, items[0].data.group_id)
    owner = group is not None and group.owner_id == principal.user_id
    if not owner and not can(principal, Action.TICKET_READ, ticket.resource):
        raise not_found("Access review")
    return ticket, items, group


async def get_review(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> AccessReview:
    require_reader(principal)
    _, items, group = await _load_review(session, principal, ticket_id, now)
    return AccessReview(
        ticket_id=ticket_id,
        group_id=items[0].data.group_id,
        owner_id=None if group is None else group.owner_id,
        items=await views.memberships(session, principal, items, now),
        open_items=sum(
            1 for r in items if r.data.review is not None and r.data.review.decision is None
        ),
    )


async def decide_review(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    body: ReviewDecisionRequest,
    now: datetime,
    deferrer: Deferrer,
) -> AccessReview:
    """The group owner confirms or revokes one membership. Revoking queues the removal
    (removing access needs no second approval, like a leaver)."""
    require_reader(principal)
    ticket, items, group = await _load_review(session, principal, ticket_id, now, for_update=True)
    if ticket.row.state in FINAL_TICKET_STATES:
        raise conflict("ticket_state", "The review is closed", state=ticket.row.state)
    record = next((r for r in items if r.data.user_id == body.user_id), None)
    if record is None or record.data.review is None:
        raise not_found("Review item")
    if group is None or group.owner_id != principal.user_id:
        raise forbidden("not_group_owner")
    if record.data.user_id == principal.user_id:
        raise forbidden(Reason.SELF_APPROVAL.value)
    if record.data.review.decision is not None:
        raise conflict("already_decided", "This membership has been reviewed")
    revoke = body.decision is ReviewDecision.REVOKE
    if revoke and record.data.state not in {MembershipState.ACTIVE, MembershipState.SUSPENDED}:
        raise conflict("membership_busy", "The membership is changing", state=record.data.state)
    await ensure_caller(session, principal)
    review = record.data.review.model_copy(
        update={"decision": body.decision, "decided_by": principal.user_id, "decided_at": now}
    )
    update: dict[str, object] = {"review": review, "updated_at": now}
    run_ids: list[str] = []
    out_for_an_incident_and_never_restored = record.data.state is MembershipState.SUSPENDED
    if not revoke:
        await set_next_review(session, record.row.id, now + REVIEW_INTERVAL)
    elif out_for_an_incident_and_never_restored:
        update["state"] = MembershipState.REMOVED
        if record.data.temporary_removal is not None:
            update["temporary_removal"] = record.data.temporary_removal.model_copy(
                update={"cancelled": True}
            )
    else:
        action = membership_action(record.data.directory, add=False)
        run = await create_run(
            session,
            RunRequest(
                action=action,
                params=membership_params(record.data, group, ticket_id=ticket_id),
                ticket_id=ticket_id,
                requested_by=principal.user_id,
            ),
            now,
            deferrer,
        )
        run_ids.append(str(run.id))
        update["state"] = MembershipState.REMOVING
        update["pending"] = Pending(
            operation=Operation.REMOVE,
            ticket_id=ticket_id,
            run_ids=run_ids,
            requested_by=principal.user_id,
        )
    record.save(record.data.model_copy(update=update))
    events.emit_identity_event(
        session,
        events.REVIEW_DECIDED,
        ticket_id=ticket_id,
        aggregate_id=record.row.id,
        actor_id=principal.user_id,
        verb="revoked" if revoke else "confirmed",
        object_=f"membership of {record.data.user_id} in {record.data.group_name}",
        entity_ref=user_entity_id(record.data.user_id),
        payload={
            "membershipId": record.row.id,
            "userId": record.data.user_id,
            "groupId": record.data.group_id,
            "decision": body.decision.value,
            "runIds": list(run_ids),
        },
    )
    await session.flush()
    return await get_review(session, principal, ticket_id, now)


def _response_params(kind: ResponseActionKind, user_id: str, ticket_id: str) -> IdentityParams:
    reason = f"Incident response {ticket_id}"
    if kind is ResponseActionKind.RESET_PASSWORD:
        return ResetPasswordParams(user_id=user_id, reason=reason)
    return UsersParams(user_ids=[user_id], reason=reason)


async def request_response_action(
    session: AsyncSession,
    principal: Principal,
    body: ResponseActionCreate,
    now: datetime,
    deferrer: Deferrer,
) -> ResponseOutcome:
    ticket = await _incident(session, principal, body.ticket_id, now)
    await _require_user(session, body.user_id)
    action = RESPONSE_ACTIONS[body.action]
    params = _response_params(body.action, body.user_id, ticket.row.id)
    needed = _approvals_needed(principal, action, params, ticket, now)
    await ensure_caller(session, principal)
    run = await create_run(
        session,
        RunRequest(
            action=action,
            params=params,
            ticket_id=ticket.row.id,
            requested_by=principal.user_id,
            approvals_needed=needed,
        ),
        now,
        deferrer,
    )
    events.emit_identity_event(
        session,
        events.RESPONSE_REQUESTED,
        ticket_id=ticket.row.id,
        aggregate_id=str(run.id),
        actor_id=principal.user_id,
        verb="requested",
        object_=f"{action.title} for {body.user_id}",
        entity_ref=user_entity_id(body.user_id),
        payload={
            "userId": body.user_id,
            "action": body.action.value,
            "actionId": action.id,
            "runId": str(run.id),
            "status": run.status.value,
            "approvalsNeeded": needed,
        },
    )
    await session.flush()
    return ResponseOutcome(
        ticket_id=ticket.row.id, user_id=body.user_id, runs=await describe_runs(session, [run])
    )


async def request_temporary_removal(
    session: AsyncSession,
    principal: Principal,
    body: TemporaryRemovalCreate,
    now: datetime,
    deferrer: Deferrer,
) -> ResponseOutcome:
    """Take a user out of groups while the incident is open. The reconciler restores the
    memberships once the incident is resolved, with the original request ticket."""
    ticket = await _incident(session, principal, body.ticket_id, now)
    await _require_user(session, body.user_id)
    groups = await load_groups(session, list(body.group_ids))
    records: list[MembershipRecord] = []
    for group_id in body.group_ids:
        record = await load_membership(session, body.user_id, group_id, for_update=True)
        if record is None or record.data.state is not MembershipState.ACTIVE:
            raise conflict(
                "not_active",
                "The user is not an active member of this group",
                groupId=group_id,
                state=None if record is None else record.data.state.value,
            )
        records.append(record)
    plans: list[tuple[MembershipRecord, IdentityAction, IdentityParams, int]] = []
    for record in records:
        action = membership_action(record.data.directory, add=False)
        params = membership_params(
            record.data, groups.get(record.data.group_id), ticket_id=ticket.row.id
        )
        plans.append(
            (record, action, params, _approvals_needed(principal, action, params, ticket, now))
        )
    await ensure_caller(session, principal)
    runs = []
    for record, action, params, needed in plans:
        run = await create_run(
            session,
            RunRequest(
                action=action,
                params=params,
                ticket_id=ticket.row.id,
                requested_by=principal.user_id,
                approvals_needed=needed,
            ),
            now,
            deferrer,
        )
        runs.append(run)
        record.save(
            record.data.model_copy(
                update={
                    "state": MembershipState.SUSPENDING,
                    "pending": Pending(
                        operation=Operation.SUSPEND,
                        ticket_id=ticket.row.id,
                        run_ids=[str(run.id)],
                        requested_by=principal.user_id,
                    ),
                    "temporary_removal": StoredRemoval(
                        incident_ticket_id=ticket.row.id,
                        requested_by=principal.user_id,
                        requested_at=now,
                        reason=body.reason,
                    ),
                    "updated_at": now,
                }
            )
        )
    names = ", ".join(r.data.group_name for r in records)
    events.emit_identity_event(
        session,
        events.TEMPORARY_REMOVAL_REQUESTED,
        ticket_id=ticket.row.id,
        aggregate_id=user_entity_id(body.user_id),
        actor_id=principal.user_id,
        verb="temporarily removed",
        object_=f"{body.user_id} from {names} until this incident is resolved",
        entity_ref=user_entity_id(body.user_id),
        payload={
            "userId": body.user_id,
            "groupIds": [r.data.group_id for r in records],
            "membershipIds": [r.row.id for r in records],
            "runIds": [str(r.id) for r in runs],
            "statuses": [r.status.value for r in runs],
        },
    )
    await session.flush()
    return ResponseOutcome(
        ticket_id=ticket.row.id,
        user_id=body.user_id,
        runs=await describe_runs(session, runs),
        memberships=await views.memberships(session, principal, records, now),
    )


async def decide_run(
    session: AsyncSession,
    principal: Principal,
    run_id: UUID,
    decision: ApprovalDecision,
    note: str,
    now: datetime,
    deferrer: Deferrer,
) -> IdentityActionRun:
    """One four-eyes step of an identity run (VS-011 rules). The last approval queues it."""
    rows = await load_runs(session, [str(run_id)], for_update=True)
    row = rows.get(str(run_id))
    if row is None:
        raise not_found("Action run")
    ticket = await require_readable(session, principal, row.ticket_id, now)
    action = ACTIONS.get(row.action_id)
    if action is None:
        raise conflict("unknown_action", "Not an identity action")
    approvals = await approval_rows(session, [str(run_id)])
    records = tuple(
        ApprovalRecord(
            step=a.step, approver_id=a.approver_id, approved=a.decision is ApprovalDecision.APPROVE
        )
        for a in approvals
        if a.approver_id is not None and a.decision is not None
    )
    resource = action_run_resource(run_contract(row), action.definition(), ticket.model)
    allowed = can(principal, Action.ACTION_RUN_DECIDE, resource, Context(records))
    if not allowed:
        if allowed.reason in CONFLICT_REASONS:
            raise conflict(
                allowed.reason.value, "This run cannot be decided now", status=row.status.value
            )
        raise forbidden(allowed.reason.value)
    pending = next((a for a in approvals if a.step == allowed.step and a.decision is None), None)
    if pending is None:
        raise conflict(Reason.ALREADY_DECIDED.value, "No open approval step")
    await ensure_caller(session, principal)
    pending.approver_id = principal.user_id
    pending.decision = decision
    pending.decided_at = now
    pending.note = note
    approve = decision is ApprovalDecision.APPROVE
    if not approve:
        row.status = ActionRunStatus.REJECTED
        row.finished_at = now
    elif all(a.decision is ApprovalDecision.APPROVE for a in approvals):
        row.status = ActionRunStatus.QUEUED
        row.approved_by = principal.user_id
    await session.flush()
    if row.status is ActionRunStatus.QUEUED:
        await deferrer(session, row.id)
    target = row.targets[0] if row.targets else row.ticket_id
    events.emit_identity_event(
        session,
        events.RUN_DECIDED,
        ticket_id=row.ticket_id,
        aggregate_id=str(row.id),
        actor_id=principal.user_id,
        verb="approved" if approve else "rejected",
        object_=f"{action.title} for {target} (step {pending.step} of {len(approvals)})",
        payload={
            "runId": str(row.id),
            "actionId": row.action_id,
            "decision": decision.value,
            "step": pending.step,
            "stepsRequired": len(approvals),
            "status": row.status.value,
        },
    )
    await session.flush()
    [described] = await describe_runs(session, [row])
    return described


async def get_user(
    session: AsyncSession, principal: Principal, user_id: str, now: datetime
) -> UserIdentity:
    require_reader(principal)
    user = await load_user(session, user_id)
    if user is None:
        raise not_found("User")
    records = await find_memberships(session, attr("userId") == user_id)
    items = await views.memberships(session, principal, records, now)
    return views.user(user_id, user.display_name, user_identity(user), items)


async def group_members(
    session: AsyncSession, principal: Principal, group_id: str, now: datetime
) -> tuple[GroupInfo, list[Membership]]:
    require_reader(principal)
    group = await load_group(session, group_id)
    if group is None:
        raise not_found("Group")
    records = await find_memberships(session, attr("groupId") == group_id)
    return group, await views.memberships(session, principal, records, now)


async def ticket_runs(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> list[IdentityActionRun]:
    """The identity runs of a ticket, answered exactly as ``listActionRuns`` answers: run
    parameters, results and approval notes cannot be masked, so a masked read of a ``cid``
    ticket gets 404 (NFR-07, AN-107)."""
    require_reader(principal)
    await require_readable(session, principal, ticket_id, now, unmasked=True)
    return await describe_runs(session, await runs_of_ticket(session, ticket_id))
