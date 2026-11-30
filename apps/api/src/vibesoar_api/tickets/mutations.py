"""Ticket mutations. Each one checks the policy, changes the rows and emits one event.

Order inside a mutation: lock the row (``FOR UPDATE``), check read access (404), check
the action (403), validate the change (409 or 422), write, emit exactly one event. A
request that changes nothing emits nothing.
"""

from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import delete, func, select
from sqlalchemy import update as sql_update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit import Outcome, SensitiveResource, record_read
from vibesoar_api.authz import authorize, authorize_reclassification
from vibesoar_api.config_runtime import deciding, policy_of, submission_label
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import events, sla
from vibesoar_api.tickets.service import (
    LoadedTicket,
    load,
    masked_for,
    require_readable,
    require_view,
)
from vibesoar_contracts.content_tests import CANARY_TEAM_ID
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalSubjectType,
    Classification,
    ErrorCode,
    Priority,
    TicketType,
)
from vibesoar_contracts.ids import TICKET_PREFIX
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_contracts.legal_holds import LegalHoldObjectKind
from vibesoar_contracts.tickets import (
    AssignRequest,
    InvalidTransitionDetails,
    SlaTarget,
    TicketCreate,
    TicketDecisionRequest,
    TicketUpdate,
    TransitionRequest,
)
from vibesoar_contracts.workflows import allowed_next_states, workflow_for
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import AssignmentGroup as GroupRow
from vibesoar_db.models import ExceptionDetailsRow, GroupMember, ticket_number_seq
from vibesoar_db.models import Service as ServiceRow
from vibesoar_db.models import ServiceInstance as InstanceRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketService as TicketServiceRow
from vibesoar_db.models import TicketSlaClock as ClockRow
from vibesoar_db.models import TicketTag as TagRow
from vibesoar_db.models import User as UserRow
from vibesoar_layers.retention import LEGAL_HOLD, held
from vibesoar_policy import Action, Context, Reason, Resource, ResourceKind, TicketView, can
from vibesoar_policy.classification import rank
from vibesoar_policy.four_eyes import ApprovalStatus, requirement_for_request, status
from vibesoar_policy.model import ApprovalRecord, awaiting_decision
from vibesoar_policy.sla import vulnerability_due_at
from vibesoar_policy.testing import sla_applies

APPROVED = "approved"
REJECTED = "rejected"
MAX_APPROVAL_NOTE = 2000
"""``approvals.note`` holds at most this many characters."""

SYSTEM_TEAM = "system_team"
"""422 reason: the system team ``knots-canary`` takes no work items from people."""

CONFLICT_REASONS = frozenset({Reason.NOT_WAITING, Reason.ALREADY_DECIDED, Reason.NOT_APPROVABLE})
"""Decision denials that depend on the ticket's state, not on the caller: 409."""


@dataclass(frozen=True)
class TransitionEvent:
    """The event a guard's module records for this step in place of ``ticket.transitioned``
    (AN-059: ``breach.closed``), so the step still has one activity entry and one audit
    record. ``payload`` holds ids, enums, counts and hashes only; the core adds
    ``fromState``, ``toState``, ``slaMet`` and the note as for ``ticket.transitioned``."""

    event_type: str
    payload: dict[str, JsonValue]


type TransitionGuard = Callable[
    [AsyncSession, Principal, LoadedTicket, str, datetime], Awaitable[TransitionEvent | None]
]
"""Checks a ``transitionTicket`` of a ticket type whose workflow conditions are code of
their own module (``session, principal, ticket, to_state, now``); raises ``ApiError`` to
refuse. It runs after the workflow allowed the step and before anything is written. It
may name the step's event (:class:`TransitionEvent`); ``None`` keeps ``ticket.transitioned``."""

GUARDED_TYPES: Final = frozenset({TicketType.DATA_BREACH})
"""Types whose transitions need their module's guard (ADR 0028 PD1: the breach workflow's
conditions are ``vibesoar_api.breaches``). Without a registered guard every transition of
such a type is refused (fail closed)."""
_TRANSITION_GUARDS: dict[TicketType, TransitionGuard] = {}

FIXED_TEAM_TYPES: Final = frozenset({TicketType.DATA_BREACH})
"""Types whose assignment group never changes after creation (AN-046, ADR 0028 PD7): a
breach is created in its controller's DPO team, and that team alone reveals its CID
(``revealByTicketType``), so moving it to another group, whoever asks, is refused (409
``breach_team_fixed``). Assigning a person within the team still works. ``assignTicket``
is the only path that changes the group of an existing ticket."""
BREACH_TEAM_FIXED: Final = "breach_team_fixed"
MASKED_FIELD: Final = "masked_field"
"""403 reason (AN-085, NFR-07): the change names a field the caller reads masked. It is
refused before the sent value is compared with the stored one, the same for every value,
so neither the answer nor a recorded change tells whether the value was the current one."""
ASSIGNMENT_FIELDS: Final = frozenset({"assignmentGroupId", "assigneeId"})
"""What ``assignTicket`` reads of the ticket: the team (an assignee must be a member) and
the assignee (an unchanged assignment is no change)."""
UPDATE_OPERATION: Final = "updateTicket"
ASSIGN_OPERATION: Final = "assignTicket"
UPDATE_REFUSED: Final = "update"
"""Verb of the audit-only ``denied`` record of a masked ``updateTicket``: ``ticket.update``
(the action refused; a change is ``ticket.updated``)."""
ASSIGN_REFUSED: Final = "assign"
"""Verb of the audit-only ``denied`` record of a masked ``assignTicket``: ``ticket.assign``
(the action refused; a change is ``ticket.assigned``)."""


def register_transition_guard(ticket_type: TicketType, guard: TransitionGuard) -> None:
    """Called once by the owning module when it is imported (app discovery)."""
    if ticket_type not in GUARDED_TYPES:
        msg = f"{ticket_type.value} has no guarded workflow"
        raise ValueError(msg)
    _TRANSITION_GUARDS[ticket_type] = guard


async def refuse_masked(
    session: AsyncSession,
    principal: Principal,
    ticket: LoadedTicket,
    fields: Iterable[str],
    *,
    operation: str,
    verb: str,
    request: Request | None,
) -> None:
    """403 ``masked_field`` when ``fields`` names a field the caller reads masked.

    The refusal is committed as one audit-only ``denied`` record before the error leaves
    (``ticket.<verb>`` on the ticket: ``operation``, the status, the code, the reason and
    the masked field names; never a stored or a sent value; no activity entry), so an
    auditor sees an uncleared caller probing a masked ticket (AN-106, NFR-06, NFR-07).
    Every caller of the masked refusal goes through here (``updateTicket``,
    ``assignTicket``, ``addTicketTag``, ``removeTicketTag``), so none can refuse without
    the record. Nothing is logged. Each caller runs it before it writes anything, so the
    commit carries the refusal record only and ends the ticket's row lock."""
    touched = sorted(masked_for(principal, ticket) & frozenset(fields))
    if not touched:
        return
    error = ApiError(
        403,
        ErrorCode.FORBIDDEN,
        "A field you read masked cannot be changed",
        {"reason": MASKED_FIELD, "fields": list[JsonValue](touched)},
    )
    details: dict[str, JsonValue] = {
        "operation": operation,
        "status": error.status,
        "code": error.code.value,
        **error.details,
    }
    await record_read(
        session,
        principal,
        SensitiveResource.TICKET,
        ticket.row.id,
        request=request,
        verb=verb,
        outcome=Outcome.DENIED,
        details=details,
    )
    raise error


def _invalid(field: str, message: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, {"field": field})


def refuse_system_team(group_id: str | None) -> None:
    """``knots-canary`` holds canary items only and is never a queue (LIVE L9). Nobody
    may file or move a work item there: it would vanish from every queue (security review
    LR-5). 422 ``system_team``; the database refuses it at commit too (migration 0015)."""
    if group_id == CANARY_TEAM_ID:
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "The KNOTS canary team takes no work items",
            {"field": "assignmentGroupId", "reason": SYSTEM_TEAM},
        )


async def _group(session: AsyncSession, group_id: str) -> GroupRow:
    refuse_system_team(group_id)
    group = await session.scalar(select(GroupRow).where(GroupRow.id == group_id))
    if group is None:
        raise _invalid("assignmentGroupId", "Unknown assignment group")
    return group


async def _check_assignee(session: AsyncSession, user_id: str, group_id: str) -> None:
    """The assignee must be an active member of the assignment group."""
    member = await session.scalar(
        select(func.count())
        .select_from(GroupMember)
        .join(UserRow, UserRow.id == GroupMember.user_id)
        .where(
            GroupMember.group_id == group_id,
            GroupMember.user_id == user_id,
            UserRow.active.is_(True),
        )
    )
    if not member:
        raise _invalid("assigneeId", "Assignee is not an active member of the assignment group")


async def ensure_caller(session: AsyncSession, principal: Principal) -> None:
    """Add the caller to the user directory cache if missing (foreign keys need it)."""
    name = (principal.display_name or principal.user_id)[:200]
    await session.execute(
        insert(UserRow).values(id=principal.user_id, display_name=name).on_conflict_do_nothing()
    )


async def _policy_for(
    session: AsyncSession, ticket_type: TicketType, priority: Priority, explicit: str | None
) -> tuple[str, list[SlaTarget]] | None:
    """The named policy (422 if this ticket type may not have it), else the policy for
    ``priority`` of the ticket type: the loaded ``sla`` version decides, before it the
    table (``sla.select_policy``). A request never gets incident clocks and an incident
    never request clocks."""
    try:
        return await sla.select_policy(session, ticket_type, priority, explicit)
    except sla.UnknownPolicyError:
        raise _invalid(
            "slaPolicyId", "Unknown or invalid SLA policy for this ticket type"
        ) from None


async def _tags(session: AsyncSession, ticket_id: str) -> list[str]:
    return list(await session.scalars(select(TagRow.tag_id).where(TagRow.ticket_id == ticket_id)))


async def _add_clocks(
    session: AsyncSession,
    ticket_id: str,
    start: datetime,
    targets: list[SlaTarget],
    skip: frozenset[str] = frozenset(),
) -> None:
    """Every clock the API plans goes through here: none for a ``testing`` item
    (``sla_applies``, LIVE L9, security review LR-13)."""
    if not sla_applies(await _tags(session, ticket_id)):
        return
    for clock in sla.plan(start, (t for t in targets if t.name not in skip)):
        session.add(ClockRow(ticket_id=ticket_id, name=clock.name, due_at=clock.due_at))


async def _stop_clocks(
    session: AsyncSession, ticket: TicketRow, state: str, now: datetime
) -> list[str]:
    """Mark the clocks the new state meets. Returns their names."""
    initial = workflow_for(ticket.type).initial_state
    met: list[str] = []
    clocks = await session.scalars(
        select(ClockRow).where(ClockRow.ticket_id == ticket.id, ClockRow.met_at.is_(None))
    )
    for clock in clocks:
        if sla.stops_clock(clock.name, state, initial):
            clock.met_at = now
            clock.breached = now > clock.due_at
            met.append(clock.name)
    return sorted(met)


async def _service_hosts(
    session: AsyncSession, service_ids: list[str]
) -> list[tuple[Environment, ServiceCriticality]]:
    """(environment, criticality) of every instance of the services."""
    rows = await session.execute(
        select(InstanceRow.environment, ServiceRow.criticality)
        .join(ServiceRow, ServiceRow.id == InstanceRow.service_id)
        .where(InstanceRow.service_id.in_(service_ids))
    )
    return [(Environment(env), ServiceCriticality(crit)) for env, crit in rows]


async def create(
    session: AsyncSession,
    principal: Principal,
    body: TicketCreate,
    now: datetime,
    *,
    parent: LoadedTicket | None = None,
) -> str:
    """Create a ticket (or a child of ``parent``) and return its new ID.

    The requester is always the caller (NFR-05): filing "for" a colleague would let an
    approver approve their own request, and delegations are not modelled. A child never
    holds less protected data than its parent. A vulnerability without a due date gets
    the remediation SLA of the strictest instance of the affected services (ADR 0013).
    """
    requester = body.requester_id or principal.user_id
    if requester != principal.user_id:
        raise ApiError(
            403,
            ErrorCode.FORBIDDEN,
            "The requester must be the caller",
            {"reason": "requester_must_be_caller"},
        )
    classification = body.classification
    parent_id = body.parent_id
    if parent is not None:
        if parent_id is not None and parent_id != parent.model.id:
            raise _invalid("parentId", "parentId does not match the parent ticket")
        parent_id = parent.model.id
        if rank(parent.model.classification) > rank(classification):
            classification = parent.model.classification
    elif parent_id is not None:
        found = await load(session, parent_id, now)
        if found is None or not can(principal, Action.TICKET_READ, found.resource):
            raise _invalid("parentId", "Unknown parent ticket")

    workflow = workflow_for(body.type)
    authorize(
        principal,
        Action.TICKET_CREATE,
        Resource(
            kind=ResourceKind.TICKET,
            ticket_type=body.type,
            state=workflow.initial_state,
            classification=classification,
            assignment_group_id=body.assignment_group_id,
            assignee_id=body.assignee_id,
            requester_id=requester,
            creator_id=principal.user_id,
        ),
    )
    await _group(session, body.assignment_group_id)
    if body.assignee_id is not None:
        await _check_assignee(session, body.assignee_id, body.assignment_group_id)
    service_ids = sorted(set(body.service_ids))
    if service_ids:
        known = await session.scalar(
            select(func.count()).select_from(ServiceRow).where(ServiceRow.id.in_(service_ids))
        )
        if known != len(service_ids):
            raise _invalid("serviceIds", "Unknown service")
    due_at = body.due_at
    if due_at is None and body.type is TicketType.VULNERABILITY and service_ids:
        due_at = vulnerability_due_at(now, await _service_hosts(session, service_ids))
    policy = await _policy_for(session, body.type, body.priority, body.sla_policy_id)
    await ensure_caller(session, principal)

    number = await session.scalar(select(ticket_number_seq.next_value()))
    ticket_id = f"{TICKET_PREFIX[body.type]}-{number}"
    session.add(
        TicketRow(
            id=ticket_id,
            type=body.type,
            title=body.title,
            description_md=body.description_md,
            state=workflow.initial_state,
            priority=body.priority,
            classification=classification,
            cid_fields=[],
            assignment_group_id=body.assignment_group_id,
            assignee_id=body.assignee_id,
            requester_id=requester,
            created_by=principal.user_id,
            parent_id=parent_id,
            sla_policy_id=None if policy is None else policy[0],
            discovered_at=now if body.type is TicketType.INCIDENT else None,
            created_at=now,
            due_at=due_at,
        )
    )
    await session.flush()
    if service_ids:
        await session.execute(
            insert(TicketServiceRow).values(
                [{"ticket_id": ticket_id, "service_id": sid} for sid in service_ids]
            )
        )
    if policy is not None:
        await _add_clocks(session, ticket_id, now, policy[1])
    payload: dict[str, JsonValue] = {
        "type": body.type.value,
        "state": workflow.initial_state,
        "priority": body.priority.value,
        "classification": classification.value,
        "assignmentGroupId": body.assignment_group_id,
        "assigneeId": body.assignee_id,
        "parentId": parent_id,
        "slaPolicyId": None if policy is None else policy[0],
        "dueAt": None if due_at is None else due_at.isoformat(),
        "serviceIds": list(service_ids),
    }
    events.emit_ticket_event(session, events.CREATED, ticket_id, principal.user_id, payload)
    await session.flush()
    return ticket_id


async def update(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    body: TicketUpdate,
    now: datetime,
    *,
    request: Request | None = None,
) -> None:
    """Change a ticket's title, description, priority or classification.

    ``request`` gives the masked refusal's audit record its source address.

    A legal hold freezes the work item's record (ADR 0029 IR7): its title and description
    are kept as they were at the order, since the earlier text is stored nowhere else; the
    work goes on in comments, which keep their versions (AN-090). A downgrade needs an
    approved reclassification (data owner, four-eyes); the contract has no route to
    propose one yet, so no approvals exist and it is refused with 403. When an incident's
    classification rises, the insider cases it triggered (only an incident is a trigger)
    rise with it in this transaction, in system scope (AN-054): no generic route reaches a
    case, and a case is never lowered.
    """
    ticket = await require_readable(session, principal, ticket_id, now, for_update=True)
    await refuse_masked(
        session,
        principal,
        ticket,
        (
            name
            for name, sent in (
                ("title", body.title),
                ("descriptionMd", body.description_md),
                ("priority", body.priority),
            )
            if sent is not None
        ),
        operation=UPDATE_OPERATION,
        verb=UPDATE_REFUSED,
        request=request,
    )
    row = ticket.row
    changed: list[str] = []
    payload: dict[str, JsonValue] = {}
    if body.title is not None and body.title != row.title:
        changed.append("title")
    if body.description_md is not None and body.description_md != row.description_md:
        changed.append("descriptionMd")
    if body.priority is not None and body.priority is not row.priority:
        changed.append("priority")
        payload |= {"previousPriority": row.priority.value, "priority": body.priority.value}
    reclassify = body.classification is not None and body.classification is not row.classification
    if changed:
        authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    if {"title", "descriptionMd"} & set(changed) and await held(
        session, LegalHoldObjectKind.TICKET, [row.id]
    ):
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "The work item is under legal hold: its title and description stay as they are",
            {"reason": LEGAL_HOLD},
        )
    if reclassify and body.classification is not None:
        no_proposed_approvals = ()
        await authorize_reclassification(
            session, principal, ticket.resource, body.classification, no_proposed_approvals
        )
        changed.append("classification")
        payload |= {
            "previousClassification": row.classification.value,
            "classification": body.classification.value,
        }
    if not changed:
        return

    if body.title is not None:
        row.title = body.title
    if body.description_md is not None:
        row.description_md = body.description_md
    raised: Classification | None = None
    if reclassify and body.classification is not None:
        if rank(body.classification) > rank(row.classification):
            raised = body.classification
        row.classification = body.classification
        if body.classification is not Classification.CID:
            row.cid_fields = []
    if body.priority is not None and body.priority is not row.priority:
        row.priority = body.priority
        replanned = await _replan_sla(session, row, body.priority)
        if replanned is not None:
            payload["slaPolicyId"] = replanned
    row.updated_at = now
    payload["fields"] = list(changed)
    events.emit_ticket_event(session, events.UPDATED, row.id, principal.user_id, payload)
    await session.flush()
    if raised is not None and row.type is TicketType.INCIDENT:
        from vibesoar_api.insider_cases.follow import raise_cases_of

        await raise_cases_of(session, row.id, raised, raised_by=principal.user_id, now=now)


async def _replan_sla(session: AsyncSession, row: TicketRow, priority: Priority) -> str | None:
    """A new priority switches to that priority's policy; open clocks restart from
    ``createdAt`` with the new targets, met clocks stay. Returns the new policy id. A
    ``testing`` item never gets a policy or clocks (LR-13)."""
    if not sla_applies(await _tags(session, row.id)):
        return None
    policy = await _policy_for(session, row.type, priority, None)
    if policy is None or policy[0] == row.sla_policy_id:
        return None
    met = frozenset(
        await session.scalars(
            select(ClockRow.name).where(ClockRow.ticket_id == row.id, ClockRow.met_at.is_not(None))
        )
    )
    await session.execute(
        delete(ClockRow).where(ClockRow.ticket_id == row.id, ClockRow.met_at.is_(None))
    )
    row.sla_policy_id = policy[0]
    await _add_clocks(session, row.id, row.created_at, policy[1], skip=met)
    return policy[0]


async def release_assignments(session: AsyncSession, ticket_id: str) -> None:
    """A request no longer waits for approval: the routed steps nobody decided are no
    longer assigned (security review L5), so their assignees stop being named on it.
    The schema keeps undecided rows without approver and decision; only ``assigned_to``
    is cleared. Decided rows stay as they are."""
    await session.execute(
        sql_update(ApprovalRow)
        .where(
            ApprovalRow.subject_type == ApprovalSubjectType.TICKET,
            ApprovalRow.subject_id == ticket_id,
            ApprovalRow.decision.is_(None),
            ApprovalRow.assigned_to.is_not(None),
        )
        .values(assigned_to=None)
    )


def transition_targets(ticket_type: TicketType, state: str) -> list[str]:
    """Next states reachable through ``transitionTicket``.

    From the state that waits for a decision (``waiting_for_approval``, or ``assessing``
    for a security exception) ``rejected`` is only reachable through a decision, and
    ``approved`` too unless the ticket type needs no approval at all (leavers), so
    four-eyes cannot be skipped.
    """
    requirement = requirement_for_request(ticket_type)
    needs_decision = requirement is None or bool(requirement.steps)
    blocked = {REJECTED, APPROVED} if needs_decision else {REJECTED}
    if not awaiting_decision(ticket_type, state):
        blocked = set()
    return [s for s in allowed_next_states(ticket_type, state) if s not in blocked]


async def transition(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    body: TransitionRequest,
    now: datetime,
) -> None:
    """Move a ticket to ``body.to_state``. A request submitted for a decision records the
    RBAC version at submission, for the approvals in flight (CF-021, CF-T13)."""
    ticket = await require_readable(session, principal, ticket_id, now, for_update=True)
    authorize(principal, Action.TICKET_TRANSITION, ticket.resource)
    row = ticket.row
    allowed = transition_targets(row.type, row.state)
    if body.to_state not in allowed:
        raise ApiError(
            409,
            ErrorCode.INVALID_TRANSITION,
            "Transition not allowed",
            InvalidTransitionDetails(
                from_state=row.state, to_state=body.to_state, allowed_next_states=allowed
            ).model_dump(mode="json", by_alias=True),
        )
    replaced: TransitionEvent | None = None
    if row.type in GUARDED_TYPES:
        guard = _TRANSITION_GUARDS.get(row.type)
        if guard is None:
            raise ApiError(
                409,
                ErrorCode.CONFLICT,
                "This workflow's conditions are not available",
                {"reason": "transition_guard_missing"},
            )
        replaced = await guard(session, principal, ticket, body.to_state, now)
    from_state = row.state
    row.state = body.to_state
    row.updated_at = now
    submitted_for_decision = awaiting_decision(row.type, body.to_state) and not awaiting_decision(
        row.type, from_state
    )
    if submitted_for_decision:
        row.policy_version = submission_label()
    if awaiting_decision(row.type, from_state) and not awaiting_decision(row.type, body.to_state):
        await release_assignments(session, row.id)
    met = await _stop_clocks(session, row, body.to_state, now)
    payload: dict[str, JsonValue] = {
        "fromState": from_state,
        "toState": body.to_state,
        "slaMet": list(met),
        **events.note_fields(body.note_md, row.classification),
    }
    if replaced is None:
        events.emit_ticket_event(session, events.TRANSITIONED, row.id, principal.user_id, payload)
    else:
        merged: dict[str, JsonValue] = {**replaced.payload, **payload}
        events.emit_ticket_event(session, replaced.event_type, row.id, principal.user_id, merged)
    await session.flush()


async def assign(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    body: AssignRequest,
    now: datetime,
    *,
    request: Request | None = None,
) -> None:
    """Assign or reassign. Moving to another group without a named assignee clears it.
    ``request`` gives the masked refusal's audit record its source address."""
    ticket = await require_readable(session, principal, ticket_id, now, for_update=True)
    authorize(principal, Action.TICKET_ASSIGN, ticket.resource)
    await refuse_masked(
        session,
        principal,
        ticket,
        ASSIGNMENT_FIELDS,
        operation=ASSIGN_OPERATION,
        verb=ASSIGN_REFUSED,
        request=request,
    )
    row = ticket.row
    group_id = body.assignment_group_id or row.assignment_group_id
    group = await _group(session, group_id)
    moved = group_id != row.assignment_group_id
    if moved and row.type in FIXED_TEAM_TYPES:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "A breach stays with its controller's DPO team",
            {"reason": BREACH_TEAM_FIXED},
        )
    assignee: str | None
    if body.assignee_id is not None:
        await _check_assignee(session, body.assignee_id, group_id)
        assignee = body.assignee_id
    else:
        assignee = None if moved else row.assignee_id
    if not moved and assignee == row.assignee_id:
        return

    payload: dict[str, JsonValue] = {
        "assignmentGroupId": group_id,
        "assigneeId": assignee,
        "previousAssignmentGroupId": row.assignment_group_id,
        "previousAssigneeId": row.assignee_id,
    }
    if moved:
        payload |= {"verb": "moved this ticket to", "object": group.name}
    row.assignment_group_id = group_id
    row.assignee_id = assignee
    row.updated_at = now
    events.emit_ticket_event(session, events.ASSIGNED, row.id, principal.user_id, payload)
    await session.flush()


async def _approvable_exception(
    session: AsyncSession, ticket_id: str, now: datetime, *, approving: bool
) -> ExceptionDetailsRow | None:
    """The details of a security exception being decided. Approving needs recorded
    details whose expiry still lies ahead (``409 details_missing``, ``expiry_passed``)."""
    details = await session.scalar(
        select(ExceptionDetailsRow)
        .where(ExceptionDetailsRow.ticket_id == ticket_id)
        .with_for_update()
    )
    if not approving:
        return details
    if details is None:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "Record the risk owner, risk statement, controls and expiry before approving",
            {"reason": "details_missing"},
        )
    if details.expires_at <= now:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "The expiry has passed; move it before approving",
            {"reason": "expiry_passed"},
        )
    return details


async def _require_sod_assessed(session: AsyncSession, ticket_id: str, now: datetime) -> None:
    """Refuse the decision while KNOTS Simple Identity Governance is still assessing the
    SoD (SM-012). The import is local: the identity package imports this module at load."""
    from vibesoar_api.identity.decisions import require_sod_assessed

    await require_sod_assessed(session, ticket_id, now)


async def decide(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    body: TicketDecisionRequest,
    now: datetime,
) -> TicketView:
    """Approve or reject the next approval step of a request ticket (VS-011 four-eyes).

    Routed requests (KN-003, ``approvals.assigned_to``): the step assignees come from
    :func:`~vibesoar_api.tickets.service.hydrate`, so the policy lets exactly those
    people decide, in order, and the same requirement decides the outcome here. A
    routed approver who reads the ticket only in the requester view (an ``employee``
    line manager) may decide it; the pending row of the step is filled, not duplicated.
    Approvals in flight (CF-021, CF-T13) are decided under the stricter of the rules at
    submission and now. An access request waits until KNOTS Simple Identity Governance has
    assessed its SoD (SM-012). Approving a security exception starts the 12 months of its
    acceptance (KN-016).
    Returns the caller's view of the ticket.
    """
    ticket, view = await require_view(
        session, principal, ticket_id, now, for_update=True, requester_view=True
    )
    row = ticket.row
    with deciding(await policy_of(session, row.policy_version)):
        requirement = requirement_for_request(row.type, ticket.resource.step_assignees)
        decision = can(principal, Action.TICKET_DECIDE, ticket.resource, Context(ticket.approvals))
    if not decision:
        if decision.reason in CONFLICT_REASONS:
            raise ApiError(
                409,
                ErrorCode.CONFLICT,
                "This ticket cannot be decided now",
                {"reason": decision.reason.value, "state": row.state},
            )
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": decision.reason.value})
    if requirement is None or decision.step is None or row.requester_id is None:
        raise ApiError(409, ErrorCode.CONFLICT, "This ticket cannot be decided now")
    if len(body.note_md) > MAX_APPROVAL_NOTE:
        raise _invalid("noteMd", f"An approval note holds at most {MAX_APPROVAL_NOTE} characters")

    if row.type is TicketType.ACCESS_REQUEST:
        await _require_sod_assessed(session, row.id, now)
    approve = body.decision is ApprovalDecision.APPROVE
    exception = (
        await _approvable_exception(session, row.id, now, approving=approve)
        if row.type is TicketType.SECURITY_EXCEPTION
        else None
    )
    await ensure_caller(session, principal)
    pending = await session.scalar(
        select(ApprovalRow)
        .where(
            ApprovalRow.subject_type == ApprovalSubjectType.TICKET,
            ApprovalRow.subject_id == row.id,
            ApprovalRow.step == decision.step,
            ApprovalRow.decision.is_(None),
            ApprovalRow.assigned_to == principal.user_id,
        )
        .order_by(ApprovalRow.created_at)
        .limit(1)
        .with_for_update()
    )
    if pending is not None:
        pending.approver_id = principal.user_id
        pending.decision = body.decision
        pending.note = body.note_md
        pending.decided_at = now
    else:
        session.add(
            ApprovalRow(
                subject_type=ApprovalSubjectType.TICKET,
                subject_id=row.id,
                step=decision.step,
                requested_by=row.requester_id,
                approver_group_id=row.assignment_group_id,
                approver_id=principal.user_id,
                decision=body.decision,
                note=body.note_md,
                decided_at=now,
            )
        )
    records = (
        *ticket.approvals,
        ApprovalRecord(step=decision.step, approver_id=principal.user_id, approved=approve),
    )
    outcome = status(requirement, records)
    from_state = row.state
    if outcome is ApprovalStatus.REJECTED:
        row.state = REJECTED
    elif outcome is ApprovalStatus.APPROVED:
        row.state = APPROVED
        if exception is not None:
            exception.approved_at = now
    row.updated_at = now
    if not awaiting_decision(row.type, row.state):
        await release_assignments(session, row.id)
    met = await _stop_clocks(session, row, row.state, now) if row.state != from_state else []
    total = requirement.approvals_needed
    payload: dict[str, JsonValue] = {
        "verb": "approved" if approve else "rejected",
        "object": f"approval step {decision.step} of {total}",
        "decision": body.decision.value,
        "step": decision.step,
        "stepsRequired": total,
        "approvalStatus": outcome.value,
        "fromState": from_state,
        "toState": row.state,
        "slaMet": list(met),
        **events.note_fields(body.note_md, row.classification),
    }
    events.emit_ticket_event(session, events.DECIDED, row.id, principal.user_id, payload)
    await session.flush()
    return view
