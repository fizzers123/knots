"""Legal holds (ADR 0029 IR7): order, external hold tasks, the four-eyes release, the list.

Who (``vibesoar_policy``, ``can()`` on ``insider.hold_resource``): ``legal_hold.order``,
``.task`` and ``.release_request`` for a ``legal_counsel``; ``legal_hold.read`` for a
``legal_counsel`` and ``auditor``; ``legal_hold.release_decide`` through the steps of the
active ``rbac`` version's ``legalHolds.release`` (a second ``legal_counsel`` of ``legal``
in the demo; the DPO is the content alternative). Baseline version 1 gives nobody any of
them (403 ``no_rule``; the release ``insider_steps_missing``).

Rules on top of the policy, each with its own reason (409 unless noted):

- ``hold_released``: a released hold takes no task, request or decision;
- ``release_pending``: one open release at a time; ``no_open_release``: nothing to decide;
- ``task_confirmed``: a task is confirmed once;
- ``release_requester`` and ``hold_orderer`` (403): the person who asked for the release
  and the person who ordered the hold never decide it. The policy says ``self_approval``
  for both; the API refuses first with its own reason, and the database refuses too
  (``ck_legal_hold_releases_four_eyes``, ``legal_hold_releases_guard``, migration 0050).

A release is a ``legal_hold_releases`` row and one ``approvals`` row (subject
``legal_hold_release``, the release's id) per decided step. A rejection ends the release
and the hold is ``active`` again; the last approval releases it (``released_at``), and the
normal retention runs from that day. The release's ``decided_by`` is the person of the
last step.

The free-text note of a confirmation and of a decision is kept by hash in the audit
record only (``legal_hold_tasks`` has no note column), and a decision's note in its
``approvals`` row.
"""

import base64
import binascii
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import Integer, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.config.insider import insider_for_release
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.legal_holds import collect, events
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import ApprovalDecision, ApprovalSubjectType, ErrorCode, TicketType
from vibesoar_contracts.ids import ticket_type_for_id
from vibesoar_contracts.legal_holds import (
    LEGAL_HOLD_ID_PATTERN,
    LegalHold,
    LegalHoldCreate,
    LegalHoldObjectKind,
    LegalHoldQuery,
    LegalHoldRelease,
    LegalHoldReleaseDecision,
    LegalHoldReleaseRequest,
    LegalHoldStatus,
    LegalHoldTask,
    LegalHoldTaskConfirm,
    LegalHoldTaskCreate,
)
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import LegalHold as HoldRow
from vibesoar_db.models import LegalHoldObject as ObjectRow
from vibesoar_db.models import LegalHoldRelease as ReleaseRow
from vibesoar_db.models import LegalHoldTask as TaskRow
from vibesoar_db.rls import system_writes
from vibesoar_policy import Action, ApprovalRecord, Context, active_policy
from vibesoar_policy.four_eyes import ApprovalStatus, status
from vibesoar_policy.insider import hold_resource


def _conflict(message: str, reason: str) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason})


def _not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Not found")


@dataclass(frozen=True)
class Loaded:
    row: HoldRow
    held: tuple[str, ...]
    release: ReleaseRow | None
    """The latest release: open, or the last decided one."""


async def _held(session: AsyncSession, hold_ids: Sequence[str]) -> dict[str, list[str]]:
    held: dict[str, list[str]] = {h: [] for h in hold_ids}
    rows = await session.execute(
        select(ObjectRow.hold_id, ObjectRow.object_id)
        .where(ObjectRow.hold_id.in_(hold_ids), ObjectRow.object_kind == "ticket")
        .order_by(ObjectRow.object_id)
    )
    for hold_id, ticket_id in rows:
        held[hold_id].append(ticket_id)
    return held


async def _counts(
    session: AsyncSession, hold_ids: Sequence[str]
) -> dict[str, dict[LegalHoldObjectKind, int]]:
    counts: dict[str, dict[LegalHoldObjectKind, int]] = {h: {} for h in hold_ids}
    rows = await session.execute(
        select(ObjectRow.hold_id, ObjectRow.object_kind, func.count())
        .where(ObjectRow.hold_id.in_(hold_ids))
        .group_by(ObjectRow.hold_id, ObjectRow.object_kind)
    )
    for hold_id, kind, count in rows:
        counts[hold_id][LegalHoldObjectKind(kind)] = int(count)
    return counts


async def _latest_releases(session: AsyncSession, hold_ids: Sequence[str]) -> dict[str, ReleaseRow]:
    """The latest release of each hold: the open one first, there is at most one."""
    rows = await session.scalars(
        select(ReleaseRow)
        .where(ReleaseRow.hold_id.in_(hold_ids))
        .order_by(
            ReleaseRow.hold_id,
            ReleaseRow.decision.is_(None).desc(),
            ReleaseRow.requested_at.desc(),
            ReleaseRow.decided_at.desc(),
        )
        .execution_options(populate_existing=True)
    )
    latest: dict[str, ReleaseRow] = {}
    for row in rows:
        latest.setdefault(row.hold_id, row)
    return latest


async def _tasks(session: AsyncSession, hold_ids: Sequence[str]) -> dict[str, list[TaskRow]]:
    tasks: dict[str, list[TaskRow]] = {h: [] for h in hold_ids}
    rows = await session.scalars(
        select(TaskRow)
        .where(TaskRow.hold_id.in_(hold_ids))
        .order_by(TaskRow.created_at, TaskRow.id)
        .execution_options(populate_existing=True)
    )
    for row in rows:
        tasks[row.hold_id].append(row)
    return tasks


def _task(row: TaskRow) -> LegalHoldTask:
    return LegalHoldTask(
        id=str(row.id),
        product=row.product,
        object_ref=row.object_ref,
        created_by=row.created_by,
        created_at=row.created_at,
        confirmed_by=row.confirmed_by,
        confirmed_at=row.confirmed_at,
        product_reference=row.product_reference,
    )


def _release(row: ReleaseRow) -> LegalHoldRelease:
    return LegalHoldRelease(
        id=str(row.id),
        requested_by=row.requested_by,
        requested_at=row.requested_at,
        reason=row.reason,
        decision=None if row.decision is None else ApprovalDecision(row.decision),
        decided_by=row.decided_by,
        decided_at=row.decided_at,
    )


async def contracts(session: AsyncSession, rows: Sequence[HoldRow]) -> list[LegalHold]:
    ids = [r.id for r in rows]
    held, counts = await _held(session, ids), await _counts(session, ids)
    releases, tasks = await _latest_releases(session, ids), await _tasks(session, ids)
    return [
        LegalHold(
            id=r.id,
            legal_reference=r.legal_reference,
            reason=r.reason,
            status=LegalHoldStatus(r.status),
            ordered_by=r.ordered_by,
            ordered_at=r.ordered_at,
            ticket_ids=held[r.id],
            object_counts=counts[r.id],
            tasks=[_task(t) for t in tasks[r.id]],
            release=None if r.id not in releases else _release(releases[r.id]),
            released_at=r.released_at,
        )
        for r in rows
    ]


async def _one(session: AsyncSession, hold: HoldRow) -> LegalHold:
    await session.flush()
    await session.refresh(hold)
    return (await contracts(session, [hold]))[0]


async def load(session: AsyncSession, hold_id: str, *, for_update: bool = False) -> Loaded:
    stmt = select(HoldRow).where(HoldRow.id == hold_id).execution_options(populate_existing=True)
    if for_update:
        stmt = stmt.with_for_update()
    row = await session.scalar(stmt)
    if row is None:
        raise _not_found()
    held = (await _held(session, [hold_id]))[hold_id]
    release = (await _latest_releases(session, [hold_id])).get(hold_id)
    return Loaded(row=row, held=tuple(held), release=release)


def _authorize(principal: Principal, action: Action, loaded: Loaded) -> None:
    open_release = loaded.release if loaded.release and loaded.release.decision is None else None
    authorize(
        principal,
        action,
        hold_resource(
            loaded.row.id,
            LegalHoldStatus(loaded.row.status),
            ordered_by=loaded.row.ordered_by,
            release_requested_by=None if open_release is None else open_release.requested_by,
        ),
    )


def covers_insider_case(loaded: Loaded) -> bool:
    """Whether the hold holds an insider case (``SEC-ITP``)."""
    return any(ticket_type_for_id(t) is TicketType.INSIDER_CASE for t in loaded.held)


def _insider_in_force(loaded: Loaded) -> None:
    """The release of a hold over an insider case starts the case's retention (IR7), so it
    needs the ``insider`` version in force: 503 ``insider_config_unavailable`` otherwise
    (AN-021). A hold over other tickets only never reads the domain. After the policy, so
    a caller who may not release learns nothing of what the hold holds."""
    insider_for_release(covers_insider_case=covers_insider_case(loaded))


def _not_released(loaded: Loaded) -> None:
    if loaded.row.status == LegalHoldStatus.RELEASED:
        raise _conflict("The hold is released", "hold_released")


async def order(
    session: AsyncSession, principal: Principal, body: LegalHoldCreate, now: datetime
) -> LegalHold:
    authorize(
        principal,
        Action.LEGAL_HOLD_ORDER,
        hold_resource("", LegalHoldStatus.ACTIVE, ordered_by=principal.user_id),
    )
    async with system_writes(session):
        await collect.known(session, body.ticket_ids)
        scope = await collect.scope(
            session,
            body.ticket_ids,
            include_children=body.include_children,
            include_links=body.include_links,
        )
        found = await collect.objects(session, scope.held)
    hold = HoldRow(
        legal_reference=body.legal_reference,
        reason=body.reason,
        ordered_by=principal.user_id,
        ordered_at=now,
    )
    session.add(hold)
    await session.flush()
    session.add_all(
        ObjectRow(hold_id=hold.id, object_kind=kind.value, object_id=object_id, ticket_id=ticket)
        for kind, object_id, ticket in found
    )
    await session.flush()
    counts = await collect.take(session, hold.id)
    payload: dict[str, JsonValue] = {
        "legalReferenceSha256": events.sha256(body.legal_reference),
        "reasonSha256": events.sha256(body.reason),
        "orderedTicketIds": list(scope.ordered),
        "objectCounts": {k.value: v for k, v in sorted(counts.items())},
        "includeChildren": body.include_children,
        "includeLinks": body.include_links,
    }
    await events.emit_on_held(
        session, events.ORDERED, hold.id, scope.held, principal.user_id, payload
    )
    return await _one(session, hold)


async def add_task(
    session: AsyncSession,
    principal: Principal,
    hold_id: str,
    body: LegalHoldTaskCreate,
    now: datetime,
) -> LegalHold:
    loaded = await load(session, hold_id, for_update=True)
    _authorize(principal, Action.LEGAL_HOLD_TASK, loaded)
    _not_released(loaded)
    task = TaskRow(
        hold_id=hold_id,
        product=body.product,
        object_ref=body.object_ref,
        created_by=principal.user_id,
        created_at=now,
    )
    session.add(task)
    await session.flush()
    await events.emit_on_held(
        session,
        events.TASK_ADDED,
        hold_id,
        loaded.held,
        principal.user_id,
        {
            "taskId": str(task.id),
            "product": body.product,
            "objectRefSha256": events.sha256(body.object_ref),
        },
    )
    return await _one(session, loaded.row)


async def confirm_task(
    session: AsyncSession,
    principal: Principal,
    hold_id: str,
    task_id: str,
    body: LegalHoldTaskConfirm,
    now: datetime,
) -> LegalHold:
    loaded = await load(session, hold_id, for_update=True)
    _authorize(principal, Action.LEGAL_HOLD_TASK, loaded)
    try:
        task_uuid = UUID(task_id)
    except ValueError as error:
        raise _not_found() from error
    task = await session.scalar(
        select(TaskRow)
        .where(TaskRow.id == task_uuid, TaskRow.hold_id == hold_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if task is None:
        raise _not_found()
    _not_released(loaded)
    if task.confirmed_at is not None:
        raise _conflict("The task is confirmed already", "task_confirmed")
    task.confirmed_by = principal.user_id
    task.confirmed_at = now
    task.product_reference = body.product_reference
    await session.flush()
    payload: dict[str, JsonValue] = {
        "taskId": str(task.id),
        "product": task.product,
        "productReferenceSha256": events.sha256(body.product_reference),
    }
    if body.note:
        payload["noteSha256"] = events.sha256(body.note)
    await events.emit_on_held(
        session, events.TASK_CONFIRMED, hold_id, loaded.held, principal.user_id, payload
    )
    return await _one(session, loaded.row)


async def request_release(
    session: AsyncSession,
    principal: Principal,
    hold_id: str,
    body: LegalHoldReleaseRequest,
    now: datetime,
) -> LegalHold:
    loaded = await load(session, hold_id, for_update=True)
    _authorize(principal, Action.LEGAL_HOLD_RELEASE_REQUEST, loaded)
    _insider_in_force(loaded)
    _not_released(loaded)
    if loaded.row.status == LegalHoldStatus.RELEASE_REQUESTED:
        raise _conflict("A release waits for its decision already", "release_pending")
    release = ReleaseRow(
        hold_id=hold_id, requested_by=principal.user_id, requested_at=now, reason=body.reason
    )
    session.add(release)
    loaded.row.status = LegalHoldStatus.RELEASE_REQUESTED.value
    await session.flush()
    await events.emit_on_held(
        session,
        events.RELEASE_REQUESTED,
        hold_id,
        loaded.held,
        principal.user_id,
        {"releaseId": str(release.id), "reasonSha256": events.sha256(body.reason)},
    )
    return await _one(session, loaded.row)


async def _decided(session: AsyncSession, release_id: UUID) -> tuple[ApprovalRecord, ...]:
    rows = await session.execute(
        select(ApprovalRow.step, ApprovalRow.approver_id, ApprovalRow.decision)
        .where(
            ApprovalRow.subject_type == ApprovalSubjectType.LEGAL_HOLD_RELEASE,
            ApprovalRow.subject_id == str(release_id),
            ApprovalRow.decision.is_not(None),
        )
        .order_by(ApprovalRow.step)
    )
    return tuple(
        ApprovalRecord(step, approver, decision is ApprovalDecision.APPROVE)
        for step, approver, decision in rows
        if approver is not None
    )


def _refuse_without_four_eyes(principal: Principal, requested_by: str, ordered_by: str) -> None:
    """Four-eyes first, with the API's own reasons (the policy and the database repeat it):
    neither who asked for the release nor who ordered the hold decides it."""
    if principal.user_id == requested_by:
        raise ApiError(
            403,
            ErrorCode.FORBIDDEN,
            "Whoever asked for the release never decides it",
            {"reason": "release_requester"},
        )
    if principal.user_id == ordered_by:
        raise ApiError(
            403,
            ErrorCode.FORBIDDEN,
            "Whoever ordered the hold never decides its release",
            {"reason": "hold_orderer"},
        )


async def decide_release(
    session: AsyncSession,
    principal: Principal,
    hold_id: str,
    body: LegalHoldReleaseDecision,
    now: datetime,
) -> LegalHold:
    """Decide the open release of a hold. When the policy allowed, the configured release
    requirement and the decision's step are both set."""
    loaded = await load(session, hold_id, for_update=True)
    _not_released(loaded)
    release = loaded.release
    if (
        loaded.row.status != LegalHoldStatus.RELEASE_REQUESTED
        or release is None
        or release.decision is not None
    ):
        raise _conflict("No release waits for a decision", "no_open_release")
    _refuse_without_four_eyes(principal, release.requested_by, loaded.row.ordered_by)
    approvals = await _decided(session, release.id)
    decision = authorize(
        principal,
        Action.LEGAL_HOLD_RELEASE_DECIDE,
        hold_resource(
            hold_id,
            LegalHoldStatus.RELEASE_REQUESTED,
            ordered_by=loaded.row.ordered_by,
            release_requested_by=release.requested_by,
        ),
        Context(approvals=approvals),
    )
    _insider_in_force(loaded)
    requirement = active_policy().legal_hold_release_requirement
    step = decision.step
    if requirement is None or step is None:
        raise _conflict("No release step is configured", "insider_steps_missing")
    approved = body.decision is ApprovalDecision.APPROVE
    session.add(
        ApprovalRow(
            subject_type=ApprovalSubjectType.LEGAL_HOLD_RELEASE,
            subject_id=str(release.id),
            step=step,
            requested_by=release.requested_by,
            approver_id=principal.user_id,
            decision=body.decision,
            note=body.note,
            created_at=now,
            decided_at=now,
        )
    )
    after = status(requirement, (*approvals, ApprovalRecord(step, principal.user_id, approved)))
    if after is ApprovalStatus.REJECTED:
        event = events.RELEASE_REJECTED
        release.decision, release.decided_by, release.decided_at = (
            ApprovalDecision.REJECT.value,
            principal.user_id,
            now,
        )
        loaded.row.status = LegalHoldStatus.ACTIVE.value
    elif after is ApprovalStatus.APPROVED:
        event = events.RELEASED
        release.decision, release.decided_by, release.decided_at = (
            ApprovalDecision.APPROVE.value,
            principal.user_id,
            now,
        )
        loaded.row.status = LegalHoldStatus.RELEASED.value
        loaded.row.released_at = now
    else:
        event = events.RELEASE_STEP_APPROVED
    await session.flush()
    payload: dict[str, JsonValue] = {
        "releaseId": str(release.id),
        "step": step,
        "decision": body.decision.value,
    }
    if body.note:
        payload["noteSha256"] = events.sha256(body.note)
    await events.emit_on_held(session, event, hold_id, loaded.held, principal.user_id, payload)
    return await _one(session, loaded.row)


def _cursor(row: HoldRow) -> str:
    raw = f"{row.ordered_at.isoformat()}|{row.id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _position(cursor: str) -> tuple[datetime, str]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        moment, hold_id = base64.urlsafe_b64decode(padded).decode().split("|")
        parsed = datetime.fromisoformat(moment)
        if parsed.tzinfo is None or not re.fullmatch(LEGAL_HOLD_ID_PATTERN, hold_id):
            raise ValueError("cursor")
    except (ValueError, binascii.Error, UnicodeDecodeError) as error:
        raise ApiError(
            422, ErrorCode.VALIDATION_FAILED, "Invalid cursor", {"field": "cursor"}
        ) from error
    return parsed, hold_id


async def page(
    session: AsyncSession, principal: Principal, query: LegalHoldQuery
) -> Page[LegalHold]:
    authorize(
        principal,
        Action.LEGAL_HOLD_READ,
        hold_resource("", LegalHoldStatus.ACTIVE, ordered_by=principal.user_id),
    )
    stmt = select(HoldRow).execution_options(populate_existing=True)
    if query.ticket_id is not None:
        stmt = stmt.where(
            HoldRow.id.in_(
                select(ObjectRow.hold_id).where(
                    ObjectRow.object_kind == "ticket", ObjectRow.object_id == query.ticket_id
                )
            )
        )
    if query.status:
        stmt = stmt.where(HoldRow.status.in_([s.value for s in query.status]))
    number = cast(func.substr(HoldRow.id, 4), Integer)
    if query.cursor is not None:
        moment, after = _position(query.cursor)
        stmt = stmt.where(
            (HoldRow.ordered_at < moment)
            | ((HoldRow.ordered_at == moment) & (number < int(after.removeprefix("LH-"))))
        )
    rows = list(
        await session.scalars(
            stmt.order_by(HoldRow.ordered_at.desc(), number.desc()).limit(query.limit + 1)
        )
    )
    more = len(rows) > query.limit
    rows = rows[: query.limit]
    items = await contracts(session, rows)
    return Page[LegalHold](items=items, next_cursor=_cursor(rows[-1]) if more and rows else None)
