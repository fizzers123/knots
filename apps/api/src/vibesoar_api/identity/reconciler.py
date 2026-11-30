"""The identity module's periodic check: everything that happens without a person.

One pass (``reconcile``) does, in this order:

1. Applies finished connector runs to their memberships (active, suspended, removed or
   failed) and keeps the ``member_of`` edge in step.
2. Starts provisioning for request tickets (ACC-REQ, ACC-JNR, ACC-MVR) that were approved
   through ``decideTicket``, removes a mover's old groups when the mover is approved and
   effective, and closes the memberships of rejected or closed requests.
3. Restores temporary removals whose incident is resolved, with the original request
   ticket as provenance. A removal that has not run yet is cancelled instead.
4. Runs leavers whose ``effectiveAt`` has come: disable the AD account, revoke Entra
   sessions, remove every group. Finishes them when their runs are done.
5. Moves fully provisioned requests from ``approved`` to ``implemented``.
6. Notes every finished KNOTS Simple Identity Governance assessment (SoD, JML proposal)
   on its work item (``assessments.note_assessments``).

Each change emits one event with KNOTS as the actor. The pass is idempotent and
guarded by a transaction-scoped advisory lock, so several processes may run it. Each
unit of work runs in its own savepoint: one broken record never blocks the others.
Tickets are locked in id order and ``FOR NO KEY UPDATE`` (the pass never changes a
ticket's key), so the activity consumer's foreign key locks never wait for the pass. A
pass that hits a deadlock, a serialization failure or a lost connection runs again with
jittered backoff, and the loop never exits on an error (``run_forever``).

Run it with ``python -m vibesoar_api.identity`` (every 5 seconds).
"""

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

import structlog
from prometheus_client import Counter
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from vibesoar_api.activity.resilience import RetryPolicy, transient_reason
from vibesoar_api.authz import apply_system_row_security
from vibesoar_api.identity import assessments, events
from vibesoar_api.identity.actions import (
    FINAL_STATUSES,
    NOT_STARTED,
    RunRequest,
    create_run,
    load_runs,
)
from vibesoar_api.identity.catalog import (
    AD_DISABLE,
    ENTRA_REVOKE_SESSIONS,
    DisableAccountParams,
    UsersParams,
    membership_action,
)
from vibesoar_api.identity.service import REVIEW_INTERVAL, membership_params
from vibesoar_api.identity.store import (
    MembershipRecord,
    Operation,
    Pending,
    StoredLeaver,
    attr,
    find_memberships,
    link,
    load_groups,
    save_user_identity,
    set_next_review,
    user_entity_id,
    user_identity,
)
from vibesoar_api.identity.ticketflow import system_transition
from vibesoar_api.kernel.queue import Deferrer, defer_with_procrastinate
from vibesoar_api.notebook_drafts.assistant import request_home_wipe
from vibesoar_api.notebook_drafts.settings import NotebookDraftSettings
from vibesoar_contracts.enums import (
    ActionRunStatus,
    ApprovalDecision,
    ApprovalSubjectType,
    EntityKind,
    TicketType,
)
from vibesoar_contracts.identity import Directory, LeaverStatus, MembershipState
from vibesoar_db.models import ActionRun as RunRow
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import Entity
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import User as UserRow

log = structlog.get_logger("vibesoar.identity")

LOCK_KEY = 0x1DE7_0024
"""``pg_try_advisory_xact_lock`` key of the reconciler."""
DEFAULT_RETRY = RetryPolicy()
MAX_PASS_BACKOFF_SECONDS = 60.0

RETRIES = Counter(
    "vibesoar_identity_reconciler_retries_total",
    "Reconciler passes run again after a transient database error, per reason.",
    ["reason"],
)
FAILED_PASSES = Counter(
    "vibesoar_identity_reconciler_failed_passes_total",
    "Reconciler passes that failed after their retries; the loop keeps running.",
)

REQUEST_TYPES = frozenset({TicketType.ACCESS_REQUEST, TicketType.JOINER, TicketType.MOVER})
TRANSITIONAL = (
    MembershipState.PROVISIONING,
    MembershipState.SUSPENDING,
    MembershipState.RESTORING,
    MembershipState.REMOVING,
)
DIRECTORY_LABEL = {Directory.ACTIVE_DIRECTORY: "Active Directory", Directory.ENTRA_ID: "Entra ID"}


@dataclass
class ReconcileReport:
    locked: bool = True
    counts: dict[str, int] = field(default_factory=dict)
    errors: int = 0

    def add(self, key: str, n: int = 1) -> None:
        self.counts[key] = self.counts.get(key, 0) + n


Unit = Callable[[], Awaitable[None]]


async def _isolated(session: AsyncSession, report: ReconcileReport, what: str, unit: Unit) -> None:
    """Runs one unit in its own savepoint: one broken record must not stop the pass."""
    try:
        async with session.begin_nested():
            await unit()
    except Exception as error:
        report.errors += 1
        log.warning("identity.reconcile_failed", unit=what, error=type(error).__name__)


async def _tickets(session: AsyncSession, ticket_ids: Sequence[str]) -> dict[str, TicketRow]:
    ids = sorted(set(ticket_ids))
    if not ids:
        return {}
    rows = await session.scalars(
        select(TicketRow)
        .where(TicketRow.id.in_(ids))
        .order_by(TicketRow.id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )
    return {r.id: r for r in rows}


async def _final_approver(session: AsyncSession, ticket_id: str) -> str | None:
    return await session.scalar(
        select(ApprovalRow.approver_id)
        .where(
            ApprovalRow.subject_type == ApprovalSubjectType.TICKET,
            ApprovalRow.subject_id == ticket_id,
            ApprovalRow.decision == ApprovalDecision.APPROVE,
        )
        .order_by(ApprovalRow.step.desc(), ApprovalRow.decided_at.desc())
        .limit(1)
    )


def _changed(
    session: AsyncSession, record: MembershipRecord, ticket_id: str, verb: str, object_: str
) -> None:
    data = record.data
    events.emit_identity_event(
        session,
        events.MEMBERSHIP_CHANGED,
        ticket_id=ticket_id,
        aggregate_id=record.row.id,
        actor_id=None,
        verb=verb,
        object_=object_,
        entity_ref=user_entity_id(data.user_id),
        via=data.directory.value,
        via_label=DIRECTORY_LABEL[data.directory],
        payload={
            "membershipId": record.row.id,
            "userId": data.user_id,
            "groupId": data.group_id,
            "state": data.state.value,
        },
    )


async def _complete_one(
    session: AsyncSession, record: MembershipRecord, runs: dict[str, RunRow], now: datetime
) -> bool:
    pending = record.data.pending
    if pending is None:
        return False
    found = [runs.get(r) for r in pending.run_ids]
    if any(r is not None and r.status not in FINAL_STATUSES for r in found):
        return False
    ok = all(r is not None and r.status is ActionRunStatus.SUCCEEDED for r in found)
    data = record.data
    who, group = data.user_id, data.group_name
    update_: dict[str, object] = {"pending": None, "updated_at": now}
    match pending.operation:
        case Operation.ADD | Operation.RESTORE if ok:
            update_["state"] = MembershipState.ACTIVE
            if pending.operation is Operation.RESTORE and data.temporary_removal is not None:
                update_["temporary_removal"] = data.temporary_removal.model_copy(
                    update={"restored_at": now}
                )
                verb, obj = "restored", f"{who} to {group}"
            else:
                await set_next_review(session, record.row.id, now + REVIEW_INTERVAL)
                verb, obj = "added", f"{who} to {group}"
            await link(session, data, member=True)
        case Operation.SUSPEND if ok:
            update_["state"] = MembershipState.SUSPENDED
            run = found[0]
            if data.temporary_removal is not None:
                update_["temporary_removal"] = data.temporary_removal.model_copy(
                    update={"approved_by": None if run is None else run.approved_by}
                )
            await link(session, data, member=False)
            verb, obj = "removed", f"{who} from {group} until the incident is resolved"
        case Operation.SUSPEND:
            update_["state"] = MembershipState.ACTIVE
            if data.temporary_removal is not None:
                update_["temporary_removal"] = data.temporary_removal.model_copy(
                    update={"cancelled": True}
                )
            verb, obj = "kept", f"{who} in {group}: the temporary removal did not run"
        case Operation.REMOVE if ok:
            update_["state"] = MembershipState.REMOVED
            update_["scheduled_removal"] = None
            await link(session, data, member=False)
            verb, obj = "removed", f"{who} from {group}"
        case _:
            update_["state"] = MembershipState.FAILED
            verb, obj = (
                "could not change",
                f"the membership of {who} in {group} ({pending.operation.value})",
            )
    record.save(data.model_copy(update=update_))
    _changed(session, record, pending.ticket_id, verb, obj)
    return True


async def _complete_pending(session: AsyncSession, now: datetime, report: ReconcileReport) -> None:
    records = await find_memberships(
        session, attr("state").in_([s.value for s in TRANSITIONAL]), for_update=True
    )
    run_ids = [r for rec in records if rec.data.pending for r in rec.data.pending.run_ids]
    runs = await load_runs(session, run_ids)
    for record in records:

        async def unit(record: MembershipRecord = record) -> None:
            if await _complete_one(session, record, runs, now):
                report.add("completed")

        await _isolated(session, report, "complete", unit)


async def _start_requests(
    session: AsyncSession, now: datetime, deferrer: Deferrer, report: ReconcileReport
) -> None:
    requested = await find_memberships(
        session, attr("state") == MembershipState.REQUESTED.value, for_update=True
    )
    scheduled = [
        r
        for r in await find_memberships(
            session, attr("state") == MembershipState.ACTIVE.value, for_update=True
        )
        if r.data.scheduled_removal is not None
    ]
    by_ticket: dict[str, tuple[list[MembershipRecord], list[MembershipRecord]]] = {}
    for r in requested:
        if r.data.request_ticket_id:
            by_ticket.setdefault(r.data.request_ticket_id, ([], []))[0].append(r)
    for r in scheduled:
        if r.data.scheduled_removal is not None:
            by_ticket.setdefault(r.data.scheduled_removal.ticket_id, ([], []))[1].append(r)
    tickets = await _tickets(session, list(by_ticket))
    for ticket_id, (adds, removes) in by_ticket.items():
        ticket = tickets.get(ticket_id)
        if ticket is None:
            continue

        async def unit(
            ticket: TicketRow = ticket,
            adds: list[MembershipRecord] = adds,
            removes: list[MembershipRecord] = removes,
        ) -> None:
            if ticket.state == "approved":
                await _provision(session, ticket, adds, removes, now, deferrer, report)
            elif ticket.state in {"rejected", "closed"}:
                _close(session, ticket, adds, removes, now)
                report.add("closed")

        await _isolated(session, report, "request", unit)


async def _provision(
    session: AsyncSession,
    ticket: TicketRow,
    adds: list[MembershipRecord],
    removes: list[MembershipRecord],
    now: datetime,
    deferrer: Deferrer,
    report: ReconcileReport,
) -> None:
    requester = ticket.requester_id
    if requester is None:
        return
    approver = await _final_approver(session, ticket.id)
    if approver == requester:
        approver = None
    groups = await load_groups(session, [r.data.group_id for r in [*adds, *removes]])

    async def start(record: MembershipRecord, *, add: bool) -> str:
        run = await create_run(
            session,
            RunRequest(
                action=membership_action(record.data.directory, add=add),
                params=membership_params(
                    record.data, groups.get(record.data.group_id), ticket_id=ticket.id
                ),
                ticket_id=ticket.id,
                requested_by=requester,
                approved_by=approver,
            ),
            now,
            deferrer,
        )
        record.save(
            record.data.model_copy(
                update={
                    "state": MembershipState.PROVISIONING if add else MembershipState.REMOVING,
                    "pending": Pending(
                        operation=Operation.ADD if add else Operation.REMOVE,
                        ticket_id=ticket.id,
                        run_ids=[str(run.id)],
                        requested_by=requester,
                        approved_by=approver,
                    ),
                    "updated_at": now,
                }
            )
        )
        return str(run.id)

    if adds:
        run_ids = [await start(r, add=True) for r in adds]
        user = adds[0].data.user_id
        if ticket.type is TicketType.MOVER:
            await _apply_template(session, user)
        events.emit_identity_event(
            session,
            events.PROVISIONING_STARTED,
            ticket_id=ticket.id,
            aggregate_id=ticket.id,
            actor_id=None,
            verb="started provisioning of",
            object_=f"{len(adds)} group membership(s) for {user}",
            entity_ref=user_entity_id(user),
            payload={
                "membershipIds": [r.row.id for r in adds],
                "groupIds": [r.data.group_id for r in adds],
                "runIds": [*run_ids],
            },
        )
        report.add("provisioning", len(adds))
    due = [
        r
        for r in removes
        if r.data.scheduled_removal is not None
        and (
            r.data.scheduled_removal.effective_at is None
            or r.data.scheduled_removal.effective_at <= now
        )
    ]
    if due:
        run_ids = [await start(r, add=False) for r in due]
        user = due[0].data.user_id
        events.emit_identity_event(
            session,
            events.REMOVAL_STARTED,
            ticket_id=ticket.id,
            aggregate_id=ticket.id,
            actor_id=None,
            verb="started removing",
            object_=f"{user} from {', '.join(r.data.group_name for r in due)}",
            entity_ref=user_entity_id(user),
            payload={
                "membershipIds": [r.row.id for r in due],
                "groupIds": [r.data.group_id for r in due],
                "runIds": [*run_ids],
            },
        )
        report.add("removing", len(due))


async def _apply_template(session: AsyncSession, user_id: str) -> None:
    user = await session.scalar(
        select(Entity).where(Entity.id == user_entity_id(user_id)).with_for_update()
    )
    if user is None:
        return
    identity = user_identity(user)
    if identity.pending_template_id is not None:
        save_user_identity(
            user,
            identity.model_copy(
                update={"template_id": identity.pending_template_id, "pending_template_id": None}
            ),
        )


def _close(
    session: AsyncSession,
    ticket: TicketRow,
    adds: list[MembershipRecord],
    removes: list[MembershipRecord],
    now: datetime,
) -> None:
    for r in adds:
        r.save(r.data.model_copy(update={"state": MembershipState.REJECTED, "updated_at": now}))
    for r in removes:
        r.save(r.data.model_copy(update={"scheduled_removal": None, "updated_at": now}))
    records = [*adds, *removes]
    events.emit_identity_event(
        session,
        events.REQUEST_CLOSED,
        ticket_id=ticket.id,
        aggregate_id=ticket.id,
        actor_id=None,
        verb="cancelled",
        object_=f"{len(records)} planned membership change(s) because the ticket is {ticket.state}",
        payload={"membershipIds": [r.row.id for r in records], "ticketState": ticket.state},
    )


async def _restore(
    session: AsyncSession, now: datetime, deferrer: Deferrer, report: ReconcileReport
) -> None:
    candidates = [
        r
        for r in await find_memberships(
            session,
            attr("state").in_([MembershipState.SUSPENDED.value, MembershipState.SUSPENDING.value]),
            for_update=True,
        )
        if r.data.temporary_removal is not None
        and r.data.temporary_removal.restored_at is None
        and not r.data.temporary_removal.cancelled
    ]
    incidents = await _tickets(
        session,
        [
            r.data.temporary_removal.incident_ticket_id
            for r in candidates
            if r.data.temporary_removal
        ],
    )
    groups: dict[tuple[str, str], list[MembershipRecord]] = {}
    for r in candidates:
        removal = r.data.temporary_removal
        if removal is None:
            continue
        incident = incidents.get(removal.incident_ticket_id)
        if incident is not None and incident.state == "resolved":
            groups.setdefault((incident.id, r.data.user_id), []).append(r)
    pending_runs = await load_runs(
        session,
        [
            rid
            for rs in groups.values()
            for r in rs
            if r.data.pending
            for rid in r.data.pending.run_ids
        ],
        for_update=True,
    )
    for (incident_id, user_id), records in groups.items():

        async def unit(
            incident_id: str = incident_id,
            user_id: str = user_id,
            records: list[MembershipRecord] = records,
        ) -> None:
            await _restore_user(
                session, incident_id, user_id, records, pending_runs, now, deferrer, report
            )

        await _isolated(session, report, "restore", unit)


async def _restore_user(
    session: AsyncSession,
    incident_id: str,
    user_id: str,
    records: list[MembershipRecord],
    runs: dict[str, RunRow],
    now: datetime,
    deferrer: Deferrer,
    report: ReconcileReport,
) -> None:
    """Restores or cancels the temporary removals of one user.

    A removal whose runs are running or finished is left to step 1, which settles it
    first. The restore re-grants exactly what the original request granted, under the
    four-eyes decision that approved the removal "until the incident is resolved".
    """
    groups = await load_groups(session, [r.data.group_id for r in records])
    restored: list[MembershipRecord] = []
    cancelled: list[MembershipRecord] = []
    run_ids: list[str] = []
    for record in records:
        data = record.data
        removal = data.temporary_removal
        if removal is None:
            continue
        if data.state is MembershipState.SUSPENDING:
            mine = [runs.get(r) for r in (data.pending.run_ids if data.pending else [])]
            left_to_finished_runs = not mine or any(
                r is None or r.status not in NOT_STARTED for r in mine
            )
            if left_to_finished_runs:
                continue
            for r in mine:
                if r is not None:
                    r.status = ActionRunStatus.CANCELLED
                    r.finished_at = now
            record.save(
                data.model_copy(
                    update={
                        "state": MembershipState.ACTIVE,
                        "pending": None,
                        "temporary_removal": removal.model_copy(update={"cancelled": True}),
                        "updated_at": now,
                    }
                )
            )
            cancelled.append(record)
            continue
        requester = removal.requested_by
        approver = removal.approved_by if removal.approved_by != requester else None
        run = await create_run(
            session,
            RunRequest(
                action=membership_action(data.directory, add=True),
                params=membership_params(
                    data, groups.get(data.group_id), ticket_id=data.request_ticket_id or incident_id
                ),
                ticket_id=incident_id,
                requested_by=requester,
                approved_by=approver,
            ),
            now,
            deferrer,
        )
        run_ids.append(str(run.id))
        record.save(
            data.model_copy(
                update={
                    "state": MembershipState.RESTORING,
                    "pending": Pending(
                        operation=Operation.RESTORE,
                        ticket_id=incident_id,
                        run_ids=[str(run.id)],
                        requested_by=requester,
                        approved_by=approver,
                    ),
                    "updated_at": now,
                }
            )
        )
        restored.append(record)
    done = [*restored, *cancelled]
    if not done:
        return
    names = ", ".join(r.data.group_name for r in done)
    events.emit_identity_event(
        session,
        events.TEMPORARY_REMOVAL_REVERTED,
        ticket_id=incident_id,
        aggregate_id=user_entity_id(user_id),
        actor_id=None,
        verb="restored",
        object_=f"{user_id} to {names} because the incident is resolved",
        entity_ref=user_entity_id(user_id),
        payload={
            "userId": user_id,
            "membershipIds": [r.row.id for r in done],
            "groupIds": [r.data.group_id for r in done],
            "requestTicketIds": [r.data.request_ticket_id for r in done],
            "runIds": [*run_ids],
            "cancelledMembershipIds": [r.row.id for r in cancelled],
        },
    )
    report.add("restored", len(done))


async def _leavers(
    session: AsyncSession, now: datetime, deferrer: Deferrer, report: ReconcileReport
) -> None:
    status = Entity.attributes["identity"]["leaver"]["status"].astext
    users = list(
        await session.scalars(
            select(Entity)
            .where(
                Entity.kind == EntityKind.USER,
                status.in_([LeaverStatus.SCHEDULED.value, LeaverStatus.RUNNING.value]),
            )
            .order_by(Entity.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    for user in users:

        async def unit(user: Entity = user) -> None:
            identity = user_identity(user)
            leaver = identity.leaver
            if leaver is None:
                return
            if leaver.status is LeaverStatus.SCHEDULED and leaver.effective_at <= now:
                await _start_leaver(session, user, leaver, now, deferrer, report)
            elif leaver.status is LeaverStatus.RUNNING:
                await _finish_leaver(session, user, leaver, now, report)

        await _isolated(session, report, "leaver", unit)


async def _start_leaver(
    session: AsyncSession,
    user: Entity,
    leaver: StoredLeaver,
    now: datetime,
    deferrer: Deferrer,
    report: ReconcileReport,
) -> None:
    """Starts a leaver: disable the account, revoke sessions, remove every group.

    NB-075 (ADR 0022 E5): the leaver's notebook editor home, with their Claude sign-in, is
    wiped by the editor (a tombstone in the drafts folder; no drafts folder, nothing).
    """
    tickets = await _tickets(session, [leaver.ticket_id])
    ticket = tickets.get(leaver.ticket_id)
    if ticket is None or ticket.state in {"rejected", "closed"}:
        return
    user_id = user.id.removeprefix("user:")
    requester = leaver.requested_by
    reason = f"Leaver {leaver.ticket_id}"
    run_ids: list[str] = []
    for action, params in (
        (AD_DISABLE, DisableAccountParams(user_id=user_id, reason=reason)),
        (ENTRA_REVOKE_SESSIONS, UsersParams(user_ids=[user_id], reason=reason)),
    ):
        run = await create_run(
            session,
            RunRequest(
                action=action, params=params, ticket_id=leaver.ticket_id, requested_by=requester
            ),
            now,
            deferrer,
        )
        run_ids.append(str(run.id))
    records = await find_memberships(session, attr("userId") == user_id, for_update=True)
    groups = await load_groups(session, [r.data.group_id for r in records])
    removed: list[str] = []
    for record in records:
        data = record.data
        if data.state is MembershipState.ACTIVE:
            run = await create_run(
                session,
                RunRequest(
                    action=membership_action(data.directory, add=False),
                    params=membership_params(
                        data, groups.get(data.group_id), ticket_id=leaver.ticket_id
                    ),
                    ticket_id=leaver.ticket_id,
                    requested_by=requester,
                ),
                now,
                deferrer,
            )
            run_ids.append(str(run.id))
            record.save(
                data.model_copy(
                    update={
                        "state": MembershipState.REMOVING,
                        "pending": Pending(
                            operation=Operation.REMOVE,
                            ticket_id=leaver.ticket_id,
                            run_ids=[str(run.id)],
                            requested_by=requester,
                        ),
                        "updated_at": now,
                    }
                )
            )
            removed.append(data.group_id)
        elif data.state is MembershipState.SUSPENDED:
            update_: dict[str, object] = {"state": MembershipState.REMOVED, "updated_at": now}
            if data.temporary_removal is not None:
                update_["temporary_removal"] = data.temporary_removal.model_copy(
                    update={"cancelled": True}
                )
            record.save(data.model_copy(update=update_))
            removed.append(data.group_id)
        elif data.state is MembershipState.REQUESTED:
            record.save(
                data.model_copy(update={"state": MembershipState.REJECTED, "updated_at": now})
            )
    identity = user_identity(user)
    save_user_identity(
        user,
        identity.model_copy(
            update={
                "leaver": leaver.model_copy(
                    update={"status": LeaverStatus.RUNNING, "run_ids": run_ids}
                )
            }
        ),
    )
    request_home_wipe(NotebookDraftSettings(), user_id)
    events.emit_identity_event(
        session,
        events.LEAVER_STARTED,
        ticket_id=leaver.ticket_id,
        aggregate_id=user.id,
        actor_id=None,
        verb="started the leaver of",
        object_=f"{user_id}: disable account, revoke sessions, remove {len(removed)} group(s)",
        entity_ref=user.id,
        payload={"userId": user_id, "groupIds": [*removed], "runIds": [*run_ids]},
    )
    report.add("leavers_started")


async def _finish_leaver(
    session: AsyncSession,
    user: Entity,
    leaver: StoredLeaver,
    now: datetime,
    report: ReconcileReport,
) -> None:
    runs = await load_runs(session, leaver.run_ids)
    found = [runs.get(r) for r in leaver.run_ids]
    if any(r is not None and r.status not in FINAL_STATUSES for r in found):
        return
    ok = all(r is not None and r.status is ActionRunStatus.SUCCEEDED for r in found)
    user_id = user.id.removeprefix("user:")
    status = LeaverStatus.COMPLETED if ok else LeaverStatus.FAILED
    identity = user_identity(user)
    save_user_identity(
        user, identity.model_copy(update={"leaver": leaver.model_copy(update={"status": status})})
    )
    if ok:
        await session.execute(update(UserRow).where(UserRow.id == user_id).values(active=False))
    events.emit_identity_event(
        session,
        events.LEAVER_FINISHED,
        ticket_id=leaver.ticket_id,
        aggregate_id=user.id,
        actor_id=None,
        verb="completed the leaver of" if ok else "could not complete the leaver of",
        object_=user_id,
        entity_ref=user.id,
        payload={"userId": user_id, "status": status.value, "runIds": list(leaver.run_ids)},
    )
    tickets = await _tickets(session, [leaver.ticket_id])
    ticket = tickets.get(leaver.ticket_id)
    if ok and ticket is not None and ticket.state == "approved":
        await system_transition(session, ticket, "implemented", now)
    report.add("leavers_finished")


async def _implement(session: AsyncSession, now: datetime, report: ReconcileReport) -> None:
    approved = list(
        await session.scalars(
            select(TicketRow)
            .where(TicketRow.state == "approved", TicketRow.type.in_(list(REQUEST_TYPES)))
            .order_by(TicketRow.id)
            .with_for_update(key_share=True)
            .execution_options(populate_existing=True)
        )
    )
    for ticket in approved:

        async def unit(ticket: TicketRow = ticket) -> None:
            granted = await find_memberships(session, attr("requestTicketId") == ticket.id)
            touched = [
                r
                for r in await find_memberships(session)
                if (r.data.pending is not None and r.data.pending.ticket_id == ticket.id)
                or (
                    r.data.scheduled_removal is not None
                    and r.data.scheduled_removal.ticket_id == ticket.id
                )
            ]
            if not granted or touched:
                return
            if any(
                r.data.state
                in {MembershipState.REQUESTED, MembershipState.PROVISIONING, MembershipState.FAILED}
                for r in granted
            ):
                return
            await system_transition(session, ticket, "implemented", now)
            report.add("implemented")

        await _isolated(session, report, "implement", unit)


async def reconcile(
    session: AsyncSession, now: datetime, deferrer: Deferrer = defer_with_procrastinate
) -> ReconcileReport:
    """One pass in the caller's transaction. Skips when another pass holds the lock."""
    locked = await session.scalar(select(func.pg_try_advisory_xact_lock(LOCK_KEY)))
    if not locked:
        return ReconcileReport(locked=False)
    await apply_system_row_security(session)
    report = ReconcileReport()
    await _complete_pending(session, now, report)
    await _start_requests(session, now, deferrer, report)
    await _restore(session, now, deferrer, report)
    await _leavers(session, now, deferrer, report)
    await _implement(session, now, report)
    noted = await assessments.note_assessments(
        session, now, lambda what, unit: _isolated(session, report, what, unit)
    )
    if noted:
        report.add("assessments_noted", noted)
    await session.flush()
    return report


async def run_once(engine: AsyncEngine, *, retry: RetryPolicy = DEFAULT_RETRY) -> ReconcileReport:
    """One pass in its own transaction. A deadlock, serialization failure, lock timeout or
    lost connection runs the (idempotent) pass again with jittered backoff; the last
    error is raised when ``retry.attempts`` are used up."""
    attempt = 0
    while True:
        attempt += 1
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session, session.begin():
                return await reconcile(session, datetime.now(UTC))
        except Exception as error:
            reason = transient_reason(error)
            if reason is None or attempt >= retry.attempts:
                raise
            RETRIES.labels(reason=reason).inc()
            log.warning(
                "identity.reconcile_retry",
                reason=reason,
                attempt=attempt,
                error=type(error).__name__,
            )
            await asyncio.sleep(retry.delay(attempt))


async def run_forever(
    engine: AsyncEngine, *, interval_seconds: float = 5.0, retry: RetryPolicy = DEFAULT_RETRY
) -> None:
    """Never exits on an error: a failed pass is logged (error class only), counted and
    tried again after a backoff that grows up to ``MAX_PASS_BACKOFF_SECONDS``."""
    failed = 0
    while True:
        try:
            report = await run_once(engine, retry=retry)
        except Exception as error:
            failed += 1
            FAILED_PASSES.inc()
            log.error(
                "identity.reconcile_pass_failed",
                failed_passes=failed,
                reason=transient_reason(error) or "error",
                error=type(error).__name__,
            )
            backoff = RetryPolicy(
                base_seconds=interval_seconds, cap_seconds=MAX_PASS_BACKOFF_SECONDS
            )
            await asyncio.sleep(backoff.delay(failed))
            continue
        if failed:
            log.info("identity.reconciler_recovered", failed_passes=failed)
        failed = 0
        if report.counts or report.errors:
            log.info("identity.reconciled", **report.counts, errors=report.errors)
        await asyncio.sleep(interval_seconds)
