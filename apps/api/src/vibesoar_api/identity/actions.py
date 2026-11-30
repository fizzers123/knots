"""Connector actions requested by the identity module, executed by the worker.

The API has no connectors (credentials stay in the worker, NFR-12). It writes the run to
``action_runs`` in the request's transaction, adds one ``approvals`` row per required
step, and, when no approval is outstanding, defers the worker task
``vibesoar.actions.execute_run`` in the same transaction. The worker claims the run, calls
the connector once (idempotency key ``identity:<uuid>``) and records the result; the
reconciler then applies it to the membership.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.identity.catalog import ACTIONS, IdentityAction, IdentityParams
from vibesoar_api.kernel.queue import Deferrer
from vibesoar_contracts.actions import ActionRun
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.enums import ActionRunStatus, ApprovalSubjectType
from vibesoar_contracts.identity import IdentityActionRun
from vibesoar_db.models import ActionRun as RunRow
from vibesoar_db.models import Approval as ApprovalRow

KEY_PREFIX = "identity:"
"""Idempotency keys of identity runs. Also how the module recognises its own runs."""

FINAL_STATUSES = frozenset(
    {
        ActionRunStatus.SUCCEEDED,
        ActionRunStatus.FAILED,
        ActionRunStatus.REJECTED,
        ActionRunStatus.CANCELLED,
    }
)
NOT_STARTED = frozenset(
    {ActionRunStatus.PENDING, ActionRunStatus.WAITING_FOR_APPROVAL, ActionRunStatus.QUEUED}
)


@dataclass(frozen=True)
class RunRequest:
    action: IdentityAction
    params: IdentityParams
    ticket_id: str
    requested_by: str
    approvals_needed: int = 0
    approved_by: str | None = None
    """Set for runs justified by an already approved ticket or removal."""


async def create_run(
    session: AsyncSession, request: RunRequest, now: datetime, deferrer: Deferrer
) -> RunRow:
    waiting = request.approvals_needed > 0
    row = RunRow(
        id=uuid4(),
        action_id=request.action.id,
        ticket_id=request.ticket_id,
        params=dict(request.params.model_dump(mode="json", by_alias=True)),
        dry_run=False,
        targets=request.params.targets(),
        status=ActionRunStatus.WAITING_FOR_APPROVAL if waiting else ActionRunStatus.QUEUED,
        requested_by=request.requested_by,
        approved_by=None if waiting else request.approved_by,
        idempotency_key=f"{KEY_PREFIX}{uuid4()}",
        created_at=now,
    )
    session.add(row)
    await session.flush()
    for step in range(1, request.approvals_needed + 1):
        session.add(
            ApprovalRow(
                subject_type=ApprovalSubjectType.ACTION_RUN,
                subject_id=str(row.id),
                step=step,
                requested_by=request.requested_by,
            )
        )
    await session.flush()
    if not waiting:
        await deferrer(session, row.id)
    return row


def _uuid(raw: str) -> UUID | None:
    try:
        return UUID(raw)
    except ValueError:
        return None


async def load_runs(
    session: AsyncSession, run_ids: Sequence[str], *, for_update: bool = False
) -> dict[str, RunRow]:
    ids = [u for u in (_uuid(r) for r in run_ids) if u is not None]
    if not ids:
        return {}
    stmt = select(RunRow).where(RunRow.id.in_(ids), RunRow.idempotency_key.startswith(KEY_PREFIX))
    if for_update:
        stmt = stmt.with_for_update()
    rows = await session.scalars(stmt.execution_options(populate_existing=True))
    return {str(r.id): r for r in rows}


async def approval_rows(session: AsyncSession, run_ids: Sequence[str]) -> list[ApprovalRow]:
    if not run_ids:
        return []
    rows = await session.scalars(
        select(ApprovalRow)
        .where(
            ApprovalRow.subject_type == ApprovalSubjectType.ACTION_RUN,
            ApprovalRow.subject_id.in_(list(run_ids)),
        )
        .order_by(ApprovalRow.subject_id, ApprovalRow.step)
    )
    return list(rows)


def run_contract(row: RunRow) -> ActionRun:
    return ActionRun.model_validate(
        {
            "id": str(row.id),
            "action_id": row.action_id,
            "ticket_id": row.ticket_id,
            "params": row.params,
            "dry_run": row.dry_run,
            "targets": list(row.targets),
            "status": row.status,
            "requested_by": row.requested_by,
            "approved_by": row.approved_by,
            "idempotency_key": row.idempotency_key,
            "result": row.result,
            "created_at": row.created_at,
            "finished_at": row.finished_at,
        }
    )


def approval_contract(row: ApprovalRow) -> Approval:
    return Approval(
        id=str(row.id),
        subject_type=row.subject_type,
        subject_id=row.subject_id,
        step=row.step,
        requested_by=row.requested_by,
        approver_group_id=row.approver_group_id,
        approver_id=row.approver_id,
        decision=row.decision,
        note=row.note,
        decided_at=row.decided_at,
    )


def title_of(action_id: str) -> str:
    action = ACTIONS.get(action_id)
    return action.title if action is not None else action_id


async def describe_runs(session: AsyncSession, rows: Sequence[RunRow]) -> list[IdentityActionRun]:
    approvals = await approval_rows(session, [str(r.id) for r in rows])
    by_run: dict[str, list[Approval]] = {}
    for a in approvals:
        by_run.setdefault(a.subject_id, []).append(approval_contract(a))
    return [
        IdentityActionRun(
            run=run_contract(r), title=title_of(r.action_id), approvals=by_run.get(str(r.id), [])
        )
        for r in rows
    ]


async def runs_of_ticket(session: AsyncSession, ticket_id: str) -> list[RunRow]:
    rows = await session.scalars(
        select(RunRow)
        .where(RunRow.ticket_id == ticket_id, RunRow.idempotency_key.startswith(KEY_PREFIX))
        .order_by(RunRow.created_at, RunRow.id)
    )
    return list(rows)
