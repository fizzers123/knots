"""The approval steps of request tickets, in role terms (UX-0).

One place computes which requirement applied to a request and how far it got, for the
requester's progress (``MyRequest.approvalSteps``, no identities) and the approvals
inbox (with who decided). The requirement is the one the four-eyes engine uses:
``four_eyes.requirement_for_request`` with the step assignees routing stored
(``approvals.assigned_to``), whatever state the ticket is in now, so a decided routed
request still shows "line manager, then service owner". The latest decision of a step
counts. Runs in the caller's session: row level security applies to ``approvals``.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.approvals import ApprovalProgressStep
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalStepLabel,
    ApprovalStepStatus,
    ApprovalSubjectType,
    FourEyesRule,
)
from vibesoar_contracts.workflows import is_closed_state
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy import active_policy
from vibesoar_policy.four_eyes import (
    ApprovalRequirement,
    request_rule,
    requirement_for_request,
    step_labels,
    step_statuses,
)
from vibesoar_policy.model import awaiting_decision

DECIDED = frozenset({ApprovalStepStatus.APPROVED, ApprovalStepStatus.REJECTED})


@dataclass(frozen=True)
class StepState:
    step: int
    label: ApprovalStepLabel
    status: ApprovalStepStatus
    decided_at: datetime | None = None
    approver_id: str | None = None

    def progress(self) -> ApprovalProgressStep:
        """The requester's form: no identities."""
        return ApprovalProgressStep(
            step=self.step, label=self.label, status=self.status, decided_at=self.decided_at
        )


@dataclass(frozen=True)
class TicketSteps:
    requirement: ApprovalRequirement
    rule: FourEyesRule
    steps: tuple[StepState, ...]


@dataclass(frozen=True)
class _Decided:
    decision: ApprovalDecision
    at: datetime
    approver_id: str


def _requirement(
    ticket: TicketRow, assigned: dict[int, str], step_rows: frozenset[int]
) -> ApprovalRequirement | None:
    """While the ticket waits for a decision, exactly the engine's requirement. Once it
    no longer waits, the undecided assignments are released (``release_assignments``),
    so a request that had routed rows for every step and an assignee on any of them
    keeps showing its routed steps."""
    ordered = tuple(assigned.get(n, "") for n in range(1, max(assigned, default=0) + 1))
    requirement = requirement_for_request(ticket.type, ordered)
    routed = active_policy().routed_requirements.get(ticket.type)
    if (
        routed is not None
        and requirement is not routed
        and not awaiting_decision(ticket.type, ticket.state)
        and assigned
        and step_rows >= frozenset(range(1, routed.approvals_needed + 1))
    ):
        return routed
    return requirement


def describe(
    ticket: TicketRow,
    assigned: dict[int, str],
    decided: dict[int, _Decided],
    step_rows: frozenset[int] = frozenset(),
) -> TicketSteps | None:
    requirement = _requirement(ticket, assigned, step_rows)
    if requirement is None or not requirement.steps:
        return None
    total = requirement.approvals_needed
    statuses = step_statuses(
        total,
        {n: d.decision for n, d in decided.items() if n <= total},
        open_for_decision=not is_closed_state(ticket.type, ticket.state),
    )
    labels = step_labels(requirement, ticket.type)
    steps: list[StepState] = []
    for number in range(1, total + 1):
        done = decided.get(number)
        status = statuses[number - 1]
        shown = (
            done if status in {ApprovalStepStatus.APPROVED, ApprovalStepStatus.REJECTED} else None
        )
        steps.append(
            StepState(
                step=number,
                label=labels[number - 1],
                status=status,
                decided_at=None if shown is None else shown.at,
                approver_id=None if shown is None else shown.approver_id,
            )
        )
    return TicketSteps(
        requirement=requirement, rule=request_rule(ticket.type, requirement), steps=tuple(steps)
    )


async def ticket_steps(
    session: AsyncSession, tickets: Sequence[TicketRow]
) -> dict[str, TicketSteps]:
    """Per approvable request ticket: its requirement, rule and steps."""
    if not tickets:
        return {}
    rows = await session.scalars(
        select(ApprovalRow)
        .where(
            ApprovalRow.subject_type == ApprovalSubjectType.TICKET,
            ApprovalRow.subject_id.in_([t.id for t in tickets]),
        )
        .order_by(ApprovalRow.subject_id, ApprovalRow.step, ApprovalRow.created_at)
    )
    assigned: dict[str, dict[int, str]] = {}
    decided: dict[str, dict[int, _Decided]] = {}
    step_rows: dict[str, set[int]] = {}
    for row in rows:
        step_rows.setdefault(row.subject_id, set()).add(row.step)
        if row.assigned_to is not None:
            assigned.setdefault(row.subject_id, {}).setdefault(row.step, row.assigned_to)
        if row.decision is not None and row.decided_at is not None and row.approver_id:
            steps = decided.setdefault(row.subject_id, {})
            earlier = steps.get(row.step)
            if earlier is None or row.decided_at >= earlier.at:
                steps[row.step] = _Decided(row.decision, row.decided_at, row.approver_id)
    result: dict[str, TicketSteps] = {}
    for ticket in tickets:
        described = describe(
            ticket,
            assigned.get(ticket.id, {}),
            decided.get(ticket.id, {}),
            frozenset(step_rows.get(ticket.id, set())),
        )
        if described is not None:
            result[ticket.id] = described
    return result
