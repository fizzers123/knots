"""Platform changes go through four-eyes: propose, decide by another admin, apply (NFR-05).

Configuring roles, groups, connectors, grants or settings never takes effect directly.
``propose()`` creates a ``PendingChange``; ``decide()`` records the decision of a
*different* ``platform_admin``; ``may_apply()`` allows applying only an approved change.
The platform module persists ``PendingChange`` and calls these functions at each step.
"""

from dataclasses import dataclass, field, replace
from enum import StrEnum

from vibesoar_policy.active import active_policy
from vibesoar_policy.engine import can
from vibesoar_policy.four_eyes import ApprovalStatus, status
from vibesoar_policy.model import (
    WAITING_FOR_APPROVAL,
    Action,
    ApprovalRecord,
    Context,
    Decision,
    Resource,
    ResourceKind,
    Subject,
)


class PlatformChangeKind(StrEnum):
    ROLES = "roles"
    GROUPS = "groups"
    CONNECTORS = "connectors"
    GRANTS = "grants"
    SETTINGS = "settings"


class ChangeState(StrEnum):
    PENDING = WAITING_FOR_APPROVAL
    APPROVED = "approved"
    REJECTED = "rejected"
    APPLIED = "applied"


@dataclass(frozen=True)
class PendingChange:
    id: str
    kind: PlatformChangeKind
    target: str
    """What changes, for example ``user:avogel`` or ``connector:defender``."""
    requested_by: str
    state: ChangeState = ChangeState.PENDING
    approvals: tuple[ApprovalRecord, ...] = field(default_factory=tuple)


def resource_of(change: PendingChange) -> Resource:
    return Resource(
        kind=ResourceKind.PLATFORM,
        id=change.id,
        state=change.state.value,
        requester_id=change.requested_by,
        creator_id=change.requested_by,
    )


def propose(
    subject: Subject, change_id: str, kind: PlatformChangeKind, target: str
) -> tuple[Decision, PendingChange | None]:
    """A pending change by ``subject``, or the denial. Nothing is applied yet."""
    draft = PendingChange(id=change_id, kind=kind, target=target, requested_by=subject.user_id)
    decision = can(subject, Action.PLATFORM_CONFIGURE, resource_of(draft))
    return decision, (draft if decision else None)


def decide(
    subject: Subject, change: PendingChange, *, approve: bool
) -> tuple[Decision, PendingChange]:
    """Record a decision. The change is returned unchanged when the decision is denied."""
    ctx = Context(approvals=change.approvals)
    decision = can(subject, Action.PLATFORM_DECIDE, resource_of(change), ctx)
    if not decision or decision.step is None:
        return decision, change
    record = ApprovalRecord(step=decision.step, approver_id=subject.user_id, approved=approve)
    approvals = (*change.approvals, record)
    match status(active_policy().platform_requirement, approvals):
        case ApprovalStatus.APPROVED:
            state = ChangeState.APPROVED
        case ApprovalStatus.REJECTED:
            state = ChangeState.REJECTED
        case _:
            state = ChangeState.PENDING
    return decision, replace(change, approvals=approvals, state=state)


def may_apply(subject: Subject, change: PendingChange) -> Decision:
    ctx = Context(approvals=change.approvals)
    return can(subject, Action.PLATFORM_APPLY, resource_of(change), ctx)


def applied(change: PendingChange) -> PendingChange:
    return replace(change, state=ChangeState.APPLIED)
