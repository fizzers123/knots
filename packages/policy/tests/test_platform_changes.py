"""Platform changes are pending until a different admin approves them (MEDIUM 7)."""

import pytest

from vibesoar_contracts.enums import Role
from vibesoar_policy import Action, Actor, ApprovalRecord, Context, Reason, Resource, can
from vibesoar_policy.model import ResourceKind
from vibesoar_policy.platform_changes import (
    ChangeState,
    PendingChange,
    PlatformChangeKind,
    applied,
    decide,
    may_apply,
    propose,
)

ADMIN1 = Actor(user_id="admin1", roles=frozenset({Role.PLATFORM_ADMIN}))
ADMIN2 = Actor(user_id="admin2", roles=frozenset({Role.PLATFORM_ADMIN}))
APPROVER = Actor(user_id="rhuber", roles=frozenset({Role.APPROVER}))


def pending(kind: PlatformChangeKind = PlatformChangeKind.ROLES) -> PendingChange:
    decision, change = propose(ADMIN1, "change-1", kind, "user:avogel")
    assert decision
    assert change is not None
    return change


@pytest.mark.parametrize("kind", list(PlatformChangeKind))
def test_configuring_creates_a_pending_change_that_cannot_be_applied(
    kind: PlatformChangeKind,
) -> None:
    change = pending(kind)
    assert change.state is ChangeState.PENDING
    assert may_apply(ADMIN1, change).reason is Reason.NOT_APPROVED
    assert may_apply(ADMIN2, change).reason is Reason.NOT_APPROVED


def test_only_admins_can_propose() -> None:
    decision, change = propose(APPROVER, "change-1", PlatformChangeKind.GRANTS, "user:avogel")
    assert not decision
    assert change is None


def test_admin_cannot_approve_own_change() -> None:
    decision, change = decide(ADMIN1, pending(), approve=True)
    assert decision.reason is Reason.SELF_APPROVAL
    assert change.state is ChangeState.PENDING
    assert not change.approvals


def test_other_admin_approves_then_change_applies() -> None:
    decision, change = decide(ADMIN2, pending(), approve=True)
    assert decision
    assert change.state is ChangeState.APPROVED
    assert may_apply(ADMIN1, change)
    done = applied(change)
    assert may_apply(ADMIN1, done).reason is Reason.NOT_APPROVED


def test_rejected_change_never_applies() -> None:
    _, change = decide(ADMIN2, pending(), approve=False)
    assert change.state is ChangeState.REJECTED
    assert not may_apply(ADMIN1, change)


def test_business_approver_cannot_decide_platform_changes() -> None:
    decision, change = decide(APPROVER, pending(), approve=True)
    assert decision.reason is Reason.NO_RULE
    assert change.state is ChangeState.PENDING


def test_forged_self_approval_cannot_be_applied() -> None:
    """Approvals passed to apply are re-checked: the requester's own record does not count."""
    forged = PendingChange(
        id="change-1",
        kind=PlatformChangeKind.CONNECTORS,
        target="connector:defender",
        requested_by="admin1",
        state=ChangeState.APPROVED,
        approvals=(ApprovalRecord(step=1, approver_id="admin1", approved=True),),
    )
    assert may_apply(ADMIN1, forged).reason is Reason.NOT_APPROVED


def test_apply_requires_approved_state() -> None:
    resource = Resource(
        kind=ResourceKind.PLATFORM,
        id="change-1",
        state="waiting_for_approval",
        requester_id="admin1",
    )
    ctx = Context(approvals=(ApprovalRecord(step=1, approver_id="admin2", approved=True),))
    assert can(ADMIN1, Action.PLATFORM_APPLY, resource, ctx).reason is Reason.NOT_APPROVED
