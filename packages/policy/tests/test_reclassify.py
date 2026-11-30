"""Reclassification: upgrades in scope, downgrades only with the data owner (MEDIUM 4)."""

import pytest

from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_policy import Action, Actor, ApprovalRecord, Context, Reason, Resource, can
from vibesoar_policy.model import WAITING_FOR_APPROVAL, ResourceKind

GROUP = "soc-l2"
WORKER = Actor(
    user_id="rkeller",
    roles=frozenset({Role.ANALYST_L2}),
    group_ids=frozenset({GROUP}),
    max_classification=Classification.CID,
)
OWNER = Actor(
    user_id="rhuber", roles=frozenset({Role.APPROVER}), max_classification=Classification.CID
)


def ticket(classification: Classification, state: str = "in_progress") -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-47702",
        ticket_type=TicketType.INCIDENT,
        state=state,
        classification=classification,
        assignment_group_id=GROUP,
        requester_id="rkeller",
        data_owner_id="rhuber",
    )


def ctx(new: Classification, *approvals: ApprovalRecord) -> Context:
    return Context(approvals=approvals, new_classification=new)


OWNER_OK = ApprovalRecord(step=1, approver_id="rhuber", approved=True)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (Classification.INTERNAL, Classification.CONFIDENTIAL),
        (Classification.INTERNAL, Classification.CID),
        (Classification.CONFIDENTIAL, Classification.CID),
    ],
)
def test_worker_in_scope_may_upgrade(old: Classification, new: Classification) -> None:
    assert can(WORKER, Action.TICKET_RECLASSIFY, ticket(old), ctx(new))


def test_upgrade_out_of_scope_is_denied() -> None:
    outsider = Actor(
        user_id="avogel",
        roles=frozenset({Role.ANALYST_L1}),
        group_ids=frozenset({"soc-l1"}),
        max_classification=Classification.CID,
    )
    decision = can(
        outsider, Action.TICKET_RECLASSIFY, ticket(Classification.INTERNAL), ctx(Classification.CID)
    )
    assert decision.reason is Reason.OUT_OF_SCOPE


def test_upgrade_beyond_own_clearance_is_denied() -> None:
    uncleared = Actor(
        user_id="lmeier",
        roles=frozenset({Role.ANALYST_L2}),
        group_ids=frozenset({GROUP}),
        max_classification=Classification.CONFIDENTIAL,
    )
    decision = can(
        uncleared,
        Action.TICKET_RECLASSIFY,
        ticket(Classification.INTERNAL),
        ctx(Classification.CID),
    )
    assert decision.reason is Reason.CLASSIFICATION


def test_ticket_update_cannot_carry_a_classification() -> None:
    assert not can(WORKER, Action.TICKET_RECLASSIFY, ticket(Classification.CID), Context()).allowed


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (Classification.CID, Classification.CONFIDENTIAL),
        (Classification.CID, Classification.INTERNAL),
        (Classification.CONFIDENTIAL, Classification.INTERNAL),
    ],
)
def test_downgrade_without_approval_is_denied(old: Classification, new: Classification) -> None:
    decision = can(WORKER, Action.TICKET_RECLASSIFY, ticket(old), ctx(new))
    assert decision.reason is Reason.NOT_APPROVED


def test_downgrade_with_data_owner_approval_is_allowed() -> None:
    assert can(
        WORKER,
        Action.TICKET_RECLASSIFY,
        ticket(Classification.CID),
        ctx(Classification.INTERNAL, OWNER_OK),
    )


def test_downgrade_approved_by_someone_other_than_the_owner_is_denied() -> None:
    other = ApprovalRecord(step=1, approver_id="msteiner", approved=True)
    decision = can(
        WORKER,
        Action.TICKET_RECLASSIFY,
        ticket(Classification.CID),
        ctx(Classification.INTERNAL, other),
    )
    assert decision.reason is Reason.NOT_APPROVED


def test_data_owner_cannot_approve_and_apply_their_own_downgrade() -> None:
    owner_worker = Actor(
        user_id="rhuber",
        roles=frozenset({Role.ANALYST_L2, Role.APPROVER}),
        group_ids=frozenset({GROUP}),
        max_classification=Classification.CID,
    )
    decision = can(
        owner_worker,
        Action.TICKET_RECLASSIFY,
        ticket(Classification.CID),
        ctx(Classification.INTERNAL, OWNER_OK),
    )
    assert decision.reason is Reason.NOT_APPROVED


def test_rejected_downgrade_is_denied() -> None:
    rejected = ApprovalRecord(step=1, approver_id="rhuber", approved=False)
    decision = can(
        WORKER,
        Action.TICKET_RECLASSIFY,
        ticket(Classification.CID),
        ctx(Classification.INTERNAL, rejected),
    )
    assert decision.reason is Reason.NOT_APPROVED


def test_data_owner_decides_a_proposed_downgrade() -> None:
    proposal = ticket(Classification.CID, state=WAITING_FOR_APPROVAL)
    decision = can(OWNER, Action.TICKET_RECLASSIFY_DECIDE, proposal)
    assert decision
    assert decision.step == 1


def test_proposer_cannot_decide_their_own_downgrade() -> None:
    self_owner = Actor(
        user_id="rkeller", roles=frozenset({Role.APPROVER}), max_classification=Classification.CID
    )
    proposal = Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-47702",
        state=WAITING_FOR_APPROVAL,
        classification=Classification.CID,
        requester_id="rkeller",
        data_owner_id="rkeller",
    )
    assert can(self_owner, Action.TICKET_RECLASSIFY_DECIDE, proposal).reason is (
        Reason.SELF_APPROVAL
    )


def test_non_owner_approver_cannot_decide_a_downgrade() -> None:
    other = Actor(
        user_id="msteiner", roles=frozenset({Role.APPROVER}), max_classification=Classification.CID
    )
    proposal = ticket(Classification.CID, state=WAITING_FOR_APPROVAL)
    assert can(other, Action.TICKET_RECLASSIFY_DECIDE, proposal).reason is (
        Reason.NOT_ELIGIBLE_APPROVER
    )
