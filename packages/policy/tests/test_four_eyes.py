"""Four-eyes and segregation of duties (NFR-05, NFR-16)."""

import pytest

from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalStepLabel,
    ApprovalStepStatus,
    Classification,
    FourEyesRule,
    RiskClass,
    Role,
    TicketType,
)
from vibesoar_policy import Action, Actor, ApprovalRecord, Context, Reason, Resource, can
from vibesoar_policy.four_eyes import (
    ACTION_REQUIREMENTS,
    REQUEST_REQUIREMENTS,
    ROUTED_REQUIREMENTS,
    ApprovalStatus,
    ApproverScope,
    action_rule,
    check_approver,
    next_step,
    request_rule,
    requirement_for,
    requirement_for_action,
    requirement_for_request,
    status,
    step_labels,
    step_statuses,
)
from vibesoar_policy.model import WAITING_FOR_APPROVAL, ResourceKind, awaiting_decision

NETSEC = "network-security"


def actor(user_id: str, *roles: Role, groups: frozenset[str] = frozenset()) -> Actor:
    return Actor(
        user_id=user_id,
        roles=frozenset(roles),
        group_ids=groups,
        max_classification=Classification.CONFIDENTIAL,
    )


MSTEINER = actor("msteiner", Role.APPROVER, groups=frozenset({NETSEC}))
RHUBER = actor("rhuber", Role.APPROVER)
RKELLER = actor("rkeller", Role.ANALYST_L2)


def fw_request(requester: str = "rkeller", state: str = WAITING_FOR_APPROVAL) -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id="FW-REQ-31402",
        ticket_type=TicketType.FIREWALL_REQUEST,
        state=state,
        assignment_group_id=NETSEC,
        requester_id=requester,
        data_owner_id="rhuber",
    )


def run(risk: RiskClass, requester: str = "rkeller", targets: int = 1) -> Resource:
    return Resource(
        kind=ResourceKind.ACTION_RUN,
        id="run-1",
        ticket_id="SEC-INC-48213",
        state=WAITING_FOR_APPROVAL,
        assignment_group_id="soc-l2",
        requester_id=requester,
        risk_class=risk,
        target_count=targets,
        blast_radius_limit=5,
    )


APPROVALS_BY_RISK = {
    RiskClass.LOW: 0,
    RiskClass.MEDIUM: 1,
    RiskClass.HIGH: 1,
    RiskClass.CRITICAL: 2,
}


@pytest.mark.parametrize(("risk", "needed"), APPROVALS_BY_RISK.items())
def test_approvals_needed_per_risk_class(risk: RiskClass, needed: int) -> None:
    assert requirement_for_action(risk).approvals_needed == needed
    assert set(ACTION_REQUIREMENTS) == set(RiskClass)


ELIGIBLE_FIRST_APPROVER: dict[RiskClass, set[Role]] = {
    RiskClass.LOW: set(),
    RiskClass.MEDIUM: {Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD, Role.APPROVER},
    RiskClass.HIGH: {Role.INCIDENT_RESPONDER, Role.APPROVER},
    RiskClass.CRITICAL: {Role.INCIDENT_RESPONDER, Role.APPROVER},
}


@pytest.mark.parametrize("risk", list(RiskClass))
@pytest.mark.parametrize("role", list(Role))
def test_who_may_approve_an_action_run_by_role_and_risk(role: Role, risk: RiskClass) -> None:
    approver = actor("other1", role)
    decision = can(approver, Action.ACTION_RUN_DECIDE, run(risk))
    assert decision.allowed is (role in ELIGIBLE_FIRST_APPROVER[risk]), decision.reason


def test_critical_second_step_needs_the_approver_role() -> None:
    first = [ApprovalRecord(step=1, approver_id="ir1", approved=True)]
    resource = run(RiskClass.CRITICAL)
    responder = actor("ir2", Role.INCIDENT_RESPONDER)
    approver = actor("appr1", Role.APPROVER)
    ctx = Context(approvals=tuple(first))
    assert can(responder, Action.ACTION_RUN_DECIDE, resource, ctx).reason is (
        Reason.NOT_ELIGIBLE_APPROVER
    )
    decision = can(approver, Action.ACTION_RUN_DECIDE, resource, ctx)
    assert decision
    assert decision.step == 2


def test_blast_radius_adds_an_approval() -> None:
    assert requirement_for_action(RiskClass.LOW, target_count=5, blast_radius_limit=5).steps == ()
    over = requirement_for_action(RiskClass.LOW, target_count=6, blast_radius_limit=5)
    assert over.approvals_needed == 1
    assert requirement_for(run(RiskClass.HIGH, targets=6)) is not None
    assert requirement_for_action(RiskClass.HIGH, 6, 5).approvals_needed == 2


REQUEST_APPROVALS = {
    TicketType.FIREWALL_REQUEST: 2,
    TicketType.FIREWALL_CHANGE: 2,
    TicketType.RULE_RECERTIFICATION: 1,
    TicketType.ACCESS_REQUEST: 2,
    TicketType.JOINER: 1,
    TicketType.MOVER: 1,
    TicketType.LEAVER: 0,
    TicketType.ACCESS_REVIEW: 1,
    TicketType.SERVICE_REQUEST: 1,
    TicketType.SECURITY_EXCEPTION: 1,
}


@pytest.mark.parametrize("ticket_type", list(TicketType))
def test_request_requirement_per_ticket_type(ticket_type: TicketType) -> None:
    requirement = requirement_for_request(ticket_type)
    if ticket_type in REQUEST_APPROVALS:
        assert requirement is not None
        assert requirement.approvals_needed == REQUEST_APPROVALS[ticket_type]
    else:
        assert requirement is None
    assert set(REQUEST_REQUIREMENTS) == set(REQUEST_APPROVALS)


@pytest.mark.parametrize(
    "ticket_type", [TicketType.INCIDENT, TicketType.PROBLEM, TicketType.LEAVER]
)
def test_non_approvable_tickets_cannot_be_decided(ticket_type: TicketType) -> None:
    ticket = Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-48213",
        ticket_type=ticket_type,
        state=WAITING_FOR_APPROVAL,
        requester_id="rkeller",
    )
    decision = can(RHUBER, Action.TICKET_DECIDE, ticket)
    assert decision.reason is Reason.NOT_APPROVABLE


def _exception(state: str, requester: str = "agrc") -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id="SEC-EXC-48600",
        ticket_type=TicketType.SECURITY_EXCEPTION,
        state=state,
        classification=Classification.INTERNAL,
        assignment_group_id="grc",
        requester_id=requester,
        creator_id=requester,
    )


def test_an_exception_is_decided_by_an_approver_while_assessing() -> None:
    assert awaiting_decision(TicketType.SECURITY_EXCEPTION, "assessing")
    assert not awaiting_decision(TicketType.SECURITY_EXCEPTION, WAITING_FOR_APPROVAL)
    assert can(RHUBER, Action.TICKET_DECIDE, _exception("assessing")).step == 1
    for state in ("requested", "approved", "active"):
        decision = can(RHUBER, Action.TICKET_DECIDE, _exception(state))
        assert decision.reason in {Reason.NOT_WAITING, Reason.NO_RULE}, state
    own = can(RHUBER, Action.TICKET_DECIDE, _exception("assessing", requester="rhuber"))
    assert own.reason is Reason.SELF_APPROVAL
    assert not can(RKELLER, Action.TICKET_DECIDE, _exception("assessing"))


def test_approver_cannot_approve_their_own_request() -> None:
    """The same person, on every approvable kind."""
    own = fw_request(requester="rhuber")
    decision = can(RHUBER, Action.TICKET_DECIDE, own)
    assert not decision
    assert decision.reason is Reason.SELF_APPROVAL
    for kind, risk in [
        (ResourceKind.ACTION_RUN, RiskClass.HIGH),
        (ResourceKind.ACCESS_SESSION, None),
    ]:
        resource = Resource(
            kind=kind, state=WAITING_FOR_APPROVAL, requester_id="rhuber", risk_class=risk
        )
        action = (
            Action.ACTION_RUN_DECIDE
            if kind is ResourceKind.ACTION_RUN
            else Action.ACCESS_SESSION_DECIDE
        )
        assert can(RHUBER, action, resource).reason is Reason.SELF_APPROVAL


def test_approver_with_every_role_still_cannot_self_approve() -> None:
    everything = Actor(
        user_id="rhuber",
        roles=frozenset(Role),
        group_ids=frozenset({NETSEC}),
        max_classification=Classification.CID,
    )
    assert can(everything, Action.TICKET_DECIDE, fw_request(requester="rhuber")).reason is (
        Reason.SELF_APPROVAL
    )


def test_unknown_requester_is_treated_as_self_approval() -> None:
    ticket = Resource(
        kind=ResourceKind.TICKET,
        id="SVC-REQ-10001",
        ticket_type=TicketType.SERVICE_REQUEST,
        state=WAITING_FOR_APPROVAL,
    )
    assert can(RHUBER, Action.TICKET_DECIDE, ticket).reason is Reason.SELF_APPROVAL


def test_admin_cannot_approve_own_platform_change() -> None:
    """A business approver cannot sign off platform changes either."""
    admin1 = actor("admin1", Role.PLATFORM_ADMIN)
    admin2 = actor("admin2", Role.PLATFORM_ADMIN)
    change = Resource(
        kind=ResourceKind.PLATFORM,
        id="connector:defender",
        state=WAITING_FOR_APPROVAL,
        requester_id="admin1",
    )
    assert can(admin1, Action.PLATFORM_DECIDE, change).reason is Reason.SELF_APPROVAL
    assert can(admin2, Action.PLATFORM_DECIDE, change)
    assert not can(RHUBER, Action.PLATFORM_DECIDE, change)


def test_admin_cannot_approve_business_requests() -> None:
    admin = actor("admin1", Role.PLATFORM_ADMIN, groups=frozenset({NETSEC}))
    assert can(admin, Action.TICKET_DECIDE, fw_request()).reason is Reason.NO_RULE


def test_firewall_request_needs_business_owner_then_network_security() -> None:
    """Step 1 is the data owner: Network Security may not jump ahead. The business owner
    cannot also fill step 2, and an approver outside Network Security does not fit it."""
    ticket = fw_request()
    assert can(MSTEINER, Action.TICKET_DECIDE, ticket).reason is Reason.NOT_ELIGIBLE_APPROVER
    first = can(RHUBER, Action.TICKET_DECIDE, ticket)
    assert first
    assert first.step == 1
    approvals = (ApprovalRecord(step=1, approver_id="rhuber", approved=True),)
    ctx = Context(approvals=approvals)
    rhuber_in_netsec = actor("rhuber", Role.APPROVER, groups=frozenset({NETSEC}))
    assert can(rhuber_in_netsec, Action.TICKET_DECIDE, ticket, ctx).reason is (
        Reason.SAME_APPROVER_TWICE
    )
    second = can(MSTEINER, Action.TICKET_DECIDE, ticket, ctx)
    assert second
    assert second.step == 2
    outsider = actor("approver9", Role.APPROVER)
    assert can(outsider, Action.TICKET_DECIDE, ticket, ctx).reason is Reason.NOT_ELIGIBLE_APPROVER


def test_data_owner_step_without_owner_cannot_be_filled() -> None:
    ticket = Resource(
        kind=ResourceKind.TICKET,
        id="FW-RCT-10001",
        ticket_type=TicketType.RULE_RECERTIFICATION,
        state=WAITING_FOR_APPROVAL,
        requester_id="rkeller",
    )
    assert REQUEST_REQUIREMENTS[TicketType.RULE_RECERTIFICATION].steps[0].scope is (
        ApproverScope.DATA_OWNER
    )
    assert can(RHUBER, Action.TICKET_DECIDE, ticket).reason is Reason.NOT_ELIGIBLE_APPROVER


def test_decision_only_while_waiting_for_approval() -> None:
    ticket = fw_request(state="open")
    assert can(RHUBER, Action.TICKET_DECIDE, ticket).reason is Reason.NOT_WAITING


def test_rejection_ends_the_approval() -> None:
    approvals = (ApprovalRecord(step=1, approver_id="rhuber", approved=False),)
    ctx = Context(approvals=approvals)
    assert can(MSTEINER, Action.TICKET_DECIDE, fw_request(), ctx).reason is (Reason.ALREADY_DECIDED)


def test_completed_approval_cannot_be_decided_again() -> None:
    approvals = (
        ApprovalRecord(step=1, approver_id="rhuber", approved=True),
        ApprovalRecord(step=2, approver_id="msteiner", approved=True),
    )
    other = actor("approver9", Role.APPROVER, groups=frozenset({NETSEC}))
    decision = check_approver(other, fw_request(), approvals)
    assert decision.reason is Reason.ALREADY_DECIDED


def test_approver_must_be_cleared_for_the_ticket() -> None:
    ticket = Resource(
        kind=ResourceKind.TICKET,
        id="SVC-REQ-10001",
        ticket_type=TicketType.SERVICE_REQUEST,
        state=WAITING_FOR_APPROVAL,
        requester_id="rkeller",
        classification=Classification.CID,
    )
    assert can(RHUBER, Action.TICKET_DECIDE, ticket).reason is Reason.CLASSIFICATION


def test_status_progression() -> None:
    req = REQUEST_REQUIREMENTS[TicketType.FIREWALL_REQUEST]
    one = ApprovalRecord(step=1, approver_id="rhuber", approved=True)
    two = ApprovalRecord(step=2, approver_id="msteiner", approved=True)
    assert status(req, ()) is ApprovalStatus.PENDING
    assert next_step(req, ()) == 1
    assert status(req, (one,)) is ApprovalStatus.PENDING
    assert next_step(req, (one,)) == 2
    assert status(req, (one, two)) is ApprovalStatus.APPROVED
    assert next_step(req, (one, two)) is None
    reject = ApprovalRecord(step=2, approver_id="msteiner", approved=False)
    assert status(req, (one, reject)) is ApprovalStatus.REJECTED
    assert status(REQUEST_REQUIREMENTS[TicketType.LEAVER], ()) is ApprovalStatus.NOT_REQUIRED


def test_requester_can_never_approve_even_as_analyst() -> None:
    assert can(RKELLER, Action.ACTION_RUN_DECIDE, run(RiskClass.MEDIUM)).reason is (
        Reason.SELF_APPROVAL
    )


def test_creator_cannot_approve_request_filed_for_a_colleague() -> None:
    """HIGH 1: rhuber files a request naming rkeller as requester, then tries to approve."""
    filed_for_colleague = Resource(
        kind=ResourceKind.TICKET,
        id="FW-REQ-31403",
        ticket_type=TicketType.FIREWALL_REQUEST,
        state=WAITING_FOR_APPROVAL,
        assignment_group_id=NETSEC,
        requester_id="rkeller",
        creator_id="rhuber",
        data_owner_id="rhuber",
    )
    decision = can(RHUBER, Action.TICKET_DECIDE, filed_for_colleague)
    assert not decision
    assert decision.reason is Reason.SELF_APPROVAL


def test_creator_cannot_approve_action_run_or_session() -> None:
    for kind, action, risk in [
        (ResourceKind.ACTION_RUN, Action.ACTION_RUN_DECIDE, RiskClass.HIGH),
        (ResourceKind.ACCESS_SESSION, Action.ACCESS_SESSION_DECIDE, None),
    ]:
        resource = Resource(
            kind=kind,
            state=WAITING_FOR_APPROVAL,
            requester_id="rkeller",
            creator_id="rhuber",
            risk_class=risk,
        )
        assert can(RHUBER, action, resource).reason is Reason.SELF_APPROVAL


def test_system_created_request_can_be_approved_by_others() -> None:
    ticket = Resource(
        kind=ResourceKind.TICKET,
        id="SVC-REQ-10001",
        ticket_type=TicketType.SERVICE_REQUEST,
        state=WAITING_FOR_APPROVAL,
        requester_id="rkeller",
        creator_id=None,
    )
    assert can(RHUBER, Action.TICKET_DECIDE, ticket)


def test_destructive_action_without_blast_radius_limit_needs_an_approval() -> None:
    """With a limit, low-risk destructive runs inside the limit stay approval-free. Higher
    risk classes already need approval; nothing is added."""
    assert requirement_for_action(RiskClass.LOW, destructive=True).approvals_needed == 1
    assert requirement_for_action(RiskClass.LOW, destructive=False).approvals_needed == 0
    assert requirement_for_action(RiskClass.LOW, 1, 5, destructive=True).approvals_needed == 0
    assert requirement_for_action(RiskClass.HIGH, destructive=True).approvals_needed == 1
    resource = Resource(
        kind=ResourceKind.ACTION_RUN,
        state=WAITING_FOR_APPROVAL,
        requester_id="rkeller",
        risk_class=RiskClass.LOW,
        destructive=True,
    )
    assert can(actor("ir1", Role.INCIDENT_RESPONDER), Action.ACTION_RUN_DECIDE, resource)


def test_routed_access_request_steps_are_line_manager_then_service_owner() -> None:
    """Describing requirements (UX-0)."""
    routed = ROUTED_REQUIREMENTS[TicketType.ACCESS_REQUEST]
    assert step_labels(routed, TicketType.ACCESS_REQUEST) == (
        ApprovalStepLabel.LINE_MANAGER,
        ApprovalStepLabel.SERVICE_OWNER,
    )
    assert request_rule(TicketType.ACCESS_REQUEST, routed) is FourEyesRule.ROUTED_ACCESS_REQUEST


def test_request_rules_and_labels_follow_the_requirement() -> None:
    from vibesoar_policy.four_eyes import REQUEST_REQUIREMENTS

    firewall = REQUEST_REQUIREMENTS[TicketType.FIREWALL_REQUEST]
    assert step_labels(firewall) == (ApprovalStepLabel.DATA_OWNER, ApprovalStepLabel.TEAM_APPROVER)
    assert request_rule(TicketType.FIREWALL_REQUEST, firewall) is FourEyesRule.OWNER_THEN_TEAM
    fallback = REQUEST_REQUIREMENTS[TicketType.ACCESS_REQUEST]
    assert request_rule(TicketType.ACCESS_REQUEST, fallback) is FourEyesRule.OWNER_THEN_APPROVER
    joiner = REQUEST_REQUIREMENTS[TicketType.JOINER]
    assert request_rule(TicketType.JOINER, joiner) is FourEyesRule.ONE_APPROVER
    assert step_labels(joiner) == (ApprovalStepLabel.APPROVER,)


def test_action_rules_name_the_blast_radius_step() -> None:
    from vibesoar_policy.four_eyes import requirement_for_action

    critical = requirement_for_action(RiskClass.CRITICAL)
    assert action_rule(RiskClass.CRITICAL, critical) is FourEyesRule.ACTION_TWO_APPROVALS
    assert step_labels(critical) == (
        ApprovalStepLabel.RESPONDER_OR_APPROVER,
        ApprovalStepLabel.APPROVER,
    )
    medium = requirement_for_action(RiskClass.MEDIUM)
    assert action_rule(RiskClass.MEDIUM, medium) is FourEyesRule.ACTION_ONE_APPROVAL
    assert step_labels(medium) == (ApprovalStepLabel.SENIOR_ANALYST,)
    wide = requirement_for_action(RiskClass.HIGH, 9, 5)
    assert action_rule(RiskClass.HIGH, wide) is FourEyesRule.ACTION_BLAST_RADIUS


def test_step_statuses_skip_after_a_rejection_or_once_closed() -> None:
    approve, reject = ApprovalDecision.APPROVE, ApprovalDecision.REJECT
    pending, approved = ApprovalStepStatus.PENDING, ApprovalStepStatus.APPROVED
    skipped, rejected = ApprovalStepStatus.SKIPPED, ApprovalStepStatus.REJECTED
    assert step_statuses(2, {1: approve}, open_for_decision=True) == (approved, pending)
    assert step_statuses(2, {1: reject}, open_for_decision=True) == (rejected, skipped)
    assert step_statuses(2, {}, open_for_decision=False) == (skipped, skipped)
