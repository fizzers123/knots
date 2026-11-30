"""Four-eyes engine and segregation of duties (NFR-05, NFR-16).

Requirements are data: an ordered list of approval steps per action risk class, per
request ticket type and for platform changes, read from the active ``PolicySet``
(``active_policy()``, CF-010). Each step names who may fill it.
Rules that hold for every step:

- neither the requester nor the creator approves the request (admins included),
- one person fills at most one step of the same subject,
- a single rejection ends the approval,
- a member of a bound group (``groupBoundApprovers``, ADR 0028 PD7) decides only the
  ``group`` steps naming their own group, and nothing through the general tables
  (``approver_group_bound``), whatever other team or role they hold.

The requirements live in ``baseline.BASELINE`` (CF-010). The module's requirement names
are its aliases, for the tests that iterate them; decision code reads ``active_policy()``
instead (``make lint-bans``). The second part describes a requirement for the approvals
inbox and the approval progress.
"""

from collections.abc import Sequence, Set
from enum import StrEnum

from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalStepLabel,
    ApprovalStepStatus,
    FourEyesRule,
    RiskClass,
    Role,
    TicketType,
)
from vibesoar_policy.active import active_policy
from vibesoar_policy.baseline import ANY_APPROVER_STEP as _ANY_APPROVER
from vibesoar_policy.baseline import APPROVER_ROLES as _APPROVER
from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.baseline import NONE as NONE
from vibesoar_policy.baseline import OWNER_STEP as _OWNER
from vibesoar_policy.baseline import PLATFORM_ADMIN_ROLES as _PLATFORM_ADMIN
from vibesoar_policy.baseline import RESPONDER_OR_APPROVER_ROLES as _RESPONDER_OR_APPROVER
from vibesoar_policy.baseline import SENIOR_ROLES as _SENIOR
from vibesoar_policy.baseline import TEAM_STEP as _TEAM
from vibesoar_policy.model import (
    ApprovalRecord,
    Decision,
    Reason,
    Resource,
    ResourceKind,
    Subject,
    allow,
    awaiting_decision,
    deny,
)
from vibesoar_policy.policy_set import ApprovalRequirement as ApprovalRequirement
from vibesoar_policy.policy_set import ApprovalStep as ApprovalStep
from vibesoar_policy.policy_set import ApproverScope as ApproverScope


class ApprovalStatus(StrEnum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


ACTION_REQUIREMENTS = BASELINE.action_requirements
"""Alias of ``BASELINE.action_requirements``: risk class decides whether a second
approver is needed (NFR-05)."""
BLAST_RADIUS_STEP = BASELINE.blast_radius_step
"""Alias of ``BASELINE.blast_radius_step``: added when a run exceeds the action's
blast-radius limit, or when a destructive action has no limit at all and its risk class
asks for no approval (NFR-16)."""
REQUEST_REQUIREMENTS = BASELINE.request_requirements
"""Alias of ``BASELINE.request_requirements``: the approvable ticket types. Incidents
and the other tasks are absent on purpose."""
ROUTED_REQUIREMENTS = BASELINE.routed_requirements
"""Alias of ``BASELINE.routed_requirements``: portal requests routed to named people
(ADR 0012), when routing assigned every step to a distinct person."""
ACCESS_SESSION_REQUIREMENT = BASELINE.access_session_requirement
"""Alias of ``BASELINE.access_session_requirement``: JIT access that is not
auto-approved (see ``vibesoar_policy.jit``)."""
RECLASSIFY_DOWNGRADE_REQUIREMENT = BASELINE.reclassify_downgrade_requirement
"""Alias of ``BASELINE.reclassify_downgrade_requirement``: lowering a ticket's
classification; the data owner approves, someone else proposes."""
PLATFORM_REQUIREMENT = BASELINE.platform_requirement
"""Alias of ``BASELINE.platform_requirement``: platform changes need a second admin,
admins cannot approve their own changes."""


def requirement_for_action(
    risk_class: RiskClass,
    target_count: int = 0,
    blast_radius_limit: int | None = None,
    *,
    destructive: bool = False,
) -> ApprovalRequirement:
    policy = active_policy()
    base = policy.action_requirements[risk_class]
    if blast_radius_limit is not None and target_count > blast_radius_limit:
        return ApprovalRequirement(steps=(*base.steps, policy.blast_radius_step))
    if destructive and blast_radius_limit is None and not base.steps:
        return ApprovalRequirement(steps=(policy.blast_radius_step,))
    return base


def requirement_for_request(
    ticket_type: TicketType, step_assignees: Sequence[str] = ()
) -> ApprovalRequirement | None:
    """``None`` for types that are not requests and can never be approved."""
    policy = active_policy()
    routed = policy.routed_requirements.get(ticket_type)
    if (
        routed is not None
        and len(step_assignees) == routed.approvals_needed
        and all(step_assignees)
        and len(set(step_assignees)) == len(step_assignees)
    ):
        return routed
    return policy.request_requirements.get(ticket_type)


def requirement_for(resource: Resource) -> ApprovalRequirement | None:
    """The requirement that applies to a resource, ``None`` if it is not approvable."""
    match resource.kind:
        case ResourceKind.TICKET:
            if resource.ticket_type is None:
                return None
            return requirement_for_request(resource.ticket_type, resource.step_assignees)
        case ResourceKind.ACTION_RUN:
            if resource.risk_class is None:
                return None
            return requirement_for_action(
                resource.risk_class,
                resource.target_count,
                resource.blast_radius_limit,
                destructive=resource.destructive,
            )
        case ResourceKind.ACCESS_SESSION:
            return active_policy().access_session_requirement
        case ResourceKind.PLATFORM:
            return active_policy().platform_requirement
        case _:
            return None


def status(requirement: ApprovalRequirement, approvals: Sequence[ApprovalRecord]) -> ApprovalStatus:
    if any(not a.approved for a in approvals):
        return ApprovalStatus.REJECTED
    if not requirement.steps:
        return ApprovalStatus.NOT_REQUIRED
    approved_steps = {a.step for a in approvals if a.approved}
    if all(step in approved_steps for step in range(1, requirement.approvals_needed + 1)):
        return ApprovalStatus.APPROVED
    return ApprovalStatus.PENDING


def next_step(requirement: ApprovalRequirement, approvals: Sequence[ApprovalRecord]) -> int | None:
    """The first step (1-based) still without an approval, ``None`` when complete."""
    approved_steps = {a.step for a in approvals if a.approved}
    for number in range(1, requirement.approvals_needed + 1):
        if number not in approved_steps:
            return number
    return None


def is_party(user_id: str, resource: Resource) -> bool:
    """True if ``user_id`` requested or created ``resource``, is the person it is for, or
    the requester is unknown (an unknown requester cannot be proven different from the
    approver)."""
    return resource.requester_id is None or user_id in {
        resource.requester_id,
        resource.creator_id,
        resource.requested_for_id,
    }


def independently_approved(
    requirement: ApprovalRequirement, approvals: Sequence[ApprovalRecord], resource: Resource
) -> bool:
    """Complete approval by distinct people who are not parties to ``resource``.

    Used where a change is applied, so approvals passed in cannot launder a self-approval.
    """
    if status(requirement, approvals) is not ApprovalStatus.APPROVED:
        return False
    approvers = [a.approver_id for a in approvals if a.approved]
    if len(set(approvers)) != len(approvers):
        return False
    if any(is_party(a, resource) for a in approvers):
        return False
    for number, step in enumerate(requirement.steps, start=1):
        if step.scope is ApproverScope.DATA_OWNER and not any(
            a.approved and a.step == number and a.approver_id == resource.data_owner_id
            for a in approvals
        ):
            return False
        if step.scope is ApproverScope.ASSIGNED and not any(
            a.approved and a.step == number and a.approver_id == _assignee(resource, number)
            for a in approvals
        ):
            return False
    return True


def _assignee(resource: Resource, number: int) -> str | None:
    if 1 <= number <= len(resource.step_assignees):
        return resource.step_assignees[number - 1] or None
    return None


def bound_groups(subject: Subject) -> Set[str]:
    """The bound groups (``groupBoundApprovers``) the subject is a member of. A member of
    one is bound as a person: switching roles or being in other teams too changes
    nothing (R4, ADR 0028 PD7 "the bound group wins")."""
    return frozenset(subject.group_ids) & active_policy().group_bound_approvers


def _fits(subject: Subject, step: ApprovalStep, number: int, resource: Resource) -> bool:
    if not subject.roles & step.roles:
        return False
    match step.scope:
        case ApproverScope.GROUP:
            return step.group is not None and step.group in subject.group_ids
        case ApproverScope.ASSIGNED:
            return _assignee(resource, number) == subject.user_id
        case ApproverScope.ANY:
            return True
        case ApproverScope.ASSIGNMENT_GROUP:
            group = resource.assignment_group_id
            return group is not None and group in subject.group_ids
        case ApproverScope.DATA_OWNER:
            return resource.data_owner_id is not None and resource.data_owner_id == subject.user_id


def check_approver(
    subject: Subject,
    resource: Resource,
    approvals: Sequence[ApprovalRecord] = (),
    requirement: ApprovalRequirement | None = None,
) -> Decision:
    """May ``subject`` decide (approve or reject) the next approval step of ``resource``?

    The general tables: action runs, the blast radius, requests, routed approvals, JIT
    access, downgrades. A member of a bound group never decides here
    (``approver_group_bound``)."""
    if bound_groups(subject):
        return deny(Reason.APPROVER_GROUP_BOUND)
    required = requirement if requirement is not None else requirement_for(resource)
    if required is None or not required.steps:
        return deny(Reason.NOT_APPROVABLE)
    if not awaiting_decision(resource.ticket_type, resource.state):
        if is_party(subject.user_id, resource):
            return deny(Reason.SELF_APPROVAL)
        return deny(Reason.NOT_WAITING)
    return check_steps(subject, resource, approvals, required)


def check_steps(
    subject: Subject,
    resource: Resource,
    approvals: Sequence[ApprovalRecord],
    required: ApprovalRequirement,
) -> Decision:
    """The four-eyes rules of every step, once the subject waits for a decision: never a
    party, never twice, the next step only, and only who fits it. A bound group's member
    fits only a ``group`` step naming one of their bound groups (``approver_group_bound``);
    the caller decides where such steps may stand (``vibesoar_policy.breaches``)."""
    if not required.steps:
        return deny(Reason.NOT_APPROVABLE)
    if is_party(subject.user_id, resource):
        return deny(Reason.SELF_APPROVAL)
    if status(required, approvals) is not ApprovalStatus.PENDING:
        return deny(Reason.ALREADY_DECIDED)
    if any(a.approver_id == subject.user_id for a in approvals):
        return deny(Reason.SAME_APPROVER_TWICE)
    step = next_step(required, approvals)
    if step is None:
        return deny(Reason.ALREADY_DECIDED)
    current = required.steps[step - 1]
    bound = bound_groups(subject)
    if bound and not (current.scope is ApproverScope.GROUP and current.group in bound):
        return deny(Reason.APPROVER_GROUP_BOUND)
    if not _fits(subject, current, step, resource):
        return deny(Reason.NOT_ELIGIBLE_APPROVER)
    return allow(step=step)


ROUTED_STEP_LABELS: dict[TicketType, tuple[ApprovalStepLabel, ...]] = {
    TicketType.ACCESS_REQUEST: (ApprovalStepLabel.LINE_MANAGER, ApprovalStepLabel.SERVICE_OWNER),
}
"""Who the routed steps go to (``portal.routing``), per position."""

_LABEL_BY_ROLES: dict[frozenset[Role], ApprovalStepLabel] = {
    _APPROVER: ApprovalStepLabel.APPROVER,
    _SENIOR: ApprovalStepLabel.SENIOR_ANALYST,
    _RESPONDER_OR_APPROVER: ApprovalStepLabel.RESPONDER_OR_APPROVER,
    _PLATFORM_ADMIN: ApprovalStepLabel.PLATFORM_ADMIN,
}


def step_labels(
    requirement: ApprovalRequirement, ticket_type: TicketType | None = None
) -> tuple[ApprovalStepLabel, ...]:
    """Each step of ``requirement`` in role terms, never naming a person."""
    routed = ROUTED_STEP_LABELS.get(ticket_type) if ticket_type is not None else None
    labels: list[ApprovalStepLabel] = []
    for number, step in enumerate(requirement.steps, start=1):
        match step.scope:
            case ApproverScope.ASSIGNED:
                fits = routed is not None and number <= len(routed)
                labels.append(routed[number - 1] if routed and fits else ApprovalStepLabel.APPROVER)
            case ApproverScope.DATA_OWNER:
                labels.append(ApprovalStepLabel.DATA_OWNER)
            case ApproverScope.ASSIGNMENT_GROUP | ApproverScope.GROUP:
                labels.append(ApprovalStepLabel.TEAM_APPROVER)
            case ApproverScope.ANY:
                labels.append(_LABEL_BY_ROLES.get(step.roles, ApprovalStepLabel.APPROVER))
    return tuple(labels)


_REQUEST_RULES: dict[tuple[ApprovalStep, ...], FourEyesRule] = {
    (_OWNER, _TEAM): FourEyesRule.OWNER_THEN_TEAM,
    (_OWNER,): FourEyesRule.OWNER,
    (_OWNER, _ANY_APPROVER): FourEyesRule.OWNER_THEN_APPROVER,
    (_ANY_APPROVER,): FourEyesRule.ONE_APPROVER,
}


def request_rule(ticket_type: TicketType, requirement: ApprovalRequirement) -> FourEyesRule:
    """The rule key of a request ticket's requirement."""
    if requirement is active_policy().routed_requirements.get(ticket_type):
        return FourEyesRule.ROUTED_ACCESS_REQUEST
    return _REQUEST_RULES.get(requirement.steps, FourEyesRule.ONE_APPROVER)


def action_rule(risk_class: RiskClass, requirement: ApprovalRequirement) -> FourEyesRule:
    """The rule key of an action run: an extra step over the risk class's requirement is
    the blast-radius step (NFR-16)."""
    base = active_policy().action_requirements[risk_class]
    if requirement.approvals_needed > base.approvals_needed:
        return FourEyesRule.ACTION_BLAST_RADIUS
    if requirement.approvals_needed >= 2:
        return FourEyesRule.ACTION_TWO_APPROVALS
    return FourEyesRule.ACTION_ONE_APPROVAL


def access_session_rule(requirement: ApprovalRequirement) -> FourEyesRule:
    if requirement.approvals_needed >= 2:
        return FourEyesRule.ACCESS_SESSION_TIER0
    return FourEyesRule.ACCESS_SESSION


def step_statuses(
    steps_total: int,
    decisions: dict[int, ApprovalDecision],
    *,
    open_for_decision: bool,
) -> tuple[ApprovalStepStatus, ...]:
    """Status per step from the decisions by step number. After a rejection, and once
    the subject no longer waits for a decision, the undecided steps are ``skipped``."""
    rejected = ApprovalDecision.REJECT in decisions.values()
    result: list[ApprovalStepStatus] = []
    for number in range(1, steps_total + 1):
        decision = decisions.get(number)
        if decision is ApprovalDecision.APPROVE:
            result.append(ApprovalStepStatus.APPROVED)
        elif decision is ApprovalDecision.REJECT:
            result.append(ApprovalStepStatus.REJECTED)
        elif rejected or not open_for_decision:
            result.append(ApprovalStepStatus.SKIPPED)
        else:
            result.append(ApprovalStepStatus.PENDING)
    return tuple(result)
