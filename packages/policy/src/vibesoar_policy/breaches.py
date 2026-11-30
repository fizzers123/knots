"""Personal-data breaches (AN-010, ADR 0028 PD3 and PD7): who opens one, and the four-eyes
of its sign-off, drafts and notices.

Pure functions over plain values, like the rest of the package. The API module
``vibesoar_api.breaches`` (AN-013) calls them; the ``privacy`` configuration (AN-012) gives
the controllers and their DPO teams, which the caller passes in.

- **Opening a breach** (:func:`may_open_breach`): from a ticket, by anyone who works it
  (``ticket.update`` on it); stand-alone or from any ticket they can read, by a member of a
  DPO team named in ``privacy`` whose role works breaches (``workByTicketType``). The new
  breach is routed to the controller's DPO team. Nobody opens one while no ``rbac`` version
  names ``data_breach`` (deny by default).
- **Deciding** (:func:`may_decide_breach`; :func:`may_decide_breach_correction` for a
  correction of awareness, with the sign-off's steps, AN-060): the steps
  ``breaches.<controller>.<step>`` of the active ``rbac`` version, each a ``group`` step
  naming the controller's DPO team. Anything else, or no steps, refuses every decision
  (``breach_steps_mismatch``, fail closed). The decider is never the author of what is
  decided (the assessor, the draft's or the notice's writer, who asked for a correction),
  the requester or the creator of the breach, nor the filler of an earlier step, and must
  read the breach. A member of a bound group fits here: these are the ``group``
  steps the guard of PD7 leaves to them.
"""

from collections.abc import Sequence, Set
from types import MappingProxyType
from typing import Final

from vibesoar_contracts.enums import TicketType
from vibesoar_policy.active import active_policy
from vibesoar_policy.engine import can, ticket_type_enabled
from vibesoar_policy.four_eyes import check_steps
from vibesoar_policy.model import (
    Action,
    ApprovalRecord,
    Decision,
    Reason,
    Resource,
    ResourceKind,
    Subject,
    allow,
    deny,
)
from vibesoar_policy.policy_set import ApprovalRequirement, ApproverScope, BreachStep

DECISION_STATES: Final = MappingProxyType(
    {
        BreachStep.ASSESSMENT: frozenset({"assessing"}),
        BreachStep.DRAFT: frozenset({"signed_off", "notifying"}),
        BreachStep.NOTICE: frozenset({"signed_off", "notifying"}),
    }
)
"""Where a breach waits for each decision (ADR 0028 PD1, PD3): the sign-off while it is
``assessing``; drafts and notices after the sign-off."""
CORRECTION_STATES: Final = frozenset({"new", "assessing", "signed_off", "notifying"})
"""Where a correction of awareness is decided (AN-060): every state but ``closed``. A closed
breach stays as it is in the register."""


def breach_requirement(controller_id: str, step: BreachStep) -> ApprovalRequirement | None:
    """The steps of ``step`` for a breach of ``controller_id`` in the active version."""
    return active_policy().breach_requirements.get(controller_id, {}).get(step)


def steps_match(controller_id: str, dpo_team_id: str) -> bool:
    """Every breach step of the controller is a ``group`` step naming its DPO team (as the
    active ``privacy`` version says), and none is empty."""
    for step in BreachStep:
        requirement = breach_requirement(controller_id, step)
        if requirement is None or not requirement.steps:
            return False
        if any(
            s.scope is not ApproverScope.GROUP or s.group != dpo_team_id for s in requirement.steps
        ):
            return False
    return True


def _is_breach(resource: Resource) -> bool:
    return resource.kind is ResourceKind.TICKET and resource.ticket_type is TicketType.DATA_BREACH


def may_open_breach(
    subject: Subject,
    new: Resource,
    *,
    parent: Resource | None,
    dpo_team_ids: Set[str],
) -> Decision:
    """May ``subject`` open the breach ``new`` (its team is the controller's DPO team),
    from ``parent`` or stand-alone? ``dpo_team_ids``: every DPO team of ``privacy``."""
    if not ticket_type_enabled(TicketType.DATA_BREACH):
        return deny(Reason.NO_RULE)
    if not _is_breach(new) or new.assignment_group_id not in dpo_team_ids:
        return deny(Reason.WRONG_RESOURCE)
    if parent is not None:
        if parent.kind is not ResourceKind.TICKET or parent.ticket_type is TicketType.DATA_BREACH:
            return deny(Reason.WRONG_RESOURCE)
        if can(subject, Action.TICKET_UPDATE, parent):
            return allow()
    in_dpo_team = bool(frozenset(subject.group_ids) & dpo_team_ids)
    works_breaches = any(
        active_policy().work_scope(role, TicketType.DATA_BREACH, subject.group_ids) is not None
        for role in subject.roles
    )
    if not (in_dpo_team and works_breaches):
        return deny(Reason.OUT_OF_SCOPE if parent is not None else Reason.NO_RULE)
    if new.assignment_group_id not in subject.group_ids:
        return deny(Reason.OUT_OF_SCOPE)
    if parent is not None and not can(subject, Action.TICKET_READ, parent):
        return deny(Reason.OUT_OF_SCOPE)
    return allow()


def may_decide_breach(
    subject: Subject,
    resource: Resource,
    *,
    step: BreachStep,
    controller_id: str,
    dpo_team_id: str,
    author_id: str,
    approvals: Sequence[ApprovalRecord] = (),
) -> Decision:
    """May ``subject`` decide the next step of ``step`` on the breach ``resource``?

    ``controller_id`` and ``dpo_team_id`` are the breach's controller and its DPO team as
    the active ``privacy`` version says; ``author_id`` is who wrote what is decided (the
    last editor of the assessment, the draft's or the notice's writer); ``approvals`` the
    decisions already taken on the same subject (the revision, the draft, the notice).
    """
    return _may_decide(
        subject,
        resource,
        step=step,
        states=DECISION_STATES[step],
        controller_id=controller_id,
        dpo_team_id=dpo_team_id,
        author_id=author_id,
        approvals=approvals,
    )


def may_decide_breach_correction(
    subject: Subject,
    resource: Resource,
    *,
    controller_id: str,
    dpo_team_id: str,
    requester_id: str,
    approvals: Sequence[ApprovalRecord] = (),
) -> Decision:
    """May ``subject`` decide the next step of a correction of the breach's awareness
    (AN-060, ADR 0028 PD1, NFR-05)? The steps are the DPO's sign-off
    (``breaches.<controller>.assessment``), in every open state (:data:`CORRECTION_STATES`),
    with every rule of :func:`may_decide_breach`: never ``requester_id`` (who asked for the
    correction), the breach's requester or creator, nor the filler of an earlier step."""
    return _may_decide(
        subject,
        resource,
        step=BreachStep.ASSESSMENT,
        states=CORRECTION_STATES,
        controller_id=controller_id,
        dpo_team_id=dpo_team_id,
        author_id=requester_id,
        approvals=approvals,
    )


def _may_decide(
    subject: Subject,
    resource: Resource,
    *,
    step: BreachStep,
    states: Set[str],
    controller_id: str,
    dpo_team_id: str,
    author_id: str,
    approvals: Sequence[ApprovalRecord],
) -> Decision:
    if not _is_breach(resource):
        return deny(Reason.WRONG_RESOURCE)
    requirement = breach_requirement(controller_id, step)
    if requirement is None or not steps_match(controller_id, dpo_team_id):
        return deny(Reason.BREACH_STEPS_MISMATCH)
    rules = active_policy().rules
    if not any(Action.TICKET_DECIDE in rules.get(role, {}) for role in subject.roles):
        return deny(Reason.NO_RULE)
    if subject.user_id == author_id:
        return deny(Reason.SELF_APPROVAL)
    if resource.state not in states:
        return deny(Reason.NOT_WAITING)
    if not can(subject, Action.TICKET_READ, resource):
        return deny(Reason.OUT_OF_SCOPE)
    return check_steps(subject, resource, approvals, requirement)
