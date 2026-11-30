"""Insider risk cases and legal holds (AN-020, ADR 0029 IR2, IR3, IR5, IR7): who sees what,
who opens a case, who decides its steps, and the release of a hold.

Pure functions over plain values, like the rest of the package. The API modules
``vibesoar_api.insider_cases`` (AN-022) and ``vibesoar_api.legal_holds`` (AN-024) call them
and pass the facts from the database (``Resource.insider``, the request's requester and
readers, the decisions already taken). The ``insider`` configuration (AN-021) adds the
floors IRG1 to IRG8 and the time limits; these functions are the access part.

- **Read levels** (:func:`read_level`, IR3): ``identity`` (a named reader of an active
  reveal), ``case`` (pseudonymised: the owning team with the topic ``insider``, ``auditor``,
  a case role named on it or with a step pending), ``stub`` (the SOC roles), ``none``
  (``platform_admin``, ``employee``, everyone else; 404). ``can(ticket.read)`` on a case is
  exactly ``case`` or ``identity``: the stub is not the ticket. Deny by default: while no
  ``rbac`` version names ``insider_case``, the level is ``none`` for everyone.
- **Opening** (:func:`may_open_case`, IR2): by a person (IRG2); a ticket trigger, a
  whistleblowing report by a member of the owning team who works insider cases; an HR
  referral by a ``hr_case_officer``, a Legal request by a ``legal_counsel``; always into an
  owning team (a team granted the topic ``insider``).
- **Deciding** (:func:`may_decide_case_step`, IR5, IRG6, IR6): the steps ``insider.reveal``,
  ``.collection`` and ``.extension`` of the active version (none: refused, fail closed),
  by the role's decide rule, never the requester, the opener or a named reader of the
  reveal, never twice, the next step only, the person fitting its role and group, one
  rejection ends it, and nothing on a closed case.
- **Legal holds** (IR7): ``can(legal_hold.*)`` on :func:`hold_resource`; the release is
  decided through the steps of ``legalHolds.release``, never by its requester or the
  hold's orderer.
"""

from collections.abc import Sequence, Set
from dataclasses import replace

from vibesoar_contracts.enums import Role, TicketType
from vibesoar_contracts.insider import InsiderTriggerKind
from vibesoar_contracts.legal_holds import LegalHoldStatus
from vibesoar_contracts.workflows import is_closed_state
from vibesoar_policy.active import active_attributes, active_policy
from vibesoar_policy.classification import CASE_ROLES
from vibesoar_policy.config.vocabulary import INSIDER_TOPIC
from vibesoar_policy.engine import can, insider_read_level, restrict, ticket_type_enabled
from vibesoar_policy.four_eyes import check_steps
from vibesoar_policy.model import (
    Action,
    ApprovalRecord,
    Decision,
    InsiderReadLevel,
    Reason,
    Resource,
    ResourceKind,
    Subject,
    allow,
    deny,
)
from vibesoar_policy.policy_set import ApprovalRequirement, InsiderStep

CASE_ROLE_TRIGGERS = {
    InsiderTriggerKind.HR_REFERRAL: Role.HR_CASE_OFFICER,
    InsiderTriggerKind.LEGAL_REQUEST: Role.LEGAL_COUNSEL,
}
"""The trigger kinds a case role opens from, and that role (IR2's table), by its own rule
``insider.open``."""

TEAM_TRIGGERS = frozenset(
    {
        InsiderTriggerKind.DLP_INCIDENT,
        InsiderTriggerKind.SECURITY_INCIDENT,
        InsiderTriggerKind.WHISTLEBLOWING_REPORT,
    }
)
"""The trigger kinds the owning team opens from."""

DECIDE_ACTIONS = {
    InsiderStep.REVEAL: Action.INSIDER_REVEAL_DECIDE,
    InsiderStep.COLLECTION: Action.INSIDER_COLLECTION_DECIDE,
    InsiderStep.EXTENSION: Action.INSIDER_EXTENSION_DECIDE,
    InsiderStep.START: Action.INSIDER_START_DECIDE,
}
REQUEST_ACTIONS = {
    InsiderStep.REVEAL: Action.INSIDER_REVEAL_REQUEST,
    InsiderStep.COLLECTION: Action.INSIDER_COLLECTION_REQUEST,
    InsiderStep.EXTENSION: Action.INSIDER_EXTENSION_REQUEST,
    InsiderStep.START: Action.INSIDER_START_REQUEST,
}


def read_level(subject: Subject, resource: Resource) -> InsiderReadLevel:
    """What ``subject`` sees of the case ``resource`` (``engine.insider_read_level``)."""
    return insider_read_level(subject, resource)


def owning_teams() -> frozenset[str]:
    """The teams that own insider risk: those the active version grants the topic
    ``insider`` (``needToKnow.insider.grantedToTeams``; ``insider-risk`` in the demo)."""
    holder = active_attributes().need_to_know.get(INSIDER_TOPIC)
    return frozenset() if holder is None else frozenset(holder.granted_to_teams)


def _is_case(resource: Resource) -> bool:
    return resource.kind is ResourceKind.TICKET and resource.ticket_type is TicketType.INSIDER_CASE


def may_open_case(
    subject: Subject,
    new: Resource,
    *,
    trigger_kind: InsiderTriggerKind,
    trigger: Resource | None = None,
    by_person: bool = True,
) -> Decision:
    """May ``subject`` open the case ``new`` (its team, classification and opener) from a
    trigger of ``trigger_kind``? ``trigger`` is the incident of a ticket trigger, which the
    opener must read (IRG5); ``by_person`` is false for any automation, playbook, decision
    flow, detection rule or schedule (IRG2)."""
    if not ticket_type_enabled(TicketType.INSIDER_CASE):
        return deny(Reason.NO_RULE)
    if not by_person:
        return deny(Reason.TRIGGER_NOT_BY_PERSON)
    if not _is_case(new) or new.assignment_group_id not in owning_teams():
        return deny(Reason.WRONG_RESOURCE)
    role = CASE_ROLE_TRIGGERS.get(trigger_kind)
    if role is not None:
        if Action.INSIDER_OPEN not in active_policy().rules.get(role, {}) or (
            role not in subject.roles
        ):
            return deny(Reason.NO_RULE)
        return can(restrict(subject, {role}), Action.INSIDER_OPEN, new)
    team = restrict(subject, frozenset(subject.roles) - CASE_ROLES)
    decision = can(team, Action.INSIDER_OPEN, new)
    if not decision:
        return decision
    if trigger_kind in {InsiderTriggerKind.DLP_INCIDENT, InsiderTriggerKind.SECURITY_INCIDENT}:
        if trigger is None or trigger.ticket_type is not TicketType.INCIDENT:
            return deny(Reason.WRONG_RESOURCE)
        if not can(team, Action.TICKET_READ, trigger):
            return deny(Reason.OUT_OF_SCOPE)
    return allow()


def may_request(subject: Subject, resource: Resource, step: InsiderStep) -> Decision:
    """May ``subject`` ask for a reveal, a collection or an extension on the case? The
    owning team, never on a closed case."""
    if _is_case(resource) and resource.state is not None and _closed(resource):
        return deny(Reason.CASE_CLOSED)
    return can(subject, REQUEST_ACTIONS[step], resource)


def _closed(resource: Resource) -> bool:
    return resource.state is not None and is_closed_state(TicketType.INSIDER_CASE, resource.state)


def case_requirement(step: InsiderStep) -> ApprovalRequirement | None:
    """The steps of ``step`` in the active version (``approvals.insider.<step>``)."""
    return active_policy().insider_requirements.get(step)


def may_decide_case_step(
    subject: Subject,
    resource: Resource,
    *,
    step: InsiderStep,
    requester_id: str,
    named_reader_ids: Set[str] = frozenset(),
    approvals: Sequence[ApprovalRecord] = (),
) -> Decision:
    """May ``subject`` decide the next step of a request of kind ``step`` on the case
    ``resource``? ``requester_id`` asked for it; ``named_reader_ids`` are the readers a
    reveal names; ``approvals`` the decisions already taken on the same request."""
    if not _is_case(resource):
        return deny(Reason.WRONG_RESOURCE)
    if not ticket_type_enabled(TicketType.INSIDER_CASE):
        return deny(Reason.NO_RULE)
    requirement = case_requirement(step)
    if requirement is None or not requirement.steps:
        return deny(Reason.INSIDER_STEPS_MISSING)
    rules = active_policy().rules
    if not any(DECIDE_ACTIONS[step] in rules.get(r, {}) for r in subject.roles):
        return deny(Reason.NO_RULE)
    if _closed(resource):
        return deny(Reason.CASE_CLOSED)
    if subject.user_id == requester_id:
        return deny(Reason.SELF_APPROVAL)
    if subject.user_id in named_reader_ids:
        return deny(Reason.NAMED_READER)
    request = replace(resource, requester_id=requester_id, requested_for_id=None)
    return check_steps(subject, request, approvals, requirement)


def may_name_reader(reader: Subject, resource: Resource) -> bool:
    """A reveal names as readers only people of the owning team who work the case, or a
    ``hr_case_officer`` or ``legal_counsel`` holding the case read (IR5)."""
    if not _is_case(resource):
        return False
    team = restrict(reader, frozenset(reader.roles) - CASE_ROLES)
    if can(team, Action.INSIDER_REVEAL_REQUEST, resource):
        return True
    rules = active_policy().rules
    return any(
        Action.INSIDER_CASE_READ in rules.get(r, {}) for r in frozenset(reader.roles) & CASE_ROLES
    )


def hold_resource(
    hold_id: str,
    status: LegalHoldStatus,
    *,
    ordered_by: str,
    release_requested_by: str | None = None,
) -> Resource:
    """The policy resource of a legal hold: ``creator_id`` the orderer, ``requester_id``
    whoever asked for its release. Neither decides the release (NFR-05)."""
    return Resource(
        kind=ResourceKind.LEGAL_HOLD,
        id=hold_id,
        state=status.value,
        creator_id=ordered_by,
        requester_id=release_requested_by,
    )
