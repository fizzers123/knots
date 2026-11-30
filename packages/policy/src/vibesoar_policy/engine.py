"""``can(subject, action, resource, context)``: deny by default (NFR-04).

A request is allowed only if a rule of the active policy (``active_policy().rules``)
grants the action to one of the subject's roles and every attribute check passes:
resource kind, classification, scope (assignment group, assignee, requester, data
owner), risk ceiling and, for decisions, the four-eyes engine. Everything else is denied.

The ticket types read and worked by their own rules only (``PER_TYPE_ONLY_TYPES``, AN-010,
ADR 0028 PD7) and the insider risk cases (AN-020, ADR 0029 IR3) are decided by their own
functions after the general ones.

The rule tables live in ``baseline.BASELINE`` (CF-010). The module's table names are its
aliases, for the tests that iterate them; decision code reads ``active_policy()`` instead
(``make lint-bans``).
"""

from collections.abc import Mapping, Set
from dataclasses import replace
from types import MappingProxyType

from vibesoar_contracts.automations import FOUR_EYES_RISK
from vibesoar_contracts.enums import Classification, RiskClass, Role, TicketType
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.legal_holds import LegalHoldStatus
from vibesoar_contracts.tags import SYSTEM_TAGS, TagKind
from vibesoar_policy.active import active_policy
from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.baseline import FIREWALL_TICKET_TYPES as FIREWALL_TICKET_TYPES
from vibesoar_policy.baseline import SOC_ROLES as SOC_ROLES
from vibesoar_policy.classification import (
    BUSINESS_ROLES,
    cleared_for,
    has_business_role,
    has_read_grant,
    has_reveal_grant,
    rank,
    type_clearance,
    type_cleared_for,
)
from vibesoar_policy.config.vocabulary import (
    BREACH_PARENT_TYPES,
    INSIDER_CASE_ROLE_ACTIONS,
    INSIDER_TEAM_ACTIONS,
    INSIDER_TOPIC,
    LEGAL_HOLD_ACTIONS,
    PER_TYPE_ONLY_TYPES,
    STUB_READERS,
    TYPE_OWN_ACTIONS,
    TYPE_ROLE_ACTIONS,
    WORK_BY_TYPE_ACTIONS,
)
from vibesoar_policy.four_eyes import (
    bound_groups,
    check_approver,
    check_steps,
    independently_approved,
)
from vibesoar_policy.model import (
    TICKET_BOUND_KINDS,
    Action,
    Actor,
    Context,
    Decision,
    FlowVersionFacts,
    InsiderReadLevel,
    Reason,
    Resource,
    ResourceKind,
    Subject,
    allow,
    awaiting_decision,
    deny,
)
from vibesoar_policy.need_to_know import holds_topic
from vibesoar_policy.policy_set import Scope as Scope
from vibesoar_policy.testing import TEST_ITEM_READERS

_T = ResourceKind.TICKET
ACTION_KINDS: dict[Action, frozenset[ResourceKind]] = {
    Action.TICKET_READ: frozenset({_T}),
    Action.TICKET_CREATE: frozenset({_T}),
    Action.TICKET_UPDATE: frozenset({_T}),
    Action.TICKET_TRANSITION: frozenset({_T}),
    Action.TICKET_ASSIGN: frozenset({_T}),
    Action.TICKET_COMMENT: frozenset({_T}),
    Action.TICKET_DECIDE: frozenset({_T}),
    Action.TICKET_RECLASSIFY: frozenset({_T}),
    Action.TICKET_RECLASSIFY_DECIDE: frozenset({_T}),
    Action.CID_REVEAL: frozenset({_T}),
    Action.ACTION_RUN_REQUEST: frozenset({ResourceKind.ACTION_RUN}),
    Action.ACTION_RUN_DECIDE: frozenset({ResourceKind.ACTION_RUN}),
    Action.ACCESS_SESSION_REQUEST: frozenset({ResourceKind.ACCESS_SESSION}),
    Action.ACCESS_SESSION_DECIDE: frozenset({ResourceKind.ACCESS_SESSION}),
    Action.AUDIT_READ: frozenset({ResourceKind.AUDIT_LOG}),
    Action.AUDIT_EXPORT: frozenset({ResourceKind.AUDIT_LOG}),
    Action.PLATFORM_READ: frozenset({ResourceKind.PLATFORM}),
    Action.PLATFORM_CONFIGURE: frozenset({ResourceKind.PLATFORM}),
    Action.PLATFORM_DECIDE: frozenset({ResourceKind.PLATFORM}),
    Action.PLATFORM_APPLY: frozenset({ResourceKind.PLATFORM}),
    Action.PORTAL_CREATE: frozenset({_T}),
    Action.TICKET_WATCH: frozenset({_T}),
    Action.SIGNAL_READ: frozenset({ResourceKind.SIGNAL}),
    Action.SOURCE_STATS_READ: frozenset({ResourceKind.SOURCE_STATS}),
    Action.FLOW_READ: frozenset({ResourceKind.FLOW, ResourceKind.FLOW_VERSION}),
    Action.FLOW_SYNC: frozenset({ResourceKind.FLOW}),
    Action.FLOW_DEPLOY: frozenset({ResourceKind.FLOW_VERSION}),
    Action.FLOW_PROMOTE: frozenset({ResourceKind.FLOW_VERSION}),
    Action.FLOW_TOGGLE: frozenset({ResourceKind.FLOW}),
    Action.AUTOMATION_READ: frozenset({ResourceKind.AUTOMATION_RULE}),
    Action.AUTOMATION_ENABLE: frozenset({ResourceKind.AUTOMATION_RULE}),
    Action.AUTOMATION_DISABLE: frozenset({ResourceKind.AUTOMATION_RULE}),
    Action.SHIFT_HANDOVER_READ: frozenset({ResourceKind.SHIFT_HANDOVER}),
    Action.SHIFT_HANDOVER_CREATE: frozenset({ResourceKind.SHIFT_HANDOVER}),
    Action.SHIFT_HANDOVER_ACKNOWLEDGE: frozenset({ResourceKind.SHIFT_HANDOVER}),
    Action.INVENTORY_READ: frozenset({ResourceKind.INVENTORY}),
    Action.FLOW_TEST_RUN: frozenset({ResourceKind.FLOW_VERSION}),
    Action.FLOW_ROLLBACK: frozenset({ResourceKind.FLOW}),
    Action.AUTOMATION_TEST_RUN: frozenset({ResourceKind.AUTOMATION_RULE}),
    Action.CANARY_READ: frozenset({ResourceKind.CANARY}),
    Action.TAG_READ: frozenset({ResourceKind.TAG}),
    Action.TAG_MANAGE: frozenset({ResourceKind.TAG}),
    Action.CONNECTOR_READ: frozenset({ResourceKind.CONNECTOR, ResourceKind.CONNECTOR_VERSION}),
    Action.CONNECTOR_SYNC: frozenset({ResourceKind.CONNECTOR}),
    Action.CONNECTOR_DEPLOY: frozenset({ResourceKind.CONNECTOR_VERSION}),
    Action.CONNECTOR_TEST_RUN: frozenset({ResourceKind.CONNECTOR_VERSION}),
    Action.CONNECTOR_PROMOTE: frozenset({ResourceKind.CONNECTOR_VERSION}),
    Action.CONNECTOR_ROLLBACK: frozenset({ResourceKind.CONNECTOR}),
    Action.CONNECTOR_MARK_DEGRADED: frozenset({ResourceKind.CONNECTOR_VERSION}),
    Action.CONNECTOR_EMERGENCY_STOP: frozenset({ResourceKind.CONNECTOR}),
    Action.CONNECTOR_APPROVE_OWNER: frozenset({ResourceKind.CONNECTOR_VERSION}),
    Action.CONNECTOR_EVIDENCE_READ: frozenset(
        {ResourceKind.CONNECTOR, ResourceKind.CONNECTOR_VERSION}
    ),
    Action.LAYERS_READ: frozenset({ResourceKind.LAYERS, ResourceKind.LAYER_BACKEND}),
    Action.BRONZE_RAW_READ: frozenset({ResourceKind.BRONZE_ITEM}),
    Action.FLOW_REPROCESS_REQUEST: frozenset({ResourceKind.FLOW}),
    Action.FLOW_REPROCESS_APPROVE: frozenset({ResourceKind.REPROCESS_RUN}),
    Action.LAYERS_CONFORMANCE_UPLOAD: frozenset({ResourceKind.LAYER_BACKEND}),
    Action.LAYERS_BACKEND_ACTIVATE: frozenset({ResourceKind.LAYER_BACKEND}),
    Action.LAYERS_BACKEND_DEACTIVATE: frozenset({ResourceKind.LAYER_BACKEND}),
    Action.LAYERS_BACKEND_APPROVE_OWNER: frozenset({ResourceKind.LAYER_BACKEND}),
    Action.NOTEBOOK_READ: frozenset({ResourceKind.NOTEBOOK, ResourceKind.NOTEBOOK_VERSION}),
    Action.NOTEBOOK_SYNC: frozenset({ResourceKind.NOTEBOOK}),
    Action.NOTEBOOK_DEPLOY: frozenset({ResourceKind.NOTEBOOK_VERSION}),
    Action.NOTEBOOK_PROMOTE: frozenset({ResourceKind.NOTEBOOK_VERSION}),
    Action.NOTEBOOK_ROLLBACK: frozenset({ResourceKind.NOTEBOOK}),
    Action.NOTEBOOK_MARK_DEGRADED: frozenset({ResourceKind.NOTEBOOK_VERSION}),
    Action.NOTEBOOK_APPROVE_OWNER: frozenset({ResourceKind.NOTEBOOK_VERSION}),
    Action.NOTEBOOK_EVIDENCE_READ: frozenset(
        {ResourceKind.NOTEBOOK, ResourceKind.NOTEBOOK_VERSION}
    ),
    Action.NOTEBOOK_SOURCE_STOP: frozenset({ResourceKind.NOTEBOOK_SOURCE}),
    Action.CAPABILITY_READ: frozenset({ResourceKind.CAPABILITY}),
    Action.CAPABILITY_CONNECTION_READ: frozenset({ResourceKind.NOTEBOOK_SOURCE}),
    Action.CAPABILITY_EQUIVALENCE_RUN: frozenset({ResourceKind.CAPABILITY}),
    Action.CAPABILITY_SWITCH: frozenset({ResourceKind.CAPABILITY}),
    Action.SUPPRESSION_READ: frozenset({_T}),
    Action.SUPPRESSION_CREATE: frozenset({_T}),
    Action.SUPPRESSION_APPROVE: frozenset({_T}),
    Action.SUPPRESSION_RENEW: frozenset({_T}),
    Action.SUPPRESSION_END: frozenset({_T}),
    Action.SUPPRESSION_REVIEW: frozenset({_T}),
    Action.SUPPRESSION_FLAG_MATCH: frozenset({_T}),
    Action.SUPPRESSION_EVIDENCE_READ: frozenset({_T}),
    Action.BREACH_ASSESS: frozenset({_T}),
    Action.BREACH_DRAFT: frozenset({_T}),
    Action.BREACH_NOTICE: frozenset({_T}),
    Action.BREACH_REGISTER_READ: frozenset({_T}),
    Action.BREACH_REGISTER_EXPORT: frozenset({_T}),
    **{action: frozenset({_T}) for action in INSIDER_TEAM_ACTIONS | INSIDER_CASE_ROLE_ACTIONS},
    **{action: frozenset({ResourceKind.LEGAL_HOLD}) for action in LEGAL_HOLD_ACTIONS},
}
"""The resource kinds each action applies to. After the base actions, in groups:
connectors and actions as versioned content (CN-001, ADR 0018); Bronze, Silver, Gold and
the layer backends (LY-001, ADR 0019 section 10); notebooks and the capability pages
(NB-002, ADR 0021; ``vibesoar_policy.notebooks``); SOC suppressions (FT-030, ADR 0025 S5),
decided on the creating ticket; personal-data breaches (AN-010, ADR 0028 PD7), on the
``data_breach`` ticket; insider risk cases (AN-020, ADR 0029), on the ``insider_case``
ticket; legal holds (AN-020, ADR 0029 IR7)."""

PORTAL_TYPES = BASELINE.portal_types
"""Alias of ``BASELINE.portal_types``: what ``portal.create`` may raise (ADR 0012)."""

DECIDE_ACTIONS = frozenset(
    {
        Action.TICKET_DECIDE,
        Action.TICKET_RECLASSIFY_DECIDE,
        Action.ACTION_RUN_DECIDE,
        Action.ACCESS_SESSION_DECIDE,
        Action.PLATFORM_DECIDE,
    }
)

APPROVED = "approved"
"""State of a platform change that may be applied."""

RULES = BASELINE.rules
"""Alias of ``BASELINE.rules``: the scope of each action per role. Missing is denied."""
TYPE_READ_RULES = BASELINE.type_read_rules
"""Alias of ``BASELINE.type_read_rules``: read scopes per ticket type that widen a role's
``ticket.read`` scope (GAPS GP-009; the SOC reads every firewall ticket)."""
ROLE_MAX_RISK = BASELINE.role_max_risk
"""Alias of ``BASELINE.role_max_risk``: the highest action risk class a role may request.
Approval rules apply on top."""

_RISK_ORDER = (RiskClass.LOW, RiskClass.MEDIUM, RiskClass.HIGH, RiskClass.CRITICAL)


def _works_on(subject: Subject, group_id: str | None, assignee_id: str | None) -> bool:
    return (group_id is not None and group_id in subject.group_ids) or (
        assignee_id is not None and assignee_id == subject.user_id
    )


def _raised(uid: str, resource: Resource) -> bool:
    return uid in {resource.requester_id, resource.creator_id, resource.requested_for_id}


def _named(uid: str, resource: Resource) -> bool:
    """Named on the ticket by its own data. Watches and mentions are not: a watch is a
    notification subscription and a mention a notification, neither grants access."""
    return _raised(uid, resource) or uid in resource.approver_ids or uid in resource.step_assignees


def involved(subject: Subject, resource: Resource) -> bool:
    """Involvement as a list filter (``involved=me``, the ``involved`` queue): requester,
    assignee, creator, approver, watcher or mentioned, plus the person a request is for
    and the data owner. It grants nothing: lists still need ``ticket.read`` per ticket."""
    uid = subject.user_id
    return (
        read_involvement(subject, resource)
        or uid in resource.watcher_ids
        or uid in resource.mentioned_ids
    )


def read_involvement(subject: Subject, resource: Resource) -> bool:
    """The involvement that lets a business role read a ticket: requester, creator, the
    person a request is for, assignee, approver (decided or assigned) or data owner.
    Never watches or mentions (security review M1, L1: a watch must not turn temporary
    access into permanent access, a mention must not hand out access). The
    classification cap and CID masking still apply."""
    uid = subject.user_id
    return _named(uid, resource) or resource.assignee_id == uid or resource.data_owner_id == uid


def _in_scope(subject: Subject, scope: Scope, resource: Resource) -> bool:
    """Whether ``resource`` lies in ``subject``'s ``scope``.

    The widest scope adds the work items waiting for a decision, but not for a member of a
    bound group (the DPO teams, ADR 0028 PD7): it decides only its own group steps, so a
    work item waiting for some other decision is none of its business. The bound group
    wins (AN-090), as for ``cid.reveal``.
    """
    if scope is Scope.GLOBAL:
        return True
    uid = subject.user_id
    if scope is Scope.NAMED:
        return _named(uid, resource)
    if scope is Scope.RAISED:
        return _raised(uid, resource)
    if scope is Scope.LINKED:
        return False
    if scope is Scope.BREACH_PARENT:
        return resource.ticket_type in BREACH_PARENT_TYPES and any(
            _works_on(subject, child.assignment_group_id, child.assignee_id)
            for child in resource.breach_children
        )
    work = _works_on(subject, resource.assignment_group_id, resource.assignee_id)
    if scope is Scope.WORK:
        return work
    involved = work or resource.requester_id == uid or resource.data_owner_id == uid
    if scope is Scope.INVOLVED:
        return involved
    if scope is Scope.PROVENANCE:
        return involved or (
            resource.classification is Classification.INTERNAL
            and any(
                _works_on(subject, link.assignment_group_id, link.assignee_id)
                for link in resource.provenance_links
            )
        )
    return involved or (
        awaiting_decision(resource.ticket_type, resource.state) and not bound_groups(subject)
    )


MASKED_CID_READERS = frozenset({Role.AUDITOR})
"""Roles that read every ``cid`` ticket masked (bug 5): internal audit."""


def masked_cid_read(subject: Subject, resource: Resource) -> bool:
    """A ``cid`` ticket the subject may read **masked** without ``cid`` clearance (NFR-07).

    Auditors read every ``cid`` ticket masked. Anyone else with a ticket-reading business
    role reads it masked if they work it (assignment group or assignee) or filed it
    (requester or creator): they know the case, need-to-know of the client data is
    separate. This never unmasks: ``CID_REVEAL`` still needs ``cid`` clearance in scope or
    an explicit ``reveal:ticket:<id>`` grant. ``platform_admin`` alone gets nothing.
    """
    if (
        resource.kind is not ResourceKind.TICKET
        or resource.classification is not Classification.CID
    ):
        return False
    if not has_business_role(subject):
        return False
    rules = active_policy().rules
    readers = {r for r in subject.roles if Action.TICKET_READ in rules.get(r, {})}
    if not readers:
        return False
    if readers & MASKED_CID_READERS:
        return True
    uid = subject.user_id
    return (
        _works_on(subject, resource.assignment_group_id, resource.assignee_id)
        or resource.requester_id == uid
        or resource.creator_id == uid
        or any(_reads_breach_parent(subject, role, resource) for role in readers)
    )


def _reads_breach_parent(subject: Subject, role: Role, resource: Resource) -> bool:
    """``role`` reads ``resource`` as the parent incident of a breach the subject works
    (``breach_parent``, ADR 0028 PD7): only for a role that works breaches."""
    policy = active_policy()
    if (
        resource.ticket_type is None
        or policy.work_scope(role, TicketType.DATA_BREACH, subject.group_ids) is None
    ):
        return False
    scope = policy.type_read_rules.get(role, {}).get(resource.ticket_type)
    return scope is Scope.BREACH_PARENT and _in_scope(subject, scope, resource)


def _within_risk(role: Role, risk: RiskClass | None) -> bool:
    ceiling = active_policy().role_max_risk.get(role)
    if ceiling is None or risk is None:
        return False
    return _RISK_ORDER.index(risk) <= _RISK_ORDER.index(ceiling)


def _grant(subject: Subject, action: Action, resource: Resource) -> bool:
    """Need-to-know grants, only for reading one ticket. A subject without roles gets
    nothing; ``ticket:<id>`` reads masked, ``reveal:ticket:<id>`` also unmasks."""
    if resource.kind is not ResourceKind.TICKET:
        return False
    ticket_id = resource.ticket_id or resource.id
    if action is Action.TICKET_READ:
        return has_read_grant(subject, ticket_id)
    if action is Action.CID_REVEAL:
        return has_reveal_grant(subject, ticket_id)
    return False


def _reclassify(subject: Subject, resource: Resource, ctx: Context) -> Decision:
    """Upgrades are allowed in scope. Downgrades need the data owner's approval, given by
    someone other than the subject who now applies it."""
    new = ctx.new_classification
    if new is None:
        return deny(Reason.MISSING_CLASSIFICATION)
    if not cleared_for(subject, new):
        return deny(Reason.CLASSIFICATION)
    if rank(new) >= rank(resource.classification):
        return allow()
    applied_by_subject = replace(resource, requester_id=subject.user_id, creator_id=None)
    if not independently_approved(
        active_policy().reclassify_downgrade_requirement, ctx.approvals, applied_by_subject
    ):
        return deny(Reason.NOT_APPROVED)
    return allow()


def _apply_platform_change(resource: Resource, ctx: Context) -> Decision:
    if resource.state != APPROVED:
        return deny(Reason.NOT_APPROVED)
    if not independently_approved(active_policy().platform_requirement, ctx.approvals, resource):
        return deny(Reason.NOT_APPROVED)
    return allow()


def restrict(subject: Subject, roles: Set[Role]) -> Actor:
    """The same person holding only ``roles`` (and their own groups, clearance, grants)."""
    return Actor(
        user_id=subject.user_id,
        roles=frozenset(subject.roles & roles),
        group_ids=frozenset(subject.group_ids),
        max_classification=subject.max_classification,
        grants=frozenset(subject.grants),
    )


def type_read_scope(role: Role, ticket_type: TicketType | None) -> Scope | None:
    """The scope ``TYPE_READ_RULES`` adds to ``role``'s ``ticket.read`` for this ticket
    type, or ``None``. Only for a role that reads tickets at all."""
    policy = active_policy()
    if ticket_type is None or Action.TICKET_READ not in policy.rules.get(role, {}):
        return None
    return policy.type_read_rules.get(role, {}).get(ticket_type)


def globally_read_types(roles: Set[Role]) -> frozenset[TicketType]:
    """Ticket types that one of ``roles`` reads with scope ``global`` by type
    (``TYPE_READ_RULES``). The SQL half of the list scope uses it, so lists and single
    reads agree; the policy still decides each ticket (classification, canary items)."""
    policy = active_policy()
    return frozenset(
        ticket_type
        for role in roles
        for ticket_type, scope in policy.type_read_rules.get(role, {}).items()
        if scope is Scope.GLOBAL and Action.TICKET_READ in policy.rules.get(role, {})
    )


def _role_reads(subject: Subject, role: Role, resource: Resource, *, signals: bool = False) -> bool:
    """Scope part of ``ticket.read`` for one role: its rule, widened per ticket type
    (``TYPE_READ_RULES``), plus read involvement for business roles
    (:func:`read_involvement`). ``breach_parent`` reads the parent incident only, never
    its signals (``signals``), and only for a role that works breaches."""
    scope = active_policy().rules[role].get(Action.TICKET_READ)
    if scope is None:
        return False
    if _in_scope(subject, scope, resource):
        return True
    by_type = type_read_scope(role, resource.ticket_type)
    if by_type is Scope.BREACH_PARENT:
        if not signals and _reads_breach_parent(subject, role, resource):
            return True
    elif by_type is not None and _in_scope(subject, by_type, resource):
        return True
    return role in BUSINESS_ROLES and read_involvement(subject, resource)


def ticket_type_enabled(ticket_type: TicketType) -> bool:
    """Whether the active policy names ``ticket_type`` in a per-type rule. A per-type-only
    type (``data_breach``) that no rule names is read, worked and created by nobody: deny
    by default until the ``rbac`` version that names it is promoted (NFR-04)."""
    policy = active_policy()
    return any(ticket_type in row for row in policy.type_read_rules.values()) or any(
        ticket_type in row for row in policy.work_type_rules.values()
    )


def _work_scope(subject: Subject, role: Role, ticket_type: TicketType) -> Scope | None:
    """``PolicySet.work_scope``: an approver's per-type work only in a bound group."""
    return active_policy().work_scope(role, ticket_type, subject.group_ids)


def _per_type_roles(subject: Subject, action: Action, ticket_type: TicketType) -> list[Role]:
    """The subject's roles that may do ``action`` on ``ticket_type`` at all."""
    rules = active_policy().rules
    own = TYPE_OWN_ACTIONS.get(ticket_type, frozenset())
    found: list[Role] = []
    for role in sorted(subject.roles):
        work = _work_scope(subject, role, ticket_type) is not None
        if action is Action.TICKET_READ:
            if work or Action.TICKET_READ in rules.get(role, {}):
                found.append(role)
        elif action is Action.TICKET_WATCH:
            if work or Action.TICKET_WATCH in rules.get(role, {}):
                found.append(role)
        elif action in own:
            if work or action in rules.get(role, {}):
                found.append(role)
        elif action in WORK_BY_TYPE_ACTIONS and work:
            found.append(role)
    return found


def _per_type_read(subject: Subject, role: Role, resource: Resource) -> bool:
    """``ticket.read`` of a per-type-only ticket for one role: its per-type read, its
    per-type work, or the read involvement of a business role that reads tickets."""
    ticket_type = resource.ticket_type
    if ticket_type is None:
        return False
    policy = active_policy()
    for scope in (
        policy.type_read_rules.get(role, {}).get(ticket_type),
        _work_scope(subject, role, ticket_type),
    ):
        if scope is not None and _in_scope(subject, scope, resource):
            return True
    return (
        role in BUSINESS_ROLES
        and Action.TICKET_READ in policy.rules.get(role, {})
        and read_involvement(subject, resource)
    )


def _per_type_in_scope(subject: Subject, role: Role, action: Action, resource: Resource) -> bool:
    ticket_type = resource.ticket_type
    if ticket_type is None:
        return False
    if action is Action.TICKET_READ:
        return _per_type_read(subject, role, resource)
    scopes = [_work_scope(subject, role, ticket_type)]
    if action in TYPE_OWN_ACTIONS.get(ticket_type, frozenset()):
        scopes.append(active_policy().rules.get(role, {}).get(action))
    return any(scope is not None and _in_scope(subject, scope, resource) for scope in scopes)


def _per_type_only(subject: Subject, action: Action, resource: Resource) -> Decision:
    """A ticket of a per-type-only type (``vocabulary.PER_TYPE_ONLY_TYPES``): the general
    rules of the roles do not reach it, nor do grants. Only per-type reads, per-type work
    (``workByTicketType``: the work actions and the type's own actions, at most ``work``),
    the type's own actions held by a role, and the read involvement of a business role.
    No action run, JIT session, reclassification, CID reveal, creation or decision of the
    general rules: the breach module decides creation and its own four-eyes."""
    ticket_type = resource.ticket_type
    if action is Action.PORTAL_CREATE:
        portal = any(
            Action.PORTAL_CREATE in active_policy().rules.get(r, {}) for r in subject.roles
        )
        return deny(Reason.NOT_A_PORTAL_TYPE if portal else Reason.NO_RULE)
    if ticket_type is None or not ticket_type_enabled(ticket_type):
        return deny(Reason.NO_RULE)
    if resource.kind is ResourceKind.SIGNAL:
        if not any(Action.SIGNAL_READ in active_policy().rules.get(r, {}) for r in subject.roles):
            return deny(Reason.NO_RULE)
        if not _cleared_on_type(subject, resource):
            return deny(Reason.CLASSIFICATION)
        ticket = replace(resource, kind=ResourceKind.TICKET)
        readers = _per_type_roles(subject, Action.TICKET_READ, ticket_type)
        if any(_per_type_read(subject, role, ticket) for role in readers):
            return allow()
        return deny(Reason.OUT_OF_SCOPE)
    if resource.kind is not ResourceKind.TICKET:
        return deny(Reason.NO_RULE)
    if action is Action.CID_REVEAL:
        return _per_type_reveal(subject, resource)
    if action is Action.TICKET_WATCH:
        watchers = _per_type_roles(subject, Action.TICKET_WATCH, ticket_type)
        if not watchers:
            return deny(Reason.NO_RULE)
        unwatched = replace(resource, watcher_ids=resource.watcher_ids - {subject.user_id})
        return can(restrict(subject, frozenset(watchers)), Action.TICKET_READ, unwatched)
    roles = _per_type_roles(subject, action, ticket_type)
    if not roles:
        return deny(Reason.NO_RULE)
    in_scope = [r for r in roles if _per_type_in_scope(subject, r, action, resource)]
    if not _cleared_on_type(subject, resource):
        if action is Action.TICKET_READ and in_scope and masked_cid_read(subject, resource):
            return allow(Reason.ALLOWED_MASKED)
        if action in MASKED_REGISTER_ACTIONS and frozenset(in_scope) & MASKED_CID_READERS:
            return allow(Reason.ALLOWED_MASKED)
        return deny(Reason.CLASSIFICATION)
    return allow() if in_scope else deny(Reason.OUT_OF_SCOPE)


MASKED_REGISTER_ACTIONS: frozenset[Action] = frozenset(
    {Action.BREACH_REGISTER_READ, Action.BREACH_REGISTER_EXPORT}
)
"""The register's reads a masked ``cid`` reader (``MASKED_CID_READERS``) is allowed.
ADR 0028 PD4: every breach is in the register, and internal audit reads it "read only, CID
masked": a ``cid`` breach is listed for the auditor without ``cid`` clearance, its free
text masked by the register (AN-090)."""


def _cleared_on_type(subject: Subject, resource: Resource) -> bool:
    """Cleared for a per-type-only ticket (or its signal): :func:`type_clearance`, so a
    bound approver's ``cid`` counts on the breaches its role reveals (AN-046)."""
    return rank(resource.classification) <= rank(type_clearance(subject, resource.ticket_type))


def _per_type_reveal(subject: Subject, resource: Resource) -> Decision:
    """``cid.reveal`` on a per-type-only ticket (AN-046): only a role with
    ``revealByTicketType`` for the type that works it after the floor
    (``PolicySet.reveal_scope``: an ``approver`` only in a bound group, so the controller's
    DPO team), in scope, and with ``cid`` clearance on the type
    (``classification.type_clearance``). No grant, no general ``cid.reveal`` rule."""
    ticket_type = resource.ticket_type
    if ticket_type is None:
        return deny(Reason.NO_RULE)
    policy = active_policy()
    scopes = [
        scope
        for role in sorted(subject.roles)
        if (scope := policy.reveal_scope(role, ticket_type, subject.group_ids)) is not None
    ]
    if not scopes:
        return deny(Reason.NO_RULE)
    if type_clearance(subject, ticket_type) is not Classification.CID:
        return deny(Reason.CLASSIFICATION)
    if any(_in_scope(subject, scope, resource) for scope in scopes):
        return allow()
    return deny(Reason.OUT_OF_SCOPE)


def _insider_workers(subject: Subject, resource: Resource) -> list[Role]:
    """The subject's roles that work this case: a ``workByTicketType`` rule for
    ``insider_case`` in scope (the owning team or the assignee), held together with the
    topic ``insider`` by the same role. The team alone never suffices, nor the topic alone."""
    policy = active_policy()
    found: list[Role] = []
    for role in sorted(subject.roles):
        scope = policy.work_scope(role, TicketType.INSIDER_CASE, subject.group_ids)
        if scope is None or not _in_scope(subject, scope, resource):
            continue
        if holds_topic(restrict(subject, {role}), INSIDER_TOPIC):
            found.append(role)
    return found


def _insider_case_role_reads(subject: Subject, resource: Resource) -> bool:
    """A case role (``insider.case_read``) reads a case while named on it or while a step
    it fits (its role, its group) waits on it (IR3)."""
    facts = resource.insider
    if facts is None:
        return False
    rules = active_policy().rules
    roles = {r for r in subject.roles if Action.INSIDER_CASE_READ in rules.get(r, _NO_ROW)}
    if not roles:
        return False
    if subject.user_id in facts.named_ids:
        return True
    return any(
        roles & step.roles and step.group in subject.group_ids for step in facts.pending_steps
    )


def _insider_case_reader(subject: Subject, resource: Resource) -> bool:
    policy = active_policy()
    if _insider_workers(subject, resource):
        return True
    for role in subject.roles:
        scope = policy.type_read_rules.get(role, {}).get(TicketType.INSIDER_CASE)
        if (
            scope is not None
            and Action.TICKET_READ in policy.rules.get(role, _NO_ROW)
            and _in_scope(subject, scope, resource)
        ):
            return True
    return _insider_case_role_reads(subject, resource)


def _cleared_on_case(subject: Subject, resource: Resource) -> bool:
    """Cleared for an insider case (or its signal): :func:`type_clearance` on
    ``insider_case``, so an insider investigator's ``cid`` counts on the cases of its team
    and nowhere else (AN-047, ``classification.ceiling_clearance``)."""
    return type_cleared_for(subject, resource.classification, TicketType.INSIDER_CASE)


def insider_read_level(subject: Subject, resource: Resource) -> InsiderReadLevel:
    """What ``subject`` sees of the insider case ``resource`` (ADR 0029 IR3):

    - **identity**: a reader of the case who is a named reader of an active reveal
      (``InsiderCaseFacts.revealed_to``) and cleared for its classification, never through
      ``auditor``'s read by type: internal audit never sees who;
    - **case** (pseudonymised): the owning team holding the topic ``insider``, ``auditor``
      (``readByTicketType``), a case role named on it or with a step pending;
    - **stub**: a SOC role (``analyst_l1``, ``analyst_l2``, ``incident_responder``,
      ``soc_lead``) that reads tickets, outside those;
    - **none** for everyone else (``platform_admin``, ``employee``, ``approver``), and for
      everyone while no ``rbac`` version names ``insider_case``.
    """
    if (
        resource.kind is not ResourceKind.TICKET
        or resource.ticket_type is not TicketType.INSIDER_CASE
        or not ticket_type_enabled(TicketType.INSIDER_CASE)
    ):
        return InsiderReadLevel.NONE
    if _insider_case_reader(subject, resource):
        facts = resource.insider
        if (
            facts is not None
            and subject.user_id in facts.revealed_to
            and _cleared_on_case(subject, resource)
            and (_insider_workers(subject, resource) or _insider_case_role_reads(subject, resource))
        ):
            return InsiderReadLevel.IDENTITY
        return InsiderReadLevel.CASE
    rules = active_policy().rules
    if any(Action.TICKET_READ in rules.get(r, _NO_ROW) for r in subject.roles & STUB_READERS):
        return InsiderReadLevel.STUB
    return InsiderReadLevel.NONE


_CASE_LEVELS = frozenset({InsiderReadLevel.CASE, InsiderReadLevel.IDENTITY})


def _insider_case(subject: Subject, action: Action, resource: Resource) -> Decision:
    """A ticket-bound resource of an ``insider_case`` (ADR 0029 IR3). Only the case's
    readers read it (:func:`insider_read_level`, never a stub reader: the stub is not the
    ticket), only the owning team works it, and nothing of the general rules reaches it: no
    grant, involvement, action run, JIT session, reclassification, CID reveal or decision.
    Its signals are read by the owning team only (never ``auditor``: no evidence payloads,
    never a case role). The case roles' own decisions are ``vibesoar_policy.insider``'s.

    An insider case is never anyone's test item: nobody reads or does anything on a canary
    case. A case role's own rule to open one (an HR referral, a Legal request) leaves the
    trigger kind to ``insider.may_open_case``; a case role never works the case
    afterwards."""
    if action is Action.PORTAL_CREATE:
        portal = any(
            Action.PORTAL_CREATE in active_policy().rules.get(r, _NO_ROW) for r in subject.roles
        )
        return deny(Reason.NOT_A_PORTAL_TYPE if portal else Reason.NO_RULE)
    if not ticket_type_enabled(TicketType.INSIDER_CASE):
        return deny(Reason.NO_RULE)
    if resource.canary_item:
        return deny(Reason.TEST_ITEM_READ_ONLY)
    rules = active_policy().rules
    if resource.kind is ResourceKind.SIGNAL:
        ticket = replace(resource, kind=ResourceKind.TICKET)
        workers = [
            r for r in _insider_workers(subject, ticket) if Action.SIGNAL_READ in rules.get(r, {})
        ]
        if not workers:
            return deny(Reason.OUT_OF_SCOPE)
        if not _cleared_on_case(subject, resource):
            return deny(Reason.CLASSIFICATION)
        return allow()
    if resource.kind is not ResourceKind.TICKET:
        return deny(Reason.NO_RULE)
    if action is Action.TICKET_WATCH:
        policy = active_policy()
        watchers = {
            r
            for r in subject.roles
            if Action.TICKET_WATCH in rules.get(r, _NO_ROW)
            or policy.work_scope(r, TicketType.INSIDER_CASE, subject.group_ids) is not None
        }
        if not watchers:
            return deny(Reason.NO_RULE)
        unwatched = replace(resource, watcher_ids=resource.watcher_ids - {subject.user_id})
        return _insider_case(restrict(subject, watchers), Action.TICKET_READ, unwatched)
    if action is Action.TICKET_READ:
        if insider_read_level(subject, resource) not in _CASE_LEVELS:
            return deny(Reason.OUT_OF_SCOPE)
        if not _cleared_on_case(subject, resource):
            return allow(Reason.ALLOWED_MASKED)
        return allow()
    if action is Action.INSIDER_OPEN and any(
        Action.INSIDER_OPEN in rules.get(r, _NO_ROW) for r in subject.roles
    ):
        return allow() if _cleared_on_case(subject, resource) else deny(Reason.CLASSIFICATION)
    if action in WORK_BY_TYPE_ACTIONS or action in INSIDER_TEAM_ACTIONS:
        if not _insider_workers(subject, resource):
            return deny(Reason.OUT_OF_SCOPE)
        if not _cleared_on_case(subject, resource):
            return deny(Reason.CLASSIFICATION)
        return allow()
    return deny(Reason.NO_RULE)


def _decide_hold_release(subject: Subject, resource: Resource, ctx: Context) -> Decision:
    """``legal_hold.release_decide`` (ADR 0029 IR7): the steps of ``legalHolds.release``,
    never the requester of the release or the orderer of the hold (``creator_id``), never
    twice; no steps means no release (fail closed)."""
    requirement = active_policy().legal_hold_release_requirement
    if requirement is None or not requirement.steps:
        return deny(Reason.INSIDER_STEPS_MISSING)
    if resource.state != LegalHoldStatus.RELEASE_REQUESTED:
        return deny(Reason.NOT_WAITING)
    return check_steps(subject, resource, ctx.approvals, requirement)


def _watch(subject: Subject, resource: Resource) -> Decision:
    """Watching needs current read access. Watches never grant read access, so a watch
    cannot bootstrap or keep access; the subject's own watch is still removed from the
    resource before the check, in case that ever changes."""
    rules = active_policy().rules
    watchers = frozenset(r for r in subject.roles if Action.TICKET_WATCH in rules.get(r, {}))
    if not watchers:
        return deny(Reason.NO_RULE)
    unwatched = replace(resource, watcher_ids=resource.watcher_ids - {subject.user_id})
    return can(restrict(subject, watchers), Action.TICKET_READ, unwatched)


def _signal_in_scope(subject: Subject, role: Role, resource: Resource) -> bool:
    if resource.ticket_id is None:
        return active_policy().rules[role][Action.SIGNAL_READ] is Scope.GLOBAL
    if _grant(subject, Action.TICKET_READ, replace(resource, kind=ResourceKind.TICKET)):
        return True
    return _role_reads(subject, role, resource, signals=True)


def _deploy(resource: Resource) -> Decision:
    facts = resource.flow_version
    if facts is None:
        return deny(Reason.WRONG_RESOURCE)
    if not facts.sufficient_test:
        return deny(Reason.TEST_INSUFFICIENT)
    if facts.status not in (FlowVersionStatus.TESTED, FlowVersionStatus.RETIRED):
        return deny(Reason.NOT_DEPLOYABLE)
    return allow()


def _promote(subject: Subject, resource: Resource, ctx: Context) -> Decision:
    facts = resource.flow_version
    if facts is None:
        return deny(Reason.WRONG_RESOURCE)
    refusal = promotion_four_eyes(subject, facts)
    if refusal is not None:
        return deny(refusal)
    if not facts.sufficient_test:
        return deny(Reason.TEST_INSUFFICIENT)
    if facts.status is not FlowVersionStatus.IN_TEST:
        return deny(Reason.NOT_IN_TEST)
    if not facts.clean_test_run:
        return deny(Reason.TEST_RUN_MISSING)
    confirmed = (ctx.confirmed_commit_sha, ctx.confirmed_notebook_sha256, ctx.confirmed_test_sha256)
    if confirmed != (facts.commit_sha, facts.notebook_sha256, facts.test_sha256):
        return deny(Reason.HASH_MISMATCH)
    return allow()


def promotion_four_eyes(subject: Subject, facts: FlowVersionFacts) -> Reason | None:
    """Why ``subject`` may not promote this version as the second person, or ``None``.
    The four-eyes part of ``_promote``, also used by the promotion gate."""
    if facts.author_id == subject.user_id or subject.user_id in facts.contributor_ids:
        return Reason.OWN_COMMIT
    if facts.deployed_by == subject.user_id:
        return Reason.OWN_DEPLOYMENT
    if not facts.author_is_platform_admin or not facts.contributors_are_admins:
        return Reason.AUTHOR_NOT_ADMIN
    return None


def _rollback(resource: Resource, ctx: Context) -> Decision:
    """Any platform admin, the author of the degraded version too, but only away from a
    degraded version, only to the last good PROD version, and only as confirmed."""
    facts = resource.rollback
    if facts is None:
        return deny(Reason.WRONG_RESOURCE)
    if facts.prod_status is not FlowVersionStatus.DEGRADED or facts.prod_version is None:
        return deny(Reason.NOT_DEGRADED)
    if facts.rollback_version is None:
        return deny(Reason.NO_PREVIOUS_VERSION)
    confirmed = (ctx.confirmed_from_version, ctx.confirmed_to_version)
    if confirmed != (facts.prod_version, facts.rollback_version):
        return deny(Reason.VERSION_MISMATCH)
    return allow()


def _manage_tag(resource: Resource) -> Decision:
    tag = resource.tag
    if tag is None:
        return deny(Reason.WRONG_RESOURCE)
    if tag.kind is TagKind.SYSTEM or tag.id in SYSTEM_TAGS:
        return deny(Reason.SYSTEM_TAG)
    return allow()


def _enable_automation(subject: Subject, resource: Resource) -> Decision:
    """Four-eyes for rules whose playbook runs actions of risk medium or higher: the first
    call records the request (``ENABLE_REQUESTED``), another person switches it on."""
    rule = resource.automation
    if rule is None:
        return deny(Reason.WRONG_RESOURCE)
    if rule.enabled:
        return deny(Reason.ALREADY_ENABLED)
    needs_two = rule.requires_approval or rule.max_risk_class in FOUR_EYES_RISK
    if not needs_two:
        return allow()
    if rule.enable_requested_by is None:
        return allow(Reason.ENABLE_REQUESTED)
    if rule.enable_requested_by == subject.user_id:
        return deny(Reason.SECOND_PERSON_REQUIRED)
    return allow()


def _acknowledge(subject: Subject, resource: Resource) -> Decision:
    if resource.creator_id is None or resource.creator_id == subject.user_id:
        return deny(Reason.OWN_HANDOVER)
    if resource.state == ACKNOWLEDGED:
        return deny(Reason.ALREADY_DECIDED)
    return allow()


ACKNOWLEDGED = "acknowledged"
"""``Resource.state`` of a shift handover someone acknowledged."""

TEST_ITEM_ACTIONS = frozenset({Action.TICKET_READ, Action.SIGNAL_READ})
"""What anyone may do with a canary item (``Resource.canary_item``): read it and its
linked signals. Everything else is ``test_item_read_only``."""


def _test_item(subject: Subject, action: Action, resource: Resource) -> Decision:
    """A canary item (decision G3): read only, and only by the roles that watch canaries
    (``testing.TEST_ITEM_READERS``) that the subject works in now. Not through team
    membership, involvement or a grant: ``knots-canary`` has no members, and an analyst
    sees no canary item whatever their teams. The classification cap still applies."""
    if action not in TEST_ITEM_ACTIONS:
        return deny(Reason.TEST_ITEM_READ_ONLY)
    rules = active_policy().rules
    readers = frozenset(r for r in subject.roles & TEST_ITEM_READERS if action in rules[r])
    if not readers:
        return deny(Reason.NO_RULE)
    reader = restrict(subject, readers)
    if not cleared_for(reader, resource.classification):
        if action is Action.TICKET_READ and masked_cid_read(reader, resource):
            return allow(Reason.ALLOWED_MASKED)
        return deny(Reason.CLASSIFICATION)
    return allow(Reason.ALLOWED_TEST_ITEM)


_NO_CONTEXT = Context()
"""The default context, shared (it is frozen)."""
_NO_KINDS: frozenset[ResourceKind] = frozenset()
_NO_ROW: Mapping[Action, Scope] = MappingProxyType({})
_TYPE_OWN: frozenset[Action] = frozenset(
    a for table in (TYPE_OWN_ACTIONS, TYPE_ROLE_ACTIONS) for own in table.values() for a in own
)
"""Every per-type-only type's own actions (``breach.*``, ``insider.*``)."""


def can(
    subject: Subject, action: Action, resource: Resource, context: Context | None = None
) -> Decision:
    """Decide whether ``subject`` may do ``action`` on ``resource``. Deny by default.

    - An insider case is decided before canary items too: it is never anyone's test item
      (IR3).
    - A bound approver reveals only through ``revealByTicketType`` on the tickets of their
      DPO team, never through the general rule, so the parent incident stays masked
      (AN-046, ADR 0028 PD7).
    - A per-type-only type's own actions (``breach.*``) exist only on its tickets.
    """
    ctx = context if context is not None else _NO_CONTEXT
    policy = active_policy()
    if resource.kind not in ACTION_KINDS.get(action, _NO_KINDS):
        return deny(Reason.WRONG_RESOURCE)
    if resource.kind in TICKET_BOUND_KINDS and resource.ticket_type is TicketType.INSIDER_CASE:
        return _insider_case(subject, action, resource)
    if resource.canary_item:
        return _test_item(subject, action, resource)
    if resource.kind in TICKET_BOUND_KINDS and resource.ticket_type in PER_TYPE_ONLY_TYPES:
        return _per_type_only(subject, action, resource)
    if action is Action.TICKET_WATCH:
        return _watch(subject, resource)

    if _grant(subject, action, resource):
        return allow(Reason.ALLOWED_BY_GRANT)

    rules = policy.rules
    roles = sorted(r for r in subject.roles if action in rules.get(r, _NO_ROW))
    if not roles:
        return deny(Reason.NO_RULE)
    if action is Action.CID_REVEAL and bound_groups(subject):
        roles = [r for r in roles if r is not Role.APPROVER]
        if not roles:
            return deny(Reason.APPROVER_GROUP_BOUND)
    if action in _TYPE_OWN:
        return deny(Reason.WRONG_RESOURCE)

    if resource.kind in TICKET_BOUND_KINDS and not cleared_for(subject, resource.classification):
        if action is Action.TICKET_READ and masked_cid_read(subject, resource):
            return allow(Reason.ALLOWED_MASKED)
        return deny(Reason.CLASSIFICATION)
    if action is Action.CID_REVEAL and not cleared_for(subject, Classification.CID):
        return deny(Reason.CLASSIFICATION)

    if action is Action.PORTAL_CREATE and resource.ticket_type not in policy.portal_types:
        return deny(Reason.NOT_A_PORTAL_TYPE)

    failure = Reason.OUT_OF_SCOPE
    for role in roles:
        if action is Action.SIGNAL_READ:
            if not _signal_in_scope(subject, role, resource):
                continue
        elif action is Action.TICKET_READ:
            if not _role_reads(subject, role, resource):
                continue
        elif not _in_scope(subject, policy.rules[role][action], resource):
            continue
        if action is Action.ACTION_RUN_REQUEST and not _within_risk(role, resource.risk_class):
            failure = Reason.RISK_TOO_HIGH
            continue
        if action is Action.TICKET_RECLASSIFY_DECIDE:
            return check_approver(
                subject, resource, ctx.approvals, policy.reclassify_downgrade_requirement
            )
        if action in DECIDE_ACTIONS:
            return check_approver(subject, resource, ctx.approvals)
        if action is Action.TICKET_RECLASSIFY:
            return _reclassify(subject, resource, ctx)
        if action is Action.PLATFORM_APPLY:
            return _apply_platform_change(resource, ctx)
        if action is Action.FLOW_DEPLOY:
            return _deploy(resource)
        if action is Action.FLOW_PROMOTE:
            return _promote(subject, resource, ctx)
        if action is Action.AUTOMATION_ENABLE:
            return _enable_automation(subject, resource)
        if action is Action.FLOW_ROLLBACK:
            return _rollback(resource, ctx)
        if action is Action.TAG_MANAGE:
            return _manage_tag(resource)
        if action is Action.SHIFT_HANDOVER_ACKNOWLEDGE:
            return _acknowledge(subject, resource)
        if action is Action.LEGAL_HOLD_RELEASE_DECIDE:
            return _decide_hold_release(subject, resource, ctx)
        return allow()
    return deny(failure)
