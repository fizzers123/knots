"""The vocabulary of the RBAC documents and the values that stay in code (ADR 0017).

A document chooses among these and stays inside these bounds; it can never change them.
They are the floors and ceilings the guardrails (``guardrails.py``) check, and the three
tables the compiler sets from code because no document may touch them: the second admin
of a platform change (G5, G17), the open incident states of JIT (an allowlist) and the
two base role conflicts ("auditor alone", "platform admin separate", G6 and G7).

In order: the actions; the ticket types read and worked by their own rules only (AN-010,
ADR 0028 PD7); the containment table of the scopes; the approvals (G4); the activation
(G12); the attributes (G2, G8, G13).

This module imports only contracts, ``policy_set`` and ``model``: the compiler runs while
``vibesoar_policy`` is still being imported (``BASELINE`` is compiled), so nothing here
may import the decision modules.
"""

from datetime import timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from vibesoar_contracts.content_tests import CANARY_TEAM_ID
from vibesoar_contracts.enums import Priority, RiskClass, Role, TicketType
from vibesoar_contracts.roles import RoleConflictRule
from vibesoar_policy.model import Action
from vibesoar_policy.policy_set import (
    ALWAYS_ACTIVE,
    ApprovalRequirement,
    ApprovalStep,
    Exclusion,
    Scope,
)
from vibesoar_policy.policy_set import LATE_ROLES as POLICY_LATE_ROLES

SCHEMA_VERSION: Final = 1
"""The one schema of the ``rbac`` documents."""

DOMAIN = "rbac"
DOCUMENTS = ("roles", "approvals", "activation", "attributes")
"""The four documents of the ``rbac`` domain, ``config/rbac/<name>.yaml``."""


class RoleKind(StrEnum):
    """What a role is. Fixed per role in code; a document naming another kind is refused."""

    BUSINESS = "business"
    AUDITOR = "auditor"
    ADMIN = "admin"
    PORTAL = "portal"
    CASE = "case"
    """HR and Legal in insider cases (AN-020, ADR 0029 IR3): a case role reads only the
    cases it is named on or has a decision pending on, decides only its own steps, and
    holds nothing of the general rules (no ticket, signal, action run or JIT session)."""


ROLE_KINDS: MappingProxyType[Role, RoleKind] = MappingProxyType(
    {
        Role.ANALYST_L1: RoleKind.BUSINESS,
        Role.ANALYST_L2: RoleKind.BUSINESS,
        Role.INCIDENT_RESPONDER: RoleKind.BUSINESS,
        Role.SOC_LEAD: RoleKind.BUSINESS,
        Role.APPROVER: RoleKind.BUSINESS,
        Role.AUDITOR: RoleKind.AUDITOR,
        Role.PLATFORM_ADMIN: RoleKind.ADMIN,
        Role.EMPLOYEE: RoleKind.PORTAL,
        Role.HR_CASE_OFFICER: RoleKind.CASE,
        Role.LEGAL_COUNSEL: RoleKind.CASE,
    }
)

CASE_ROLES = frozenset(r for r, k in ROLE_KINDS.items() if k is RoleKind.CASE)
"""``hr_case_officer`` and ``legal_counsel`` (the same set as ``classification.CASE_ROLES``)."""

LATE_ROLES = POLICY_LATE_ROLES
"""``policy_set.LATE_ROLES``: roles added after ``rbac`` version 1 (AN-020), configured by a
version that names them in ``defaultOrder``; unconfigured, they hold nothing."""

APPROVING_ROLES = frozenset(r for r, k in ROLE_KINDS.items() if k is RoleKind.BUSINESS)
"""Who fills an approval step (G4): the business roles. ``employee`` only for a step
routing assigned to them by name; never ``auditor`` (G7) or ``platform_admin`` (G6)."""

SOD_BUSINESS_ROLES = APPROVING_ROLES
"""The business roles ``platform_admin`` is never active with (R3, G6)."""


A = Action
READ_ACTIONS = frozenset(
    {
        A.TICKET_READ,
        A.SIGNAL_READ,
        A.SOURCE_STATS_READ,
        A.FLOW_READ,
        A.AUTOMATION_READ,
        A.SHIFT_HANDOVER_READ,
        A.INVENTORY_READ,
        A.CANARY_READ,
        A.TAG_READ,
        A.AUDIT_READ,
        A.AUDIT_EXPORT,
        A.PLATFORM_READ,
        A.CONNECTOR_READ,
        A.CONNECTOR_EVIDENCE_READ,
        A.LAYERS_READ,
        A.BRONZE_RAW_READ,
        A.NOTEBOOK_READ,
        A.NOTEBOOK_EVIDENCE_READ,
        A.CAPABILITY_READ,
        A.CAPABILITY_CONNECTION_READ,
        A.SUPPRESSION_READ,
        A.SUPPRESSION_EVIDENCE_READ,
        A.BREACH_REGISTER_READ,
        A.BREACH_REGISTER_EXPORT,
        A.INSIDER_CASE_READ,
        A.LEGAL_HOLD_READ,
    }
)
"""Actions that change nothing (G7: the only actions ``auditor`` may hold). A watch is a
subscription row, so ``ticket.watch`` is not here."""

BUSINESS_DATA_ACTIONS = frozenset(
    {
        A.TICKET_READ,
        A.TICKET_CREATE,
        A.TICKET_UPDATE,
        A.TICKET_TRANSITION,
        A.TICKET_ASSIGN,
        A.TICKET_COMMENT,
        A.TICKET_DECIDE,
        A.TICKET_RECLASSIFY,
        A.TICKET_RECLASSIFY_DECIDE,
        A.TICKET_WATCH,
        A.CID_REVEAL,
        A.ACTION_RUN_REQUEST,
        A.ACTION_RUN_DECIDE,
        A.ACCESS_SESSION_REQUEST,
        A.ACCESS_SESSION_DECIDE,
        A.SIGNAL_READ,
        A.SHIFT_HANDOVER_READ,
        A.SHIFT_HANDOVER_CREATE,
        A.SHIFT_HANDOVER_ACKNOWLEDGE,
        A.INVENTORY_READ,
        A.PORTAL_CREATE,
        A.BRONZE_RAW_READ,
        A.SUPPRESSION_READ,
        A.SUPPRESSION_CREATE,
        A.SUPPRESSION_APPROVE,
        A.SUPPRESSION_RENEW,
        A.SUPPRESSION_END,
        A.SUPPRESSION_REVIEW,
        A.SUPPRESSION_FLAG_MATCH,
        A.SUPPRESSION_EVIDENCE_READ,
        A.BREACH_ASSESS,
        A.BREACH_DRAFT,
        A.BREACH_NOTICE,
        A.BREACH_REGISTER_READ,
        A.BREACH_REGISTER_EXPORT,
    }
    | frozenset(
        {
            A.INSIDER_OPEN,
            A.INSIDER_REVEAL_REQUEST,
            A.INSIDER_COLLECTION_REQUEST,
            A.INSIDER_EXTENSION_REQUEST,
            A.INSIDER_START_REQUEST,
            A.INSIDER_CASE_READ,
            A.INSIDER_REVEAL_DECIDE,
            A.INSIDER_COLLECTION_DECIDE,
            A.INSIDER_EXTENSION_DECIDE,
            A.INSIDER_START_DECIDE,
            A.LEGAL_HOLD_ORDER,
            A.LEGAL_HOLD_READ,
            A.LEGAL_HOLD_TASK,
            A.LEGAL_HOLD_RELEASE_REQUEST,
            A.LEGAL_HOLD_RELEASE_DECIDE,
        }
    )
)
"""Work items, signals, handovers, inventory and raw items (G6): never ``platform_admin``."""

DECIDE_ACTIONS = frozenset(
    {A.TICKET_DECIDE, A.TICKET_RECLASSIFY_DECIDE, A.ACTION_RUN_DECIDE, A.ACCESS_SESSION_DECIDE}
)
"""The business decisions of four-eyes (the platform decision is ``platform.decide``)."""

PORTAL_CEILING: MappingProxyType[Action, frozenset[Scope]] = MappingProxyType(
    {
        A.PORTAL_CREATE: frozenset({Scope.GLOBAL}),
        A.TICKET_READ: frozenset({Scope.NAMED, Scope.RAISED}),
        A.TICKET_WATCH: frozenset({Scope.NAMED, Scope.RAISED}),
        A.TICKET_COMMENT: frozenset({Scope.NAMED, Scope.RAISED}),
        A.TICKET_DECIDE: frozenset({Scope.GLOBAL}),
    }
)
"""Everything ``employee`` may ever hold, with the scopes it may have (G9, ADR 0012).
``ticket.decide`` is limited by four-eyes to the steps routing assigned by name."""

PORTAL_IMPLEMENTED_TYPES = frozenset(
    {TicketType.SECURITY_REPORT, TicketType.ACCESS_REQUEST, TicketType.FIREWALL_REQUEST}
)
"""The types the staff portal implements (``portal.create``); a document may narrow them."""

REVEAL_SCOPES = frozenset({Scope.WORK, Scope.INVOLVED})
"""``cid.reveal`` reaches at most ``involved`` (G3)."""

PORTAL_SCOPES = frozenset({Scope.NAMED, Scope.RAISED})
"""Scopes of the requester view only (G9)."""

TYPE_READ_SCOPES = frozenset(
    {
        Scope.GLOBAL,
        Scope.WORK,
        Scope.INVOLVED,
        Scope.APPROVAL,
        Scope.PROVENANCE,
        Scope.BREACH_PARENT,
    }
)
"""What ``readByTicketType`` may give (GP-009's shape, G14); ``breach_parent`` only for
``incident`` (:data:`BREACH_PARENT_TYPES`)."""

BREACH_PARENT_TYPES = frozenset({TicketType.INCIDENT})
"""The ticket types a ``breach_parent`` read applies to (ADR 0028 PD7: the parent incident,
no other ticket type)."""

SCOPE_ACTIONS: MappingProxyType[Scope, frozenset[Action]] = MappingProxyType(
    {
        Scope.LINKED: frozenset({A.SIGNAL_READ}),
        Scope.PROVENANCE: frozenset({A.TICKET_READ, A.TICKET_WATCH}),
        Scope.BREACH_PARENT: frozenset(),
    }
)
"""Scopes that mean something only for some actions (G14); the others apply to any.
``breach_parent`` is never an action's scope: only a per-type read of ``incident``."""


PER_TYPE_ONLY_TYPES = frozenset({TicketType.DATA_BREACH, TicketType.INSIDER_CASE})
"""Ticket types no role reads or works through its general rules: only through a per-type
rule that names the type (``readByTicketType``, ``workByTicketType``) and, for reading, the
involvement of a business role. Until an ``rbac`` version names the type, nobody reads or
creates one (deny by default, NFR-04). No grant, action run, JIT session, reclassification,
CID reveal or decision of the general rules reaches one (``engine._per_type_only``)."""

BREACH_ACTIONS = frozenset(
    {
        A.BREACH_ASSESS,
        A.BREACH_DRAFT,
        A.BREACH_NOTICE,
        A.BREACH_REGISTER_READ,
        A.BREACH_REGISTER_EXPORT,
    }
)
"""The breach actions: on ``data_breach`` tickets only."""

INSIDER_TEAM_ACTIONS = frozenset(
    {
        A.INSIDER_OPEN,
        A.INSIDER_REVEAL_REQUEST,
        A.INSIDER_COLLECTION_REQUEST,
        A.INSIDER_EXTENSION_REQUEST,
        A.INSIDER_START_REQUEST,
    }
)
"""What the owning team does on its insider cases besides the work actions (ADR 0029):
through ``workByTicketType``, and only while it holds the topic ``insider``."""

INSIDER_CASE_ROLE_ACTIONS = frozenset(
    {
        A.INSIDER_CASE_READ,
        A.INSIDER_REVEAL_DECIDE,
        A.INSIDER_COLLECTION_DECIDE,
        A.INSIDER_EXTENSION_DECIDE,
        A.INSIDER_START_DECIDE,
    }
)
"""The insider actions only a case role's own rule grants (never ``workByTicketType``):
``vibesoar_policy.insider`` decides them, never ``can()``."""

LEGAL_HOLD_ACTIONS = frozenset(
    {
        A.LEGAL_HOLD_ORDER,
        A.LEGAL_HOLD_READ,
        A.LEGAL_HOLD_TASK,
        A.LEGAL_HOLD_RELEASE_REQUEST,
        A.LEGAL_HOLD_RELEASE_DECIDE,
    }
)
"""The legal hold actions (ADR 0029 IR7), on ``ResourceKind.LEGAL_HOLD``, scope ``global``."""

TYPE_OWN_ACTIONS: MappingProxyType[TicketType, frozenset[Action]] = MappingProxyType(
    {TicketType.DATA_BREACH: BREACH_ACTIONS, TicketType.INSIDER_CASE: INSIDER_TEAM_ACTIONS}
)
"""The actions that belong to one per-type-only ticket type: granted by a role's own rule
(``auditor``: ``breach.register_read``) or by ``workByTicketType``."""

TYPE_ROLE_ACTIONS: MappingProxyType[TicketType, frozenset[Action]] = MappingProxyType(
    {TicketType.INSIDER_CASE: INSIDER_CASE_ROLE_ACTIONS}
)
"""The actions of a per-type-only type that only a role's own rule grants."""

CASE_ROLE_CEILING: MappingProxyType[Role, frozenset[Action]] = MappingProxyType(
    {
        Role.HR_CASE_OFFICER: frozenset(
            {A.INSIDER_OPEN, A.INSIDER_CASE_READ, A.INSIDER_REVEAL_DECIDE}
        ),
        Role.LEGAL_COUNSEL: frozenset(
            {
                A.INSIDER_OPEN,
                A.INSIDER_CASE_READ,
                A.INSIDER_REVEAL_DECIDE,
                A.INSIDER_COLLECTION_DECIDE,
                A.INSIDER_EXTENSION_DECIDE,
                A.INSIDER_START_DECIDE,
                *LEGAL_HOLD_ACTIONS,
            }
        ),
    }
)
"""Everything a case role may ever hold (ADR 0029 IR3): HR reads its cases, opens from an
HR referral and decides the HR step; Legal also decides collections, extensions and the
start of a whistleblowing case (IR2, AN-044) and handles legal holds. Nothing else
(``case_role_ceiling``)."""

CASE_ROLE_SCOPES: MappingProxyType[Action, Scope] = MappingProxyType(
    {
        **{a: Scope.INVOLVED for a in INSIDER_CASE_ROLE_ACTIONS},
        A.INSIDER_OPEN: Scope.GLOBAL,
        **{a: Scope.GLOBAL for a in LEGAL_HOLD_ACTIONS},
    }
)
"""The one scope each case role action is written with: ``involved`` for the insider
decisions (named on the case or a decision pending, code), ``global`` for opening and the
legal holds (G14)."""

_HR, _LEGAL = Role.HR_CASE_OFFICER, Role.LEGAL_COUNSEL
RULE_HOLDERS: MappingProxyType[Action, frozenset[Role]] = MappingProxyType(
    {
        A.INSIDER_OPEN: frozenset({_HR, _LEGAL}),
        A.INSIDER_REVEAL_REQUEST: frozenset(),
        A.INSIDER_COLLECTION_REQUEST: frozenset(),
        A.INSIDER_EXTENSION_REQUEST: frozenset(),
        A.INSIDER_START_REQUEST: frozenset(),
        A.INSIDER_CASE_READ: frozenset({_HR, _LEGAL}),
        A.INSIDER_REVEAL_DECIDE: frozenset({_HR, _LEGAL}),
        A.INSIDER_COLLECTION_DECIDE: frozenset({_LEGAL}),
        A.INSIDER_EXTENSION_DECIDE: frozenset({_LEGAL}),
        A.INSIDER_START_DECIDE: frozenset({_LEGAL}),
        A.LEGAL_HOLD_ORDER: frozenset({_LEGAL}),
        A.LEGAL_HOLD_READ: frozenset({_LEGAL, Role.AUDITOR}),
        A.LEGAL_HOLD_TASK: frozenset({_LEGAL}),
        A.LEGAL_HOLD_RELEASE_REQUEST: frozenset({_LEGAL}),
        A.LEGAL_HOLD_RELEASE_DECIDE: frozenset({_LEGAL, Role.APPROVER}),
    }
)
"""Who may ever hold each insider and legal hold action as a rule of their own row (G13,
``case_role_ceiling``). The owning team's requests come only through ``workByTicketType``;
``approver`` decides a release only for the DPO alternative of ADR 0029 IR7 (a bound
group's ``group`` step in ``legalHolds.release``)."""

INSIDER_TOPIC = "insider"
"""The need-to-know topic of insider cases (ADR 0029 IR3), separate from ``hr``."""

INSIDER_TOPIC_CEILING = frozenset(
    {Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD}
)
"""The roles that may ever hold the topic ``insider`` and work insider cases (G13): the
investigating team's SOC roles; never ``approver``, ``auditor``, a case role or an admin."""

STUB_READERS = frozenset({Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD})
"""The SOC roles that see the stub of an insider case they do not read (IR3)."""

WORK_BY_TYPE_ACTIONS = frozenset(
    {
        A.TICKET_READ,
        A.TICKET_WATCH,
        A.TICKET_COMMENT,
        A.TICKET_UPDATE,
        A.TICKET_TRANSITION,
        A.TICKET_ASSIGN,
    }
)
"""What ``workByTicketType`` grants on the type's tickets, besides the type's own actions
(:data:`TYPE_OWN_ACTIONS`). Never create, reclassify, decide, CID reveal or act."""

WORK_BY_TYPE_SCOPES = frozenset({Scope.WORK})
"""``workByTicketType`` is never wider than ``work`` (G14)."""

REVEAL_BY_TYPE_TYPES = frozenset({TicketType.DATA_BREACH})
"""The types ``revealByTicketType`` may name (AN-046, G3): the breaches of the controller's
DPO team. An insider case reveals its subject through its own steps (ADR 0029 IR3)."""

REVEAL_BY_TYPE_SCOPES = frozenset({Scope.WORK})
"""``revealByTicketType`` is never wider than ``work`` (G3)."""


def work_by_type_actions(ticket_type: TicketType) -> frozenset[Action]:
    """Every action ``workByTicketType`` grants on ``ticket_type``."""
    return WORK_BY_TYPE_ACTIONS | TYPE_OWN_ACTIONS.get(ticket_type, frozenset())


_CONTAINS: MappingProxyType[Scope, frozenset[Scope]] = MappingProxyType(
    {
        Scope.GLOBAL: frozenset(Scope),
        Scope.APPROVAL: frozenset({Scope.APPROVAL, Scope.INVOLVED, Scope.WORK}),
        Scope.PROVENANCE: frozenset({Scope.PROVENANCE, Scope.INVOLVED, Scope.WORK}),
        Scope.INVOLVED: frozenset({Scope.INVOLVED, Scope.WORK}),
        Scope.WORK: frozenset({Scope.WORK}),
        Scope.NAMED: frozenset({Scope.NAMED, Scope.RAISED}),
        Scope.RAISED: frozenset({Scope.RAISED}),
        Scope.LINKED: frozenset({Scope.LINKED}),
        Scope.BREACH_PARENT: frozenset({Scope.BREACH_PARENT}),
    }
)


def contains(wider: Scope, narrower: Scope) -> bool:
    """``wider`` ⊇ ``narrower`` (ADR 0017 section 3): ``global`` ⊇ every scope;
    ``approval`` ⊇ ``involved`` ⊇ ``work``; ``provenance`` ⊇ ``involved``; ``named`` ⊇
    ``raised``; every scope contains itself. Nothing else contains anything."""
    return narrower in _CONTAINS[wider]


ACTION_RUN_FLOORS: MappingProxyType[RiskClass, int] = MappingProxyType(
    {RiskClass.LOW: 0, RiskClass.MEDIUM: 1, RiskClass.HIGH: 1, RiskClass.CRITICAL: 2}
)
"""At least this many steps per risk class; the last ``critical`` step is ``approver``."""

LAST_CRITICAL_STEP_ROLES = frozenset({Role.APPROVER})

REQUEST_FLOORS: MappingProxyType[TicketType, int] = MappingProxyType(
    {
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
)
"""The approvable types and their floors. A leaver only removes access. The other types
are not approvable: their workflows (code) have no approval state."""

DATA_OWNER_REQUIRED = frozenset({TicketType.FIREWALL_REQUEST, TicketType.FIREWALL_CHANGE})
"""Request types whose approval always includes the data owner."""

ROUTABLE_TYPES = frozenset({TicketType.ACCESS_REQUEST})
"""Types the portal's routing assigns to named people (``four_eyes.ROUTED_STEP_LABELS``)."""

ACCESS_SESSION_FLOOR = 1
RECLASSIFY_DOWNGRADE_FLOOR = 1
"""A downgrade always has a data owner step."""

PLATFORM_STEPS = ApprovalRequirement(steps=(ApprovalStep(frozenset({Role.PLATFORM_ADMIN})),))
"""Platform changes: a second admin, never the proposer (G5, G17). Code, not content."""


STEP_UP_FLOOR = frozenset(
    {Role.APPROVER, Role.INCIDENT_RESPONDER, Role.SOC_LEAD, Role.AUDITOR, Role.PLATFORM_ADMIN}
)
"""Roles whose activation always needs a fresh step-up; a document may add more."""

DURATION_CEILINGS: MappingProxyType[Role, timedelta] = MappingProxyType(
    {role: timedelta(hours=4 if role is Role.PLATFORM_ADMIN else 8) for role in Role}
)
"""8 h for business, auditor and portal roles, 4 h for ``platform_admin``."""

DURATION_MINIMUM = timedelta(minutes=15)
"""``roles.MIN_DURATION``: a maximum below it would refuse every activation."""

STANDING_ROLES_CEILING = timedelta(days=30)
STANDING_ROLES_MINIMUM = timedelta(hours=1)

AUTO_APPROVABLE_PAM_ROLES = frozenset({"workstation_admin", "edr_live_response"})
"""PAM roles the catalog marks auto-approvable (``vibesoar_api.access.targets``). Server,
domain (tier 0) and network roles never are."""

AUTO_APPROVABLE_PRIORITIES = frozenset({Priority.HIGH, Priority.CRITICAL})
"""Only incidents of these priorities auto-approve JIT access."""

OPEN_INCIDENT_STATES_IN_CODE = frozenset(
    {"new", "in_progress", "contained", "eradication", "recovery"}
)
"""The open incident states of JIT: an allowlist in code, any other state is closed."""


def base_conflicts(configured: frozenset[Role] = frozenset()) -> tuple[Exclusion, ...]:
    """The conflicts no document removes (G6, G7, G12), in this order, for a version that
    configures the late roles ``configured & LATE_ROLES``: ``auditor`` alone; ``platform_admin``
    never with a business or configured case role; each configured case role alone
    (``case_role_alone``). With no late role configured it is exactly the table of version 1."""
    late = configured & LATE_ROLES
    known = frozenset(Role) - (LATE_ROLES - late)
    found = [
        Exclusion(
            RoleConflictRule.AUDITOR_ALONE, Role.AUDITOR, known - {Role.AUDITOR} - ALWAYS_ACTIVE
        ),
        Exclusion(
            RoleConflictRule.PLATFORM_ADMIN_SEPARATE,
            Role.PLATFORM_ADMIN,
            SOD_BUSINESS_ROLES | (late & CASE_ROLES),
        ),
    ]
    found += [
        Exclusion(
            RoleConflictRule.CASE_ROLE_ALONE,
            role,
            known - {role, Role.AUDITOR, Role.PLATFORM_ADMIN} - ALWAYS_ACTIVE,
        )
        for role in sorted(late & CASE_ROLES)
    ]
    return tuple(found)


BASE_CONFLICTS: tuple[Exclusion, ...] = base_conflicts()
"""The conflicts of a version without late roles (version 1), in this order."""


SYSTEM_TEAMS = frozenset({CANARY_TEAM_ID})
"""Teams of KNOTS itself: never listed, mapped or granted anything (G8)."""

NEED_TO_KNOW_CEILING = frozenset(
    {Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD, Role.APPROVER}
)
"""Roles that may ever read a need-to-know envelope (G13): never ``auditor`` or
``platform_admin``, never ``employee``."""

RESERVED_CLAIMS = frozenset(
    {
        "sub",
        "iss",
        "aud",
        "exp",
        "iat",
        "nbf",
        "jti",
        "acr",
        "amr",
        "azp",
        "sid",
        "scope",
        "groups",
        "roles",
        "realm_access",
        "resource_access",
        "preferred_username",
        "email",
        "name",
    }
)
"""Claims that mean something else; the clearance claim is never one of them (G2)."""

PIPELINE_ACTION_PREFIX = "config."
"""The pipeline's own actions (``config.read`` … ``config.evidence_read``): code (G17)."""

CODE_SUBJECTS: MappingProxyType[str, str] = MappingProxyType(
    {
        "audit": "G10",
        "auditing": "G10",
        "auditLog": "G10",
        "policyVersion": "G10",
        "retention": "G10",
        "session": "G15",
        "sessionIdle": "G15",
        "sessionIdleMinutes": "G15",
        "sessionAbsolute": "G15",
        "sessionAbsoluteHours": "G15",
        "mfa": "G15",
        "acr": "G15",
        "amr": "G15",
        "platformRequirement": "G5",
        "promoters": "G5",
        "fourEyes": "G4",
        "maskedCidReaders": "G3",
        "maskedFields": "G3",
        "testItemReaders": "G8",
        "canaryReaders": "G8",
        "openIncidentStates": "G12",
        "alwaysRestricted": "G13",
        "actionKinds": "G14",
        "scopes": "G14",
    }
)
"""Keys that try to set what only code decides. Unknown like every other key, but the
refusal names the guardrail that keeps the subject in code (an ``audit`` key is G10, a
``sessionIdleMinutes`` key G15)."""
