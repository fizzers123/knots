"""Closed value sets from section 4 of the backlog. Values are binding."""

from enum import StrEnum


class TicketType(StrEnum):
    INCIDENT = "incident"
    THREAT_HUNT = "threat_hunt"
    PROBLEM = "problem"
    FIREWALL_CHANGE = "firewall_change"
    FIREWALL_REQUEST = "firewall_request"
    ACCESS_REQUEST = "access_request"
    JOINER = "joiner"
    MOVER = "mover"
    LEAVER = "leaver"
    ACCESS_REVIEW = "access_review"
    RULE_RECERTIFICATION = "rule_recertification"
    VULNERABILITY = "vulnerability"
    SERVICE_REQUEST = "service_request"
    SECURITY_REPORT = "security_report"
    THREAT_ADVISORY = "threat_advisory"
    FINDING = "finding"
    SECURITY_EXCEPTION = "security_exception"
    DATA_BREACH = "data_breach"
    """A personal-data breach (``SEC-PDB``, ADR 0028 PD1): the DPO's ticket, usually the
    child of the incident that revealed it."""
    INSIDER_CASE = "insider_case"
    """An insider risk case (``SEC-ITP``, insider threat programme, ADR 0029 IR1): opened
    only from a recorded trigger, never the child of it; its subject is pseudonymised."""


class Priority(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Classification(StrEnum):
    """Ordered from least to most restricted (NFR-07)."""

    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    CID = "cid"


class Capability(StrEnum):
    DETECTION = "detection"
    ORCHESTRATION = "orchestration"
    FIREWALL_POLICY = "firewall_policy"
    IDENTITY = "identity"
    UEBA = "ueba"
    SANDBOX = "sandbox"
    TICKETING = "ticketing"


class Topic(StrEnum):
    """What a team works on, as the person reads it (ADR 0020 U4): the sidebar groups the
    team queues by it. Data per team, never derived from the capability: the IT Service
    Desk and Vulnerability Management both carry ``ticketing``, but belong to Identity
    and Exposure."""

    DETECTION_RESPONSE = "detection_response"
    NETWORK_FIREWALL = "network_firewall"
    IDENTITY = "identity"
    EXPOSURE = "exposure"
    DATA_PROTECTION = "data_protection"
    """The DPO teams of the controllers (``dpo-ch``, ``dpo-eu``; ADR 0028 PD7)."""
    HR_LEGAL = "hr_legal"
    """HR Employee Relations and Legal (``hr-er``, ``legal``; ADR 0029 IR5, IR7, AN-063): the
    teams that decide the steps of an insider case and own no work item."""


class Step(StrEnum):
    DETECT = "detect"
    INVESTIGATE = "investigate"
    ACT = "act"


class Role(StrEnum):
    """Demo roles (NFR-04)."""

    ANALYST_L1 = "analyst_l1"
    ANALYST_L2 = "analyst_l2"
    INCIDENT_RESPONDER = "incident_responder"
    APPROVER = "approver"
    AUDITOR = "auditor"
    PLATFORM_ADMIN = "platform_admin"
    EMPLOYEE = "employee"
    """Every staff member: the portal and the items they raised or are named on (KNOTS D4)."""
    SOC_LEAD = "soc_lead"
    """Manages automations and shift handovers."""
    HR_CASE_OFFICER = "hr_case_officer"
    """HR's case officer (ADR 0029 IR3): reads an insider case, pseudonymised, while named
    on it or while an HR decision of theirs is pending, and decides the HR reveal step.
    Nothing else: no other ticket type, no action run, no signal."""
    LEGAL_COUNSEL = "legal_counsel"
    """Legal's counsel (ADR 0029 IR3, IR7): like ``hr_case_officer`` for the Legal reveal
    step, plus collection requests, extensions and legal holds on any ticket."""


class EntityKind(StrEnum):
    USER = "user"
    DEVICE = "device"
    IP = "ip"
    DOMAIN = "domain"
    FILE = "file"
    PROCESS = "process"
    MAIL = "mail"
    FIREWALL_RULE = "firewall_rule"
    ZONE = "zone"
    VULNERABILITY = "vulnerability"
    SHARE = "share"
    GROUP = "group"
    APPLICATION = "application"
    SERVICE = "service"
    SERVICE_INSTANCE = "service_instance"


class EdgeKind(StrEnum):
    OWNS = "owns"
    MEMBER_OF = "member_of"
    RUNS_ON = "runs_on"
    ALLOWED_BY = "allowed_by"
    CREATED_BY_REQUEST = "created_by_request"
    COMMUNICATES_WITH = "communicates_with"
    EXECUTED = "executed"
    RECEIVED = "received"
    LOCATED_IN = "located_in"
    HAS_VULNERABILITY = "has_vulnerability"
    GRANTS_ACCESS_TO = "grants_access_to"
    RESOLVES_TO = "resolves_to"
    LOGGED_ON_TO = "logged_on_to"
    INSTANCE_OF = "instance_of"
    """A service instance is an environment of a service."""
    OWNED_BY = "owned_by"
    """A service is owned by its responsible person."""


class ActivityKind(StrEnum):
    SYSTEM = "system"
    COMMENT = "comment"


class ActivityVisibility(StrEnum):
    """Who reads an activity entry. Requesters see only ``requester`` entries."""

    INTERNAL = "internal"
    REQUESTER = "requester"


class ActivityFilter(StrEnum):
    ALL = "all"
    COMMENTS = "comments"
    HISTORY = "history"


class RiskClass(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ActionRunStatus(StrEnum):
    PENDING = "pending"
    WAITING_FOR_APPROVAL = "waiting_for_approval"
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    REJECTED = "rejected"
    CANCELLED = "cancelled"


class ApprovalSubjectType(StrEnum):
    TICKET = "ticket"
    ACTION_RUN = "action_run"
    ACCESS_SESSION = "access_session"
    CONFIG_VERSION = "config_version"
    """The owner approval of a wider configuration version (ADR 0017, C1)."""
    CONNECTOR_VERSION = "connector_version"
    """The owner approval of a connector version that changes an action (ADR 0018, K5)."""
    LAYER_BACKEND = "layer_backend"
    """The owner approval of activating an external layer backend (ADR 0019, LG11); the
    subject id is the conformance report the activation names."""
    SUPPRESSION = "suppression"
    """A step of a SOC suppression's revision (ADR 0025 S5); the subject id is
    ``SUP-<n>:<revision>``, the step 1 for ``peer`` and 2 for ``soc_lead``."""
    BREACH_ASSESSMENT = "breach_assessment"
    """The DPO's sign-off of a breach assessment (ADR 0028 PD3, step ``dpo``); the subject id
    is ``SEC-PDB-<n>:<revision>``, bound to the revision's hash."""
    BREACH_DRAFT = "breach_draft"
    """The four-eyes approval of a stored authority draft (ADR 0028 PD3), bound to its hash."""
    BREACH_NOTICE = "breach_notice"
    """The four-eyes approval of a data-subject notice (ADR 0028 PD3), bound to its hash."""
    INSIDER_REVEAL = "insider_reveal"
    """A step of a subject reveal on an insider case (ADR 0029 IR5): HR, then Legal; the
    subject id is the reveal's id."""
    INSIDER_COLLECTION = "insider_collection"
    """Legal's decision on a collection request of an insider case (ADR 0029 IRG6); the
    subject id is the request's id."""
    INSIDER_EXTENSION = "insider_extension"
    """Legal's decision on extending an insider case's review date (ADR 0029 IR6); the
    subject id is the extension's id."""
    LEGAL_HOLD_RELEASE = "legal_hold_release"
    """The second person's decision on releasing a legal hold (ADR 0029 IR7); the subject
    id is the release request's id."""
    INSIDER_START = "insider_start"
    """Legal's approval before a whistleblowing case leaves ``open`` (ADR 0029 IR2); the
    subject id is the start approval's id."""
    BREACH_DISCOVERY = "breach_discovery"
    """The four-eyes decision on a correction of a breach's ``discoveredAt`` (AN-060, ADR
    0028 PD1), with the steps of the DPO's sign-off; the subject id is the request's id,
    bound to its hash."""


class ConnectorImplementation(StrEnum):
    """How a content connector implements an action (ADR 0018, CG16). ``None`` where this
    is optional means a code connector."""

    DECLARATIVE = "declarative"
    """A named request of the definition, or one per item (``forEach``)."""
    SCRIPT = "script"
    """A sandboxed Python script that calls the definition's named requests (K1, K12)."""


class ApprovalDecision(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"


class ApprovalStepStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    SKIPPED = "skipped"
    """Not decided and no longer needed: an earlier step rejected, or the request left
    the approval without it."""


class ApprovalStepLabel(StrEnum):
    """Who fills an approval step, in role terms (an i18n key, never a person)."""

    LINE_MANAGER = "line_manager"
    SERVICE_OWNER = "service_owner"
    """The owner of the requested service or group."""
    DATA_OWNER = "data_owner"
    TEAM_APPROVER = "team_approver"
    """An approver of the ticket's team, for example Network Security."""
    APPROVER = "approver"
    SENIOR_ANALYST = "senior_analyst"
    """An L2 analyst, incident responder, SOC lead or approver."""
    RESPONDER_OR_APPROVER = "responder_or_approver"
    PLATFORM_ADMIN = "platform_admin"
    SUPPRESSION_PEER = "suppression_peer"
    """An L2 analyst or a SOC lead other than the creator (ADR 0025 Q2)."""
    SOC_LEAD = "soc_lead"
    """A SOC lead other than the creator and the peer (ADR 0025 S3, SG10)."""


class FourEyesRule(StrEnum):
    """The four-eyes rule that applies to a subject, as an i18n key (NFR-05)."""

    ROUTED_ACCESS_REQUEST = "routed_access_request"
    """Line manager, then the service or group owner; never the requester or the person
    the access is for, and one person never fills both steps."""
    OWNER_THEN_TEAM = "owner_then_team"
    OWNER = "owner"
    OWNER_THEN_APPROVER = "owner_then_approver"
    ONE_APPROVER = "one_approver"
    ACTION_ONE_APPROVAL = "action_one_approval"
    ACTION_TWO_APPROVALS = "action_two_approvals"
    ACTION_BLAST_RADIUS = "action_blast_radius"
    """An extra approval for more targets than the blast-radius limit (NFR-16)."""
    ACCESS_SESSION = "access_session"
    ACCESS_SESSION_TIER0 = "access_session_tier0"
    PLATFORM_CHANGE = "platform_change"
    SUPPRESSION = "suppression"
    """A SOC suppression: a peer, and a SOC lead where the guardrails say so (ADR 0025)."""


class AccessMethod(StrEnum):
    EDR_LIVE_RESPONSE = "edr_live_response"
    RDP_VIA_PAM = "rdp_via_pam"
    SSH_VIA_PAM = "ssh_via_pam"


class AccessSessionStatus(StrEnum):
    WAITING_FOR_APPROVAL = "waiting_for_approval"
    ACTIVATING = "activating"
    ACTIVE = "active"
    ENDED = "ended"
    REJECTED = "rejected"


class AccessEndReason(StrEnum):
    USER_ENDED = "user_ended"
    EXPIRED = "expired"
    TICKET_RESOLVED = "ticket_resolved"
    REVOKED = "revoked"
    FAILED = "failed"


class ContextSectionKind(StrEnum):
    ENDPOINT = "endpoint"
    NETWORK = "network"
    EMAIL = "email"
    SANDBOX = "sandbox"
    IDENTITY_RISK = "identity_risk"
    VULNERABILITIES = "vulnerabilities"
    ACCESS = "access"


class ContextStatus(StrEnum):
    PENDING = "pending"
    OK = "ok"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


class ConnectorState(StrEnum):
    OK = "ok"
    DEGRADED = "degraded"
    DOWN = "down"
    CIRCUIT_OPEN = "circuit_open"


class QueueKind(StrEnum):
    GROUP = "group"
    ASSIGNED_TO_ME = "assigned_to_me"
    APPROVALS = "approvals"
    INVOLVED = "involved"
    """Requester, assignee, creator, approver, watcher or mentioned."""
    REQUESTED_BY_ME = "requested_by_me"
    WATCHING = "watching"


class TicketStatusFilter(StrEnum):
    """Open work items, closed ones (a closed state of their workflow) or both."""

    OPEN = "open"
    CLOSED = "closed"
    ALL = "all"


class TicketSort(StrEnum):
    PRIORITY = "priority"
    CREATED_AT = "createdAt"
    UPDATED_AT = "updatedAt"
    DUE_AT = "dueAt"
    STATE = "state"
    ID = "id"
    TITLE = "title"
    TYPE = "type"
    ASSIGNMENT_GROUP_ID = "assignmentGroupId"
    ASSIGNEE_ID = "assigneeId"
    SLA_DUE_AT = "slaDueAt"
    """The next open SLA deadline (the earliest clock not yet met); tickets without an
    open clock come last."""


class SlaStatus(StrEnum):
    """A ticket's SLA at a glance, the rule of the web's SLA badge.

    ``breached``: a clock is breached (open past due, met late or marked breached).
    ``at_risk``: not breached, and an open clock is due within 60 minutes.
    ``ok``: neither, including tickets without clocks.
    """

    OK = "ok"
    AT_RISK = "at_risk"
    BREACHED = "breached"


class SortOrder(StrEnum):
    ASC = "asc"
    DESC = "desc"


class InvolvedFilter(StrEnum):
    ME = "me"


class SearchResultKind(StrEnum):
    TICKET = "ticket"
    ENTITY = "entity"


class DeadlineAnchor(StrEnum):
    DISCOVERED = "discovered"
    CLASSIFIED = "classified"
    PREVIOUS_SUBMISSION = "previous_submission"


class DurationUnit(StrEnum):
    HOURS = "hours"
    DAYS = "days"
    MONTHS = "months"


class AssessmentStatus(StrEnum):
    PENDING = "pending"
    APPLIES = "applies"
    NOT_APPLICABLE = "not_applicable"


class ErrorCode(StrEnum):
    BAD_REQUEST = "bad_request"
    UNAUTHENTICATED = "unauthenticated"
    MFA_REQUIRED = "mfa_required"
    STEP_UP_REQUIRED = "step_up_required"
    FORBIDDEN = "forbidden"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    INVALID_TRANSITION = "invalid_transition"
    APPROVAL_REQUIRED = "approval_required"
    VALIDATION_FAILED = "validation_failed"
    RATE_LIMITED = "rate_limited"
    CONNECTOR_UNAVAILABLE = "connector_unavailable"
    INTERNAL = "internal"
    SYSTEM_TAG = "system_tag"
    """403: a system tag (``testing``, ``migrated-history``) is set by KNOTS only."""
