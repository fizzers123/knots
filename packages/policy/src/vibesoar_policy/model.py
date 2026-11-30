"""Inputs and outputs of the policy functions. Plain values only: no DB, no web framework."""

from collections.abc import Set
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from vibesoar_contracts.content_tests import (
    DEFAULT_SHADOW_BATCHES,
    ScenarioEnvironment,
    ScenarioRunStatus,
    ShadowRunStatus,
)
from vibesoar_contracts.enums import Classification, RiskClass, Role, TicketType
from vibesoar_contracts.flows import REQUIRED_COVERAGE, FlowVersionStatus
from vibesoar_contracts.tags import TagKind
from vibesoar_policy.lint import LintFacts

WAITING_FOR_APPROVAL = "waiting_for_approval"
"""State of tickets, action runs, access sessions and platform changes that wait for a
decision."""
DECISION_STATES: dict[TicketType, str] = {TicketType.SECURITY_EXCEPTION: "assessing"}
"""Work item types that wait for a four-eyes decision in a state of their own workflow:
an exception is approved or rejected while it is ``assessing``. Every other approvable
type waits in ``waiting_for_approval``."""


def decision_state(ticket_type: TicketType | None) -> str:
    """The state in which a work item of ``ticket_type`` waits for a decision."""
    if ticket_type is None:
        return WAITING_FOR_APPROVAL
    return DECISION_STATES.get(ticket_type, WAITING_FOR_APPROVAL)


def awaiting_decision(ticket_type: TicketType | None, state: str | None) -> bool:
    """True while a work item waits for an approval decision."""
    return state is not None and state == decision_state(ticket_type)


GRANT_READ_PREFIX = "ticket:"
"""``ticket:<id>``: need-to-know read of one ticket, CID stays masked."""
GRANT_REVEAL_PREFIX = "reveal:ticket:"
"""``reveal:ticket:<id>``: need-to-know read of one ticket with CID unmasked."""


class Subject(Protocol):
    """Who asks. ``vibesoar_api.kernel.principal.Principal`` satisfies this protocol."""

    @property
    def user_id(self) -> str: ...
    @property
    def roles(self) -> Set[Role]: ...
    @property
    def group_ids(self) -> Set[str]: ...
    @property
    def max_classification(self) -> Classification: ...
    @property
    def grants(self) -> Set[str]: ...


@dataclass(frozen=True)
class Actor:
    """A concrete ``Subject`` for workers, tests and tools."""

    user_id: str
    roles: frozenset[Role]
    group_ids: frozenset[str] = frozenset()
    max_classification: Classification = Classification.INTERNAL
    grants: frozenset[str] = frozenset()


class Action(StrEnum):
    """Every action the engine decides, in groups after the base actions: KNOTS (KN-003);
    LIVE (LV-001); CONNECTORS (CN-001, ADR 0018, K17); LAYERS (LY-001, ADR 0019 section
    10); NOTEBOOKS (NB-002, ADR 0021); SOC suppressions (FT-030, ADR 0025 S5), checked on
    the creating ticket; personal-data breaches (AN-010, ADR 0028 PD7), on the
    ``data_breach`` ticket; insider risk cases (AN-020, ADR 0029), on the ``insider_case``
    ticket; legal holds on any ticket (AN-020, ADR 0029 IR7)."""

    TICKET_READ = "ticket.read"
    TICKET_CREATE = "ticket.create"
    TICKET_UPDATE = "ticket.update"
    TICKET_TRANSITION = "ticket.transition"
    TICKET_ASSIGN = "ticket.assign"
    TICKET_COMMENT = "ticket.comment"
    TICKET_DECIDE = "ticket.decide"
    """Approve or reject a request ticket."""
    CID_REVEAL = "cid.reveal"
    """See client identifying data unmasked (NFR-07)."""
    ACTION_RUN_REQUEST = "action_run.request"
    ACTION_RUN_DECIDE = "action_run.decide"
    ACCESS_SESSION_REQUEST = "access_session.request"
    ACCESS_SESSION_DECIDE = "access_session.decide"
    AUDIT_READ = "audit.read"
    AUDIT_EXPORT = "audit.export"
    PLATFORM_READ = "platform.read"
    TICKET_RECLASSIFY = "ticket.reclassify"
    """Change a ticket's classification. Downgrades need the data owner's approval."""
    TICKET_RECLASSIFY_DECIDE = "ticket.reclassify_decide"
    """Approve or reject a proposed classification downgrade."""
    PLATFORM_CONFIGURE = "platform.configure"
    """Propose a platform change. It stays pending until another admin approves it."""
    PLATFORM_DECIDE = "platform.decide"
    """Approve or reject a platform change proposed by another admin."""
    PLATFORM_APPLY = "platform.apply"
    """Apply an approved platform change."""
    PORTAL_CREATE = "portal.create"
    """Raise a security report, access request or firewall request in the staff portal.
    Routing sets priority, team and classification; ``ticket.create`` stays separate."""
    TICKET_WATCH = "ticket.watch"
    """Follow a ticket. Needs read access that does not come from watching it."""
    SIGNAL_READ = "signal.read"
    """Read one signal: linked ones follow their ticket, unlinked ones need triage rights."""
    SOURCE_STATS_READ = "source_stats.read"
    """Counts and health per source, never signal content."""
    FLOW_READ = "flow.read"
    FLOW_SYNC = "flow.sync"
    """Register new commits of the flow repository as versions."""
    FLOW_DEPLOY = "flow.deploy"
    """Deploy a version to TEST."""
    FLOW_PROMOTE = "flow.promote"
    """Promote the version in TEST to PROD: another admin than the commit's author."""
    FLOW_TOGGLE = "flow.toggle"
    """Enable or disable a flow."""
    AUTOMATION_READ = "automation.read"
    AUTOMATION_ENABLE = "automation.enable"
    """Switch a rule on, or record the first person's request when it needs four-eyes."""
    AUTOMATION_DISABLE = "automation.disable"
    SHIFT_HANDOVER_READ = "shift_handover.read"
    SHIFT_HANDOVER_CREATE = "shift_handover.create"
    SHIFT_HANDOVER_ACKNOWLEDGE = "shift_handover.acknowledge"
    INVENTORY_READ = "inventory.read"
    """The synced CMDB copy: services, instances, hosts and owners (ADR 0013). Business
    roles only; an employee names objects through the portal's catalog instead."""
    FLOW_TEST_RUN = "flow.test_run"
    """Start scenario and shadow runs of a flow version. Any platform admin, the author
    too: content tests have no effect on PROD (ADR 0015)."""
    FLOW_ROLLBACK = "flow.rollback"
    """Roll PROD back from a degraded version to the previous PROD version. Any platform
    admin, without a second person: it returns to what was approved before (L10)."""
    AUTOMATION_TEST_RUN = "automation.test_run"
    """Start the scenario runs of an automation rule (dry runs in a TEST tenant)."""
    CANARY_READ = "canary.read"
    """Canary runs and health: ids, steps, statuses and durations, no business data."""
    TAG_READ = "tag.read"
    """The tag catalog."""
    TAG_MANAGE = "tag.manage"
    """Create, change and deactivate team tags (``soc_lead``). Never a system tag."""
    CONNECTOR_READ = "connector.read"
    """Definitions, versions, diffs, tests, shadow counts and run counts; never a secret."""
    CONNECTOR_SYNC = "connector.sync"
    """Register new commits of ``connectors/<id>/`` as versions."""
    CONNECTOR_DEPLOY = "connector.deploy"
    """Deploy a validated version to TEST with its justification; the author too."""
    CONNECTOR_TEST_RUN = "connector.test_run"
    """Start test runs and scenario runs of a version (no effect on PROD)."""
    CONNECTOR_PROMOTE = "connector.promote"
    """Promote the version in TEST to PROD: another admin (``connector_promotion_allowed``)."""
    CONNECTOR_ROLLBACK = "connector.rollback"
    """Roll PROD back from a degraded version to the previous one (any admin)."""
    CONNECTOR_MARK_DEGRADED = "connector.mark_degraded"
    CONNECTOR_EMERGENCY_STOP = "connector.emergency_stop"
    """Stop every call to an instance at once; resume by another person (K18)."""
    CONNECTOR_APPROVE_OWNER = "connector.approve_owner"
    """The owner team's approval of an action change (K5): ``approver`` in the owner team."""
    CONNECTOR_EVIDENCE_READ = "connector.evidence_read"
    """The evidence bundle and the version in force at a time (internal audit)."""
    LAYERS_READ = "layers.read"
    """Admin → Layers: backend, retention, counts per layer and source, seals, gaps."""
    BRONZE_RAW_READ = "bronze.raw_read"
    """The raw item of a linked signal (``layers.raw_read_allowed``): never an admin."""
    FLOW_REPROCESS_REQUEST = "flow.reprocess_request"
    """Request reprocessing of the items the PROD version rejected (LAYERS L9)."""
    FLOW_REPROCESS_APPROVE = "flow.reprocess_approve"
    """Approve or reject a reprocess request: a SOC lead who is not the requester."""
    LAYERS_CONFORMANCE_UPLOAD = "layers.conformance_upload"
    LAYERS_BACKEND_ACTIVATE = "layers.backend_activate"
    """Activate an external backend: a second admin, after the owner approval (LG11)."""
    LAYERS_BACKEND_DEACTIVATE = "layers.backend_deactivate"
    """Deactivate the external backend at once, any platform admin."""
    LAYERS_BACKEND_APPROVE_OWNER = "layers.backend_approve_owner"
    """The owner group's approval of an activation: ``approver`` in the owner group."""
    NOTEBOOK_READ = "notebook.read"
    """Notebooks, versions, the promotion gate and the kernel status; never a secret."""
    NOTEBOOK_SYNC = "notebook.sync"
    """Register new commits of ``capabilities/`` as notebook versions."""
    NOTEBOOK_DEPLOY = "notebook.deploy"
    """Deploy a validated version to TEST with its justification; the author too."""
    NOTEBOOK_PROMOTE = "notebook.promote"
    """Promote the version in TEST to PROD: another admin (``notebook_promotion_allowed``)."""
    NOTEBOOK_ROLLBACK = "notebook.rollback"
    """Roll PROD back from a degraded version to the previous one (any admin)."""
    NOTEBOOK_MARK_DEGRADED = "notebook.mark_degraded"
    NOTEBOOK_APPROVE_OWNER = "notebook.approve_owner"
    """The owner team's approval (ADR 0018 K5, ADR 0021 section 6): ``approver`` in it."""
    NOTEBOOK_EVIDENCE_READ = "notebook.evidence_read"
    """The evidence bundle of a version (internal audit)."""
    NOTEBOOK_SOURCE_STOP = "notebook.source_stop"
    """Stop every request of a source at once; resume by another person (K18)."""
    CAPABILITY_READ = "capability.read"
    """The capability pages: data contract, pipeline, Decide and Act; counts and names only."""
    CAPABILITY_CONNECTION_READ = "capability.connection_read"
    """A source's connection: base URL, egress entry and slot names, never a secret."""
    CAPABILITY_EQUIVALENCE_RUN = "capability.equivalence_run"
    """Start an equivalence run of the PROD Gold version (ND11)."""
    CAPABILITY_SWITCH = "capability.switch"
    """Switch a capability's consumers to ``gold`` (a second admin) or back to ``legacy``."""
    SUPPRESSION_READ = "suppression.read"
    """A suppression, its revisions, decisions and matches (capped by clearance)."""
    SUPPRESSION_CREATE = "suppression.create"
    """Request a suppression from its creating ticket; the width is the guardrails'."""
    SUPPRESSION_APPROVE = "suppression.approve"
    """Fill a step: ``analyst_l2`` and ``soc_lead`` only (Q2); four-eyes is
    ``vibesoar_policy.suppressions.may_decide``."""
    SUPPRESSION_RENEW = "suppression.renew"
    SUPPRESSION_END = "suppression.end"
    """End a suppression: its creator, or a SOC lead."""
    SUPPRESSION_REVIEW = "suppression.review"
    """Resume or end a suspended suppression, and suspend all: a SOC lead, never the
    creator."""
    SUPPRESSION_FLAG_MATCH = "suppression.flag_match"
    """Flag a match as relevant, which suspends the suppression for review."""
    SUPPRESSION_EVIDENCE_READ = "suppression.evidence_read"
    """The evidence report of every suppression (internal audit)."""
    BREACH_ASSESS = "breach.assess"
    """Edit the breach assessment (a new revision)."""
    BREACH_DRAFT = "breach.draft"
    """Write an authority notification draft."""
    BREACH_NOTICE = "breach.notice"
    """Write a data-subject notice and record its sending."""
    BREACH_REGISTER_READ = "breach.register_read"
    """Read the breach in the register (a sensitive read)."""
    BREACH_REGISTER_EXPORT = "breach.register_export"
    """Export the breach with the register (JSON lines, CSV)."""
    INSIDER_OPEN = "insider.open"
    """Open a case (``vibesoar_policy.insider.may_open_case``): the owning team through
    ``workByTicketType``, ``hr_case_officer`` (an HR referral) and ``legal_counsel`` (a Legal
    request) through their own rule."""
    INSIDER_REVEAL_REQUEST = "insider.reveal_request"
    """Ask HR and Legal to reveal the subject (the owning team)."""
    INSIDER_COLLECTION_REQUEST = "insider.collection_request"
    """Ask Legal to approve a collection request (the owning team)."""
    INSIDER_EXTENSION_REQUEST = "insider.extension_request"
    """Ask Legal to extend the review date (the owning team)."""
    INSIDER_START_REQUEST = "insider.start_request"
    """Ask Legal to approve the start of a whistleblowing case (the owning team, AN-044)."""
    INSIDER_CASE_READ = "insider.case_read"
    """``hr_case_officer`` and ``legal_counsel``: read a case, pseudonymised, while named on
    it or while a decision of theirs is pending on it (IR3)."""
    INSIDER_REVEAL_DECIDE = "insider.reveal_decide"
    """Decide a reveal step (``hr_case_officer`` the HR step, ``legal_counsel`` the Legal step)."""
    INSIDER_COLLECTION_DECIDE = "insider.collection_decide"
    """Decide a collection request (``legal_counsel``)."""
    INSIDER_EXTENSION_DECIDE = "insider.extension_decide"
    """Decide an extension of the review date (``legal_counsel``)."""
    INSIDER_START_DECIDE = "insider.start_decide"
    """Decide the start of a whistleblowing case (``legal_counsel``, ADR 0029 IR2, AN-044)."""
    LEGAL_HOLD_ORDER = "legal_hold.order"
    """Order a hold over tickets (``legal_counsel``)."""
    LEGAL_HOLD_READ = "legal_hold.read"
    """Read every hold (``legal_counsel``, ``auditor``); the held tickets' readers see the
    banner through their ticket read."""
    LEGAL_HOLD_TASK = "legal_hold.task"
    """Add and confirm the tasks of external holds (``legal_counsel``)."""
    LEGAL_HOLD_RELEASE_REQUEST = "legal_hold.release_request"
    """Ask for a release (``legal_counsel``)."""
    LEGAL_HOLD_RELEASE_DECIDE = "legal_hold.release_decide"
    """Decide a release: the person of the release step, never the requester or the orderer."""


class ResourceKind(StrEnum):
    TICKET = "ticket"
    ACTION_RUN = "action_run"
    ACCESS_SESSION = "access_session"
    AUDIT_LOG = "audit_log"
    PLATFORM = "platform"
    SIGNAL = "signal"
    SOURCE_STATS = "source_stats"
    FLOW = "flow"
    FLOW_VERSION = "flow_version"
    AUTOMATION_RULE = "automation_rule"
    SHIFT_HANDOVER = "shift_handover"
    INVENTORY = "inventory"
    TAG = "tag"
    CANARY = "canary"
    CONNECTOR = "connector"
    CONNECTOR_VERSION = "connector_version"
    LAYERS = "layers"
    LAYER_BACKEND = "layer_backend"
    BRONZE_ITEM = "bronze_item"
    REPROCESS_RUN = "reprocess_run"
    NOTEBOOK = "notebook"
    NOTEBOOK_VERSION = "notebook_version"
    NOTEBOOK_SOURCE = "notebook_source"
    """A source of a capability (``capability.yaml`` ``sources.<id>``): its stop, its
    connection."""
    CAPABILITY = "capability"
    LEGAL_HOLD = "legal_hold"
    """A legal hold (``LH-<n>``, ADR 0029 IR7): ``requester_id`` is who asked for its
    release, ``creator_id`` who ordered it."""


TICKET_BOUND_KINDS = frozenset(
    {ResourceKind.TICKET, ResourceKind.ACTION_RUN, ResourceKind.ACCESS_SESSION, ResourceKind.SIGNAL}
)
"""Resources that inherit the classification and scope of a ticket. A linked signal
carries its ticket's scope and the higher of both classifications
(``vibesoar_policy.signals.signal_resource``)."""


@dataclass(frozen=True)
class ScenarioFacts:
    """One scenario test of the version, as it is at the version's commit."""

    scenario_id: str
    sha256: str


@dataclass(frozen=True)
class ScenarioRunFacts:
    scenario_id: str
    scenario_sha256: str
    commit_sha: str
    environment: ScenarioEnvironment
    status: ScenarioRunStatus
    started_at: datetime


@dataclass(frozen=True)
class ShadowRunFacts:
    run_id: str
    candidate_version: int
    prod_version: int
    status: ShadowRunStatus
    batches: int
    recorded: bool = False
    """Batches from Bronze instead of live polls (LAYERS L8)."""
    started_at: datetime | None = None
    window_from: datetime | None = None
    window_to: datetime | None = None
    """Recorded runs: the Bronze window; it counts only within the 7 days before the
    run started (``content_tests.shadow_check``)."""


@dataclass(frozen=True)
class ContentTestFacts:
    """The content tests of one flow version (LIVE L8), for :func:`promotion_allowed`."""

    version: int
    scenarios: tuple[ScenarioFacts, ...] = ()
    scenario_runs: tuple[ScenarioRunFacts, ...] = ()
    shadow_runs: tuple[ShadowRunFacts, ...] = ()
    prod_version: int | None = None
    """The version PROD runs now; ``None`` for a flow's first promotion (nothing to
    shadow against, so the shadow check is waived)."""
    required_shadow_batches: int = DEFAULT_SHADOW_BATCHES


@dataclass(frozen=True)
class RollbackFacts:
    """What :func:`rollback_allowed` needs about a flow (L10)."""

    prod_version: int | None
    prod_status: FlowVersionStatus | None
    rollback_version: int | None
    """``vibesoar_contracts.flows.previous_prod_version``: the last good version in PROD."""


@dataclass(frozen=True)
class TagFacts:
    """A tag of the catalog, or the one a ``createTag`` would add."""

    id: str
    kind: TagKind
    active: bool = True


@dataclass(frozen=True)
class FlowVersionFacts:
    """What the flow policy needs to know about one version (ADR 0011)."""

    author_id: str
    author_is_platform_admin: bool
    """The commit author maps to a KNOTS user holding ``platform_admin``."""
    status: FlowVersionStatus
    commit_sha: str
    notebook_sha256: str
    test_sha256: str
    test_passed: bool | None = None
    tests_run: int = 0
    tests_failed: int = 0
    coverage_percent: float | None = None
    contributor_ids: frozenset[str] = frozenset()
    """Authors of every commit that changed the flow since the version in PROD (or since
    the flow's first commit), mapped to KNOTS logins; ``?`` for an author who maps to
    nobody. None of them promotes the version (KN-014 review H1)."""
    contributors_are_admins: bool = False
    """Every contributor maps to a KNOTS user holding ``platform_admin``."""
    content_tests: ContentTestFacts | None = None
    """Scenario and shadow runs (LIVE L8). Only :func:`promotion_allowed` reads them."""
    deployed_by: str | None = None
    """Who deployed the version to TEST; never its promoter."""
    clean_test_run: bool = False
    """The version's last TEST pipeline run succeeded without a rejected record
    (KN-014 review M3)."""
    lint: LintFacts | None = None
    """The content lint of the notebook (AN-071); ``None`` refuses the ``lint`` check."""

    @property
    def sufficient_test(self) -> bool:
        """A passing test report at 100 % line coverage (``FlowTestReport.sufficient``)."""
        return (
            self.test_passed is True
            and self.tests_run > 0
            and self.tests_failed == 0
            and self.coverage_percent is not None
            and self.coverage_percent >= REQUIRED_COVERAGE
        )


@dataclass(frozen=True)
class AutomationFacts:
    requires_approval: bool
    max_risk_class: RiskClass | None
    enabled: bool
    enable_requested_by: str | None = None


@dataclass(frozen=True)
class TicketScope:
    """Who works a ticket: its assignment group and assignee (``Scope.WORK``)."""

    assignment_group_id: str | None = None
    assignee_id: str | None = None


class InsiderReadLevel(StrEnum):
    """What a reader sees of an insider case (ADR 0029 IR3), from least to most."""

    NONE = "none"
    """Nothing: the case answers 404 (``platform_admin``, ``employee``, everyone else)."""
    STUB = "stub"
    """The stub: id, type, state, owning team, dates and the fixed title (SOC roles)."""
    CASE = "case"
    """The case, pseudonymised (the owning team with the topic, ``auditor``, a case role
    named on it or with a decision pending)."""
    IDENTITY = "identity"
    """The case and the identity: a named reader of an active reveal."""


@dataclass(frozen=True)
class PendingStep:
    """A decision step waiting on an insider case (a reveal, a collection request, an
    extension): its roles and group. Its holders read the case while it waits (IR3)."""

    roles: frozenset[Role]
    group: str


@dataclass(frozen=True)
class InsiderCaseFacts:
    """What the policy needs to know of an insider case (ADR 0029 IR3). The API sets it
    from the database, never from a request; a case without it is read by nobody but
    ``auditor`` and the owning team."""

    named_ids: frozenset[str] = frozenset()
    """People named on the case: the readers of a reveal request and the people who
    decided one of its steps."""
    pending_steps: tuple[PendingStep, ...] = ()
    """The next step of every open request on the case."""
    revealed_to: frozenset[str] = frozenset()
    """The readers of an active reveal (approved, not expired, the case not closed). The
    database function ``insider_subject_reveal`` checks the same again."""


@dataclass(frozen=True)
class Resource:
    """What is acted on. Ticket-bound kinds carry the attributes of their ticket.

    ``requester_id`` is the requester of the ticket, the action run or the platform change.
    ``creator_id`` is who filed it; ``None`` means KNOTS itself (for example a detection).
    Neither may approve it. The ticket API must set ``requester_id`` to the caller unless
    a delegation was approved, because a request body naming a colleague is otherwise a
    way around four-eyes.
    ``data_owner_id`` is the business owner who decides about the data (NFR-04).
    ``destructive`` marks actions that change the target (NFR-16).
    ``provenance_links`` (request tickets only): the tickets that reference an entity
    (a firewall rule, group, share) whose provenance names this ticket as its request.
    An analyst who works one of them may read this request ticket if it is ``internal``,
    so the trail "incident -> rule #88 -> FW-REQ-31402" can be followed (bug 3).
    """

    kind: ResourceKind
    id: str = ""
    ticket_id: str | None = None
    ticket_type: TicketType | None = None
    state: str | None = None
    classification: Classification = Classification.INTERNAL
    assignment_group_id: str | None = None
    assignee_id: str | None = None
    requester_id: str | None = None
    creator_id: str | None = None
    data_owner_id: str | None = None
    risk_class: RiskClass | None = None
    destructive: bool = False
    target_count: int = 0
    blast_radius_limit: int | None = None
    provenance_links: tuple[TicketScope, ...] = ()
    requested_for_id: str | None = None
    """The person a portal request is for (``tickets.requested_for_id``). Named on it,
    and never an approver of it."""
    watcher_ids: frozenset[str] = frozenset()
    approver_ids: frozenset[str] = frozenset()
    """People who decided an approval step of the ticket or have one assigned."""
    mentioned_ids: frozenset[str] = frozenset()
    """People mentioned in its activity (``notifications`` of kind ``mention``)."""
    step_assignees: tuple[str, ...] = ()
    """For routed requests: the person each approval step is assigned to, in order
    (``approvals.assigned_to``), for example the line manager, then the service owner."""
    flow_version: FlowVersionFacts | None = None
    automation: AutomationFacts | None = None
    rollback: RollbackFacts | None = None
    tag: TagFacts | None = None
    breach_children: tuple[TicketScope, ...] = ()
    """The ``data_breach`` children of this ticket (their team and assignee): who works one
    reads this parent incident with scope ``breach_parent`` (ADR 0028 PD7). Set by the API
    from the database, never from a request."""
    insider: InsiderCaseFacts | None = None
    """The facts of an ``insider_case`` (ADR 0029 IR3). Set by the API from the database."""
    canary_item: bool = False
    """A canary work item as KNOTS made it (``vibesoar_policy.testing.is_canary_item``:
    ``testing``, ``knots-canary``, every linked signal registered by a canary run). The
    API sets it from the database, never from a request; ``soc_lead`` and ``auditor``
    read it, and nobody does anything else with it (``Reason.TEST_ITEM_READ_ONLY``).
    Derived resources (a linked signal, an action run) keep it."""


@dataclass(frozen=True)
class ApprovalRecord:
    """A decision already taken on the same subject."""

    step: int
    approver_id: str
    approved: bool


@dataclass(frozen=True)
class Context:
    approvals: tuple[ApprovalRecord, ...] = field(default_factory=tuple)
    new_classification: Classification | None = None
    """For ``TICKET_RECLASSIFY``: the classification the ticket would get."""
    confirmed_commit_sha: str | None = None
    confirmed_notebook_sha256: str | None = None
    confirmed_test_sha256: str | None = None
    """For ``FLOW_PROMOTE``: the hashes the promoter reviewed (``FlowPromote``)."""
    reviewed_shadow_run_ids: frozenset[str] | None = None
    """For :func:`promotion_allowed`: the shadow runs the promoter saw
    (``FlowPromote.reviewedShadowRunIds``). ``None`` previews the gate (every completed
    run counts), as ``getFlowPromotionGate`` shows it before the promoter confirms."""
    confirmed_from_version: int | None = None
    confirmed_to_version: int | None = None
    """For ``FLOW_ROLLBACK``: the versions the admin confirmed (``FlowRollback``)."""


class Reason(StrEnum):
    """Why the engine decided as it did, in groups after the base reasons: LIVE (LV-001);
    GAPS (GP-006); ANALYST (AN-010, ADR 0028 PD7; AN-020, ADR 0029; AN-071)."""

    ALLOWED = "allowed"
    ALLOWED_BY_GRANT = "allowed_by_grant"
    ALLOWED_MASKED = "allowed_masked"
    """A ``cid`` ticket read without clearance: CID stays masked (only reveal unmasks)."""
    NO_RULE = "no_rule"
    """Deny by default: no rule allows this role to do this action."""
    WRONG_RESOURCE = "wrong_resource"
    OUT_OF_SCOPE = "out_of_scope"
    CLASSIFICATION = "classification"
    RISK_TOO_HIGH = "risk_too_high"
    SELF_APPROVAL = "self_approval"
    NOT_APPROVABLE = "not_approvable"
    NOT_WAITING = "not_waiting_for_approval"
    ALREADY_DECIDED = "already_decided"
    SAME_APPROVER_TWICE = "same_approver_twice"
    NOT_ELIGIBLE_APPROVER = "not_eligible_approver"
    NOT_APPROVED = "not_approved"
    """A pending change or downgrade lacks the approvals it needs."""
    MISSING_CLASSIFICATION = "missing_classification"
    NOT_A_PORTAL_TYPE = "not_a_portal_type"
    OWN_COMMIT = "own_commit"
    """Nobody promotes their own commit, or a version with a commit of theirs since the
    version in PROD, to PROD."""
    OWN_DEPLOYMENT = "own_deployment"
    """Who deployed a version to TEST does not also promote it."""
    TEST_RUN_MISSING = "test_run_missing"
    """The version's last TEST pipeline run did not succeed cleanly (or there is none)."""
    AUTHOR_NOT_ADMIN = "author_not_admin"
    TEST_INSUFFICIENT = "test_insufficient"
    """No passing test report at 100 % coverage."""
    NOT_IN_TEST = "not_in_test"
    NOT_DEPLOYABLE = "not_deployable"
    HASH_MISMATCH = "hash_mismatch"
    """The promoter confirmed other hashes than the version has."""
    ENABLE_REQUESTED = "enable_requested"
    """Allowed, but only as the first of two people: the request is recorded, the rule
    stays off until someone else enables it."""
    SECOND_PERSON_REQUIRED = "second_person_required"
    ALREADY_ENABLED = "already_enabled"
    OWN_HANDOVER = "own_handover"
    SCENARIOS_MISSING = "scenarios_missing"
    """The version has no scenario, or one has no finished run on TEST for its commit."""
    SCENARIOS_FAILED = "scenarios_failed"
    """The last TEST run of a scenario for the commit failed or errored."""
    SHADOW_INSUFFICIENT = "shadow_insufficient"
    """Fewer completed shadow batches against the PROD version than required."""
    SHADOW_NOT_REVIEWED = "shadow_not_reviewed"
    """Enough shadow batches ran, but the promoter did not confirm having seen them."""
    NOT_DEGRADED = "not_degraded"
    """A rollback needs a degraded version in PROD; otherwise promote with four-eyes."""
    NO_PREVIOUS_VERSION = "no_previous_version"
    VERSION_MISMATCH = "version_mismatch"
    """The rollback names other versions than PROD runs and returns to (stale view)."""
    SYSTEM_TAG = "system_tag"
    """Nobody adds, removes or changes a system tag (``testing``, ``migrated-history``)."""
    TAG_UNKNOWN = "tag_unknown"
    TAG_INACTIVE = "tag_inactive"
    ALLOWED_TEST_ITEM = "allowed_test_item"
    """A canary item read by a role that watches canaries (decision G3), read only."""
    TEST_ITEM_READ_ONLY = "test_item_read_only"
    """A canary item is read only for everyone: no comment, update, transition, tag,
    watch, action or decision through the API. KNOTS' own canary runner closes it."""
    APPROVER_GROUP_BOUND = "approver_group_bound"
    """A member of a bound group (``groupBoundApprovers``) decides only the ``group`` steps
    that name their own group: no action-run, blast-radius, access-session, request,
    routed or reclassification step, whatever other team or role they hold."""
    INSIDER_STEPS_MISSING = "insider_steps_missing"
    """The active ``rbac`` version has no steps for this insider decision (a reveal, a
    collection request, an extension) or for a legal hold's release: refused (fail
    closed)."""
    NAMED_READER = "named_reader"
    """A reader named in a reveal request never decides one of its steps (IR5)."""
    TRIGGER_NOT_BY_PERSON = "trigger_not_by_person"
    """No automation, playbook, decision flow, detection rule or schedule opens an insider
    case (IRG2)."""
    CASE_CLOSED = "case_closed"
    """Nothing is requested or decided on a closed insider case: a reveal never outlives it."""
    BREACH_STEPS_MISMATCH = "breach_steps_mismatch"
    """The active ``rbac`` version has no steps for the breach's controller, or they name
    another group than the controller's DPO team in ``privacy``: every breach decision is
    refused (fail closed)."""
    LINT_BLOCKING = "lint_blocking"
    """A blocking lint finding of the content has no approved, unexpired waiver."""
    LINT_UNAVAILABLE = "lint_unavailable"
    """The content could not be read for the lint: the promotion is refused."""
    LINT_CONFIG_UNAVAILABLE = "lint_config_unavailable"
    """The bank's own lint rules (AN-074) cannot load: every promotion is refused."""
    OWN_WAIVER_REQUEST = "own_waiver_request"
    """The promoter requested a waiver the promotion would pass on (NFR-05)."""


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: Reason
    step: int | None = None
    """For decisions: the approval step the subject would fill."""

    def __bool__(self) -> bool:
        return self.allowed


_ALLOWED: dict[Reason, Decision] = {r: Decision(allowed=True, reason=r) for r in Reason}
_DENIED: dict[Reason, Decision] = {r: Decision(allowed=False, reason=r) for r in Reason}
"""One frozen ``Decision`` per reason, shared: a decision is a value, and the guardrail
sweep asks for about a million of them per load (AN-010)."""


def allow(reason: Reason = Reason.ALLOWED, step: int | None = None) -> Decision:
    if step is None:
        return _ALLOWED[reason]
    return Decision(allowed=True, reason=reason, step=step)


def deny(reason: Reason) -> Decision:
    return _DENIED[reason]
