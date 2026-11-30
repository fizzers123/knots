"""The rules of the Bronze store, reprocessing and the layer backends (ADR 0019, LY-001).

Pure functions over plain values, like :func:`vibesoar_policy.content_tests.promotion_allowed`:
no database, no clock unless passed in. The roles come from ``active_policy().rules`` (the
``layers.*``, ``bronze.raw_read`` and ``flow.reprocess_*`` rows); every function here asks
:func:`vibesoar_policy.engine.can` first, so nothing here is ever wider than the table.

- :func:`raw_read_allowed`: the raw view (LAYERS L7, LG6): ``incident_responder`` and
  ``analyst_l2`` only, never ``platform_admin`` or ``auditor`` (whatever else they hold),
  only for an item linked to a work item the caller reads in the full view, with clearance
  for the higher of the item's and the work item's classification. Need-to-know fields stay
  masked (``need_to_know.redact_attributes``, ``masking``); the API answers 404 for
  ``not_linked`` and ``classification`` (no oracle) and audits every view
  (``bronze.raw_viewed``).
- :func:`reprocess_request_allowed` and :func:`reprocess_allowed` (L9, LG10): a
  ``platform_admin`` requests, within retention, with a justification, once the PROD
  version is newer than every version that rejected the items; a ``soc_lead`` who is not
  the requester approves or rejects, while PROD still runs the requested version.
- :func:`backend_owner_approval_allowed`, :func:`backend_activation_allowed` and
  :func:`deactivate_allowed` (L14, LG11): activation fails closed. It needs a passing,
  signed deployment report for exactly the adapter version and configuration hash, the
  owner group's approval of that report by someone who is neither the requester nor the
  activating admin, a second ``platform_admin``, a justification and the confirmed
  outsourcing assessment. An owner approval is good for one activation only
  (``owner_approval_used``, LY-040): after a deactivation the owner approves again.
  ``builtin`` is never switched; deactivation is immediate.

A justification (BD-001) is plain text, trimmed, 20 to 2000 characters, without control
characters (``vibesoar_contracts.config.justification_valid``); no work item is read, the
bank's change management is outside KNOTS.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from vibesoar_contracts.config import justification_valid
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.layers import (
    AUDIT_BACKEND_ACTIVATED,
    AUDIT_BACKEND_DEACTIVATED,
    AUDIT_BACKEND_OWNER_APPROVED,
    AUDIT_BRONZE_RAW_VIEWED,
    AUDIT_CONFORMANCE_UPLOADED,
    AUDIT_REPROCESS_APPROVED,
    AUDIT_REPROCESS_REJECTED,
    AUDIT_REPROCESS_REQUESTED,
    BUILTIN_BACKEND,
    DEFAULT_EXTERNAL_CAP,
    MAX_RETENTION_DAYS,
    MIN_RETENTION_DAYS,
    ConformanceEnvironment,
    LayersRefusal,
    ReprocessStatus,
)
from vibesoar_policy.classification import cleared_for, rank
from vibesoar_policy.engine import can
from vibesoar_policy.model import Action, Reason, Resource, ResourceKind, Subject

A = Action
R = LayersRefusal

LAYER_ACTIONS = frozenset(
    {
        A.LAYERS_READ,
        A.BRONZE_RAW_READ,
        A.FLOW_REPROCESS_REQUEST,
        A.FLOW_REPROCESS_APPROVE,
        A.LAYERS_CONFORMANCE_UPLOAD,
        A.LAYERS_BACKEND_ACTIVATE,
        A.LAYERS_BACKEND_DEACTIVATE,
        A.LAYERS_BACKEND_APPROVE_OWNER,
    }
)
"""Every action of ADR 0019 section 10."""

RAW_EXCLUDED_ROLES = frozenset({Role.PLATFORM_ADMIN, Role.AUDITOR})
"""Roles that never read a raw item, even when held next to a raw-reading role (LG6)."""

LAYER_ROUTE_ACTIONS: dict[str, Action] = {
    "getLayers": A.LAYERS_READ,
    "getBronzeStats": A.LAYERS_READ,
    "listLayerBackends": A.LAYERS_READ,
    "getLayerBackend": A.LAYERS_READ,
    "uploadConformanceReport": A.LAYERS_CONFORMANCE_UPLOAD,
    "approveLayerBackendOwner": A.LAYERS_BACKEND_APPROVE_OWNER,
    "activateLayerBackend": A.LAYERS_BACKEND_ACTIVATE,
    "deactivateLayerBackend": A.LAYERS_BACKEND_DEACTIVATE,
    "getSignalRaw": A.BRONZE_RAW_READ,
    "requestFlowReprocess": A.FLOW_REPROCESS_REQUEST,
    "approveReprocessRun": A.FLOW_REPROCESS_APPROVE,
    "rejectReprocessRun": A.FLOW_REPROCESS_APPROVE,
}
"""The policy action each layer route checks. ``getTicketLineage`` checks ``ticket.read``
on its work item; ``listFlowReprocessRuns`` checks ``layers.read``."""

AUDITED: dict[str, str] = {
    "uploadConformanceReport": AUDIT_CONFORMANCE_UPLOADED,
    "approveLayerBackendOwner": AUDIT_BACKEND_OWNER_APPROVED,
    "activateLayerBackend": AUDIT_BACKEND_ACTIVATED,
    "deactivateLayerBackend": AUDIT_BACKEND_DEACTIVATED,
    "getSignalRaw": AUDIT_BRONZE_RAW_VIEWED,
    "requestFlowReprocess": AUDIT_REPROCESS_REQUESTED,
    "approveReprocessRun": AUDIT_REPROCESS_APPROVED,
    "rejectReprocessRun": AUDIT_REPROCESS_REJECTED,
}
"""The audit event of every mutating layer route, and of the raw view (a sensitive read)."""


@dataclass(frozen=True)
class LayersDecision:
    refusal: LayersRefusal | None = None

    @property
    def allowed(self) -> bool:
        return self.refusal is None

    def __bool__(self) -> bool:
        return self.allowed


ALLOWED = LayersDecision()


def _role(subject: Subject, action: Action, kind: ResourceKind) -> LayersDecision | None:
    if not can(subject, action, Resource(kind=kind)):
        return LayersDecision(R.NO_RULE)
    return None


@dataclass(frozen=True)
class BronzeItemFacts:
    """One Bronze item as the raw view needs it. The API reads these from the database
    (the row's classification, and the work item of its signal), never from a request."""

    classification: Classification
    """The source's ceiling (L6)."""
    ticket: Resource | None = None
    """The work item the item's signal is linked to, as a ``TICKET`` resource with its
    scope, classification and ``canary_item``; ``None`` for an unlinked item."""


def _higher(a: Classification, b: Classification) -> Classification:
    return a if rank(a) >= rank(b) else b


def raw_read_allowed(subject: Subject, item: BronzeItemFacts) -> LayersDecision:
    """``getSignalRaw`` (LAYERS L7). ``not_linked`` and ``classification`` answer 404.

    A masked read of the work item (``cid`` without clearance) is not a full read, so it
    links nothing."""
    if subject.roles & RAW_EXCLUDED_ROLES:
        return LayersDecision(R.ROLE_EXCLUDED)
    denied = _role(subject, A.BRONZE_RAW_READ, ResourceKind.BRONZE_ITEM)
    if denied is not None:
        return denied
    ticket = item.ticket
    if ticket is None or ticket.kind is not ResourceKind.TICKET:
        return LayersDecision(R.NOT_LINKED)
    read = can(subject, A.TICKET_READ, ticket)
    if not read or read.reason is Reason.ALLOWED_MASKED:
        return LayersDecision(R.NOT_LINKED)
    if not cleared_for(subject, _higher(item.classification, ticket.classification)):
        return LayersDecision(R.CLASSIFICATION)
    return ALLOWED


@dataclass(frozen=True)
class ReprocessFacts:
    """What the reprocess rules need about the flow and the request."""

    prod_version: int | None
    """The version PROD runs now (``in_prod`` or ``degraded``)."""
    rejecting_versions: frozenset[int]
    """The flow versions that rejected Bronze items in the window."""
    window_from: datetime
    window_to: datetime
    now: datetime
    retention_days: int
    """The configured retention of unlinked items (1 to 90)."""
    justification: str | None = None
    """The request's justification (``reprocess_runs.justification``)."""
    requested_by: str | None = None
    requested_version: int | None = None
    """The PROD version the request named (``reprocess_runs.flow_version``)."""
    status: ReprocessStatus | None = None


def _within_retention(facts: ReprocessFacts) -> bool:
    days = min(max(facts.retention_days, MIN_RETENTION_DAYS), MAX_RETENTION_DAYS)
    return (
        facts.window_from < facts.window_to <= facts.now
        and facts.window_from >= facts.now - timedelta(days=days)
    )


def _justification(text: str | None) -> LayersDecision | None:
    return None if justification_valid(text) else LayersDecision(R.JUSTIFICATION_MISSING)


def reprocess_request_allowed(
    subject: Subject, facts: ReprocessFacts, *, named_version: int
) -> LayersDecision:
    """``requestFlowReprocess``: a ``platform_admin``, after the fix is in PROD (its version
    is the one named and newer than every version that rejected items in the window), for a
    window within retention, with a justification."""
    denied = _role(subject, A.FLOW_REPROCESS_REQUEST, ResourceKind.FLOW)
    if denied is not None:
        return denied
    if facts.prod_version is None or facts.prod_version != named_version:
        return LayersDecision(R.PROD_CHANGED)
    if not facts.rejecting_versions or facts.prod_version <= max(facts.rejecting_versions):
        return LayersDecision(R.PROD_NOT_NEWER)
    if not _within_retention(facts):
        return LayersDecision(R.WINDOW_OUTSIDE_RETENTION)
    refused = _justification(facts.justification)
    if refused is not None:
        return refused
    return ALLOWED


def reprocess_allowed(
    requester: str, approver: Subject, facts: ReprocessFacts, *, named_version: int
) -> LayersDecision:
    """``approveReprocessRun`` and ``rejectReprocessRun``: a ``soc_lead`` who is not the
    requester, on a request still ``requested``, while PROD runs the version the request
    named (and the approver named again). Approving also needs the window still within
    retention and the request's justification."""
    denied = _role(approver, A.FLOW_REPROCESS_APPROVE, ResourceKind.REPROCESS_RUN)
    if denied is not None:
        return denied
    if approver.user_id == requester or approver.user_id == facts.requested_by:
        return LayersDecision(R.OWN_REQUEST)
    if facts.status is not ReprocessStatus.REQUESTED:
        return LayersDecision(R.NOT_REQUESTED)
    if (
        facts.prod_version is None
        or facts.prod_version != facts.requested_version
        or named_version != facts.requested_version
    ):
        return LayersDecision(R.PROD_CHANGED)
    if not _within_retention(facts):
        return LayersDecision(R.WINDOW_OUTSIDE_RETENTION)
    refused = _justification(facts.justification)
    if refused is not None:
        return refused
    return ALLOWED


@dataclass(frozen=True)
class ConformanceReportFacts:
    report_id: str
    backend_id: str
    adapter_version: str
    configuration_sha256: str
    environment: ConformanceEnvironment
    passed: bool
    signature_verified: bool
    uploaded_by: str


@dataclass(frozen=True)
class OwnerApprovalFacts:
    approval_id: str
    approver_id: str
    report_id: str
    configuration_sha256: str
    approved: bool = True
    decided_at: datetime | None = None
    used: bool = False
    """An earlier ``activate`` row of ``layer_backends`` names this approval."""


@dataclass(frozen=True)
class BackendFacts:
    """One external backend's activation as requested, with its evidence."""

    backend_id: str
    adapter_version: str
    configuration_sha256: str
    instance_id: str
    owner_group: str
    """The owner group (``VIBESOAR_CONFIG_OWNER_GROUP``, ``ciso-office`` in the demo)."""
    report: ConformanceReportFacts | None = None
    owner_approval: OwnerApprovalFacts | None = None
    justification: str | None = None
    """The justification of the step: the owner approval's or the activation's."""
    outsourcing_assessment: bool = False
    """The bank's outsourcing assessment (FINMA Circular 2018/3, DORA Art. 28 to 30) is
    confirmed for this activation (LAYERS L14); it lives in the bank's change management,
    named in the justification. Needed for a backend activation only."""
    classification_cap: Classification = DEFAULT_EXTERNAL_CAP
    active_backend_id: str | None = None
    """The external backend active now, if any (at most one)."""
    last_deactivated_at: datetime | None = None
    """When this backend was last deactivated, if ever."""


def _report(facts: BackendFacts) -> LayersDecision | None:
    report = facts.report
    if report is None:
        return LayersDecision(R.REPORT_MISSING)
    if (report.backend_id, report.adapter_version, report.configuration_sha256) != (
        facts.backend_id,
        facts.adapter_version,
        facts.configuration_sha256,
    ):
        return LayersDecision(R.REPORT_MISMATCH)
    if not report.passed:
        return LayersDecision(R.REPORT_FAILED)
    if report.environment is not ConformanceEnvironment.DEPLOYMENT or not report.signature_verified:
        return LayersDecision(R.REPORT_UNSIGNED)
    return None


def _first(*checks: LayersDecision | None) -> LayersDecision | None:
    """The first refusal. A refused ``LayersDecision`` is falsy, so never chain with ``or``."""
    return next((c for c in checks if c is not None), None)


def _backend(facts: BackendFacts) -> LayersDecision | None:
    if facts.backend_id == BUILTIN_BACKEND:
        return LayersDecision(R.BUILTIN_BACKEND)
    if rank(facts.classification_cap) > rank(DEFAULT_EXTERNAL_CAP):
        return LayersDecision(R.CAP_TOO_HIGH)
    return None


def backend_owner_approval_allowed(subject: Subject, facts: BackendFacts) -> LayersDecision:
    """``approveLayerBackendOwner``: an ``approver`` of the owner group who did not upload
    the report, for a passing, signed report of exactly this version and hash."""
    denied = _role(subject, A.LAYERS_BACKEND_APPROVE_OWNER, ResourceKind.LAYER_BACKEND)
    if denied is not None:
        return denied
    refused = _first(_backend(facts), _report(facts))
    if refused is not None:
        return refused
    if facts.owner_group not in subject.group_ids:
        return LayersDecision(R.OWNER_NOT_IN_TEAM)
    if facts.report is not None and subject.user_id == facts.report.uploaded_by:
        return LayersDecision(R.OWNER_CONFLICT)
    refused = _justification(facts.justification)
    return ALLOWED if refused is None else refused


def backend_activation_allowed(subject: Subject, facts: BackendFacts) -> LayersDecision:
    """``activateLayerBackend`` (LG11): fails closed on any missing piece of evidence.
    A missing report is refused by ``_report`` already; the second check stays for the
    type checker."""
    denied = _role(subject, A.LAYERS_BACKEND_ACTIVATE, ResourceKind.LAYER_BACKEND)
    if denied is not None:
        return denied
    refused = _first(_backend(facts), _report(facts))
    if refused is not None:
        return refused
    report = facts.report
    if report is None:
        return LayersDecision(R.REPORT_MISSING)
    if subject.user_id == report.uploaded_by:
        return LayersDecision(R.OWN_REQUEST)
    approval = facts.owner_approval
    if (
        approval is None
        or not approval.approved
        or approval.report_id != report.report_id
        or approval.configuration_sha256 != facts.configuration_sha256
    ):
        return LayersDecision(R.OWNER_APPROVAL_MISSING)
    if approval.approver_id in (subject.user_id, report.uploaded_by):
        return LayersDecision(R.OWNER_CONFLICT)
    refused = _justification(facts.justification)
    if refused is not None:
        return refused
    if not facts.outsourcing_assessment:
        return LayersDecision(R.OUTSOURCING_ASSESSMENT_MISSING)
    if facts.active_backend_id == facts.backend_id:
        return LayersDecision(R.ALREADY_ACTIVE)
    if facts.active_backend_id is not None:
        return LayersDecision(R.ANOTHER_BACKEND_ACTIVE)
    if _approval_used(approval, facts.last_deactivated_at):
        return LayersDecision(R.OWNER_APPROVAL_USED)
    return ALLOWED


def _approval_used(approval: OwnerApprovalFacts, last_deactivated_at: datetime | None) -> bool:
    """An owner approval is good for one activation only (LY-040): one an earlier activation
    named, or one decided before (or at) the backend's last deactivation, is used. Without a
    decision time it fails closed once the backend was ever deactivated."""
    if approval.used:
        return True
    if last_deactivated_at is None:
        return False
    return approval.decided_at is None or approval.decided_at <= last_deactivated_at


def deactivate_allowed(
    subject: Subject, backend_id: str, active_backend_id: str | None
) -> LayersDecision:
    """``deactivateLayerBackend``: any ``platform_admin``, at once, without a second person.
    ``builtin`` is never switched off."""
    denied = _role(subject, A.LAYERS_BACKEND_DEACTIVATE, ResourceKind.LAYER_BACKEND)
    if denied is not None:
        return denied
    if backend_id == BUILTIN_BACKEND:
        return LayersDecision(R.BUILTIN_BACKEND)
    if active_backend_id != backend_id:
        return LayersDecision(R.NOT_ACTIVE)
    return ALLOWED
