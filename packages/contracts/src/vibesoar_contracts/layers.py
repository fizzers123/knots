"""Bronze, Silver and Gold, the Bronze store and the layer backends (ADR 0019, LY-001).

- **Layers** are derived from a flow's stage (``vibesoar_contracts.flows.STAGE_LAYERS``) or a
  store's role, never authored (LAYERS L1).
- **Bronze** keeps every item the intake committed, as the connector produced it, for a
  short time (``bronze_events``; 14 days by default, LAYERS L4): the outcome of the Silver
  step, the versions that produced and read it, the payload's SHA-256, sealed per source
  and hour in the audit chain (L16). Its classification is the source's ceiling (L6).
- **Who sees what.** Counts per source and day for ``platform_admin``, ``soc_lead`` and
  ``auditor`` (:class:`LayerStatus`, :class:`BronzeStats`). The **lineage** of a work item
  for its readers (:class:`Lineage`): ids, versions, hashes and states, never a value the
  reader could not already see on the work item. The **raw view** (:class:`BronzeRawItem`)
  only for ``incident_responder`` and ``analyst_l2`` on linked items of work items they
  read, masked by need-to-know, every view audited (L7).
- **Reprocessing** (:class:`ReprocessRequest`, :class:`ReprocessRun`, L9): items the PROD
  version rejected, sent again through the intake with the current PROD version, after
  four-eyes (a ``platform_admin`` requests, a ``soc_lead`` who is not the requester
  approves).
- **Layer backends** (:class:`LayerBackend`, L10 to L14): ``builtin`` always; at most one
  external backend that keeps a **copy** (storage only), activated with a passing
  conformance report for its exact adapter version and configuration hash, a second
  platform admin and owner approval (LG11). Deactivation is immediate.

Reports, answers and audit records carry ids, counts, hashes, source ids, versions, reason
codes and field names, never a payload, a title or an entity key (LG13).
"""

from datetime import date, timedelta
from enum import StrEnum
from typing import Annotated, Final, NamedTuple

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.config import Justification
from vibesoar_contracts.content_tests import RecordedWindow
from vibesoar_contracts.context import MAX_BRONZE_REFS
from vibesoar_contracts.decisions import DecisionStatus, FallbackReason, InputRef
from vibesoar_contracts.enums import (
    Classification,
    ContextSectionKind,
    ContextStatus,
)
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.ids import (
    ConnectorId,
    Sha256Hex,
    Slug,
    TicketId,
    UserId,
    Uuid,
)
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked

BUILTIN_BACKEND: Final = "builtin"
"""The built-in backend: the local Bronze store in PostgreSQL. Always active."""
DEFAULT_RETENTION_DAYS: Final = 14
MIN_RETENTION_DAYS: Final = 1
MAX_RETENTION_DAYS: Final = 90
"""Unlinked Bronze items (``VIBESOAR_BRONZE_RETENTION_DAYS``, LAYERS L4, LG7); 90 days is
the intake's own ``too_old`` limit."""
TESTING_RETENTION_DAYS: Final = 2
"""Canary (``testing``) items: they prove the path, not history."""
SEAL_RETENTION_YEARS: Final = 10
DEFAULT_MAX_BYTES_PER_SOURCE_DAY: Final = 2 * 1024**3
"""The byte budget per source and UTC day; beyond it metadata and hash only (L4)."""
MAX_ITEM_BYTES: Final = 64 * 1024
"""The intake's per-item cap, so the largest payload a Bronze row holds."""
MAX_STATS_DAYS: Final = 92
"""``getBronzeStats`` covers at most this many days (the longest retention plus margin)."""
MAX_LINEAGE_ITEMS: Final = 500
MAX_INPUT_REFS: Final = 64
DEFAULT_EXTERNAL_CAP: Final = Classification.CONFIDENTIAL
"""The classification cap of an external backend (LAYERS L12, LG8): CID never leaves."""
MASKED: Final = "[masked]"
"""What the raw view shows instead of a masked value (need-to-know, NFR-07)."""

BackendId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{1,63}$")]
"""A layer backend: ``builtin`` or an adapter id such as ``databricks``."""
AdapterVersion = Annotated[
    str, StringConstraints(max_length=64, pattern=r"^[0-9]+\.[0-9]+\.[0-9]+([.+-][0-9A-Za-z.-]+)?$")
]
"""The adapter's release version, for example ``1.0.0``."""
ReasonCode = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,39}$")]
"""A reason code of the intake (``schema``, ``too_old``, ``normaliser_error``, ...)."""
RequestName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-zA-Z0-9_.-]{0,63}$")]
"""The connector definition's request that fetched an item (ADR 0018)."""
FieldPath = Annotated[
    str,
    StringConstraints(max_length=200, pattern=r"^[A-Za-z0-9_@-]{1,64}(\.[A-Za-z0-9_@-]{1,64})*$"),
]
"""A dotted path into a payload, for example ``user.mail``: names only, never values."""

TRANSPORT_REJECTS: Final = frozenset({"transport_schema", "too_deep", "oversize"})
"""Items rejected at the transport boundary: never valid ``ConnectorEvent``s, never in
Bronze (LAYERS L5)."""

AUDIT_BRONZE_SEALED: Final = "bronze.sealed"
AUDIT_BRONZE_PURGED: Final = "bronze.purged"
AUDIT_BRONZE_EVIDENCE_HELD: Final = "bronze.evidence_held"
AUDIT_BRONZE_BUDGET_EXCEEDED: Final = "bronze.budget_exceeded"
AUDIT_BRONZE_RAW_VIEWED: Final = "bronze.raw_viewed"
AUDIT_BRONZE_INTEGRITY_FAILED: Final = "bronze.integrity_failed"
AUDIT_REPLAY_STARTED: Final = "flow.replay_started"
AUDIT_REPLAY_FINISHED: Final = "flow.replay_finished"
AUDIT_REPROCESS_REQUESTED: Final = "flow.reprocess_requested"
AUDIT_REPROCESS_APPROVED: Final = "flow.reprocess_approved"
AUDIT_REPROCESS_REJECTED: Final = "flow.reprocess_rejected"
AUDIT_REPROCESS_FINISHED: Final = "flow.reprocess_finished"
AUDIT_CONFORMANCE_UPLOADED: Final = "layers.conformance_uploaded"
AUDIT_BACKEND_OWNER_APPROVED: Final = "layers.backend_owner_approved"
AUDIT_BACKEND_ACTIVATED: Final = "layers.backend_activated"
AUDIT_BACKEND_DEACTIVATED: Final = "layers.backend_deactivated"
AUDIT_GAP_RECORDED: Final = "layers.gap_recorded"
AUDIT_RECONCILIATION_MISMATCH: Final = "layers.reconciliation_mismatch"
AUDIT_DECOMMISSIONED: Final = "layers.decommissioned"
AUDIT_EVENTS: Final = frozenset(
    {
        AUDIT_BRONZE_SEALED,
        AUDIT_BRONZE_PURGED,
        AUDIT_BRONZE_EVIDENCE_HELD,
        AUDIT_BRONZE_BUDGET_EXCEEDED,
        AUDIT_BRONZE_RAW_VIEWED,
        AUDIT_BRONZE_INTEGRITY_FAILED,
        AUDIT_REPLAY_STARTED,
        AUDIT_REPLAY_FINISHED,
        AUDIT_REPROCESS_REQUESTED,
        AUDIT_REPROCESS_APPROVED,
        AUDIT_REPROCESS_REJECTED,
        AUDIT_REPROCESS_FINISHED,
        AUDIT_CONFORMANCE_UPLOADED,
        AUDIT_BACKEND_OWNER_APPROVED,
        AUDIT_BACKEND_ACTIVATED,
        AUDIT_BACKEND_DEACTIVATED,
        AUDIT_GAP_RECORDED,
        AUDIT_RECONCILIATION_MISMATCH,
        AUDIT_DECOMMISSIONED,
    }
)
"""Every audit event type (``outbox.event_type``) of the layers (ADR 0019 section 10)."""


class BronzeOutcome(StrEnum):
    """What the Silver step made of a Bronze item (ADR 0019 section 3.1)."""

    EMITTED = "emitted"
    IGNORED = "ignored"
    """Not a signal (for example a machine action in the same feed)."""
    REJECTED = "rejected"
    """The flow or the intake's checks rejected it; ``reason`` says why."""
    DUPLICATE = "duplicate"
    """The source sent it again; the signal was stored once."""


class BronzeStep(StrEnum):
    """Who decided the outcome."""

    FLOW = "flow"
    """The PROD version of the source's Silver flow (``flowId``, ``flowVersion``)."""
    BUILTIN = "builtin"
    """The Python normaliser (fallback) or the intake's own checks."""
    BUILTIN_DETECTION = "builtin:detection"
    """The Bronze tap of VS-020 detection and KNOTS Simple Detection (LAYERS L17)."""
    INTAKE = "intake"
    """Sealed by the broker on a tick of an intake notebook (ND3): no outcome yet; the
    intake writes it later into ``bronze_outcomes``."""
    REQUEST = "request"
    """Sealed by the broker for a requests notebook's answer (ND8): no outcome."""
    SHADOW = "shadow"
    """Sealed by the broker for a read or request shadow of a candidate version: no outcome."""


BROKER_STEPS: Final = frozenset({BronzeStep.INTAKE, BronzeStep.REQUEST, BronzeStep.SHADOW})
"""Steps of the rows the broker seals (ND3): they never carry an outcome themselves."""


class PayloadDropped(StrEnum):
    BUDGET = "budget"
    """The source's byte budget of the UTC day was spent: metadata and hash only (L4)."""


class BronzeState(StrEnum):
    """The Bronze state of a signal or alert in its lineage (ADR 0019 section 4)."""

    RECORDED = "recorded"
    """In ``bronze_events``; its hour is not sealed yet."""
    SEALED = "sealed"
    """In ``bronze_events``, and its hour is sealed (L16)."""
    RETAINED = "retained"
    """Kept as evidence with its work item (``bronze_evidence``)."""
    EXPIRED_BEFORE_LINK = "expired_before_link"
    """Purged before the signal was linked to the work item."""
    NOT_RECORDED = "not_recorded"
    """From before Bronze (seeded or backfilled history), or a source Bronze skips."""
    AWAITING_OUTCOME = "awaiting_outcome"
    """Sealed by the broker (ND3, "seal" in the sense of ND4), with no outcome yet. The
    issue NB-001 calls this state ``sealed``; that value already means "its hour is sealed"
    (ADR 0019's hourly seal), so the new state has its own name."""


class LayerBackendCapability(StrEnum):
    """What a backend can do in v1: storage only (LAYERS L10). There is no ``flow_execute``."""

    BRONZE_COPY = "bronze_copy"
    BRONZE_READ = "bronze_read"
    SILVER_HISTORY = "silver_history"


class LayerBackendActivationKind(StrEnum):
    ACTIVATE = "activate"
    DEACTIVATE = "deactivate"


class ConformanceCase(StrEnum):
    """The cases of the conformance suite (ADR 0019 section 5.3)."""

    SHIP_IDEMPOTENT = "ship_idempotent"
    READ_BACK_HASH = "read_back_hash"
    CLASSIFICATION_CAP = "classification_cap"
    FIELD_ALLOWLIST = "field_allowlist"
    PURGE_EFFECTIVE = "purge_effective"
    LINKED_NOT_SHIPPED_TWICE = "linked_not_shipped_twice"
    OUTAGE_BOUNDED = "outage_bounded"
    TESTING_MARKED = "testing_marked"
    NO_VALUES_IN_LOGS = "no_values_in_logs"
    EGRESS_ONLY_INSTANCE = "egress_only_instance"


class ConformanceEnvironment(StrEnum):
    CI = "ci"
    """``make check``: ``builtin`` and the mock world's model (LY-030)."""
    DEPLOYMENT = "deployment"
    """``vs-layers conformance`` in the deployment against its real instance, signed with
    the deployment's checkpoint key (ADR 0006). Only such a report activates a backend."""


class ReprocessReason(StrEnum):
    """Why rejected items are sent through the intake again (catalog, LAYERS L9)."""

    VENDOR_SCHEMA_CHANGE = "vendor_schema_change"
    """The product changed a field; the PROD version that rejected it was fixed."""
    FLOW_DEFECT = "flow_defect"
    """A defect of the Silver flow rejected valid items."""
    INTAKE_LIMIT = "intake_limit"
    """A limit of the intake rejected valid items and was corrected."""


class ReprocessStatus(StrEnum):
    REQUESTED = "requested"
    APPROVED = "approved"
    REJECTED = "rejected"
    RUNNING = "running"
    FINISHED = "finished"
    FAILED = "failed"


REPROCESS_TRANSITIONS: Final[dict[ReprocessStatus, frozenset[ReprocessStatus]]] = {
    ReprocessStatus.REQUESTED: frozenset({ReprocessStatus.APPROVED, ReprocessStatus.REJECTED}),
    ReprocessStatus.APPROVED: frozenset({ReprocessStatus.RUNNING, ReprocessStatus.FAILED}),
    ReprocessStatus.RUNNING: frozenset({ReprocessStatus.FINISHED, ReprocessStatus.FAILED}),
    ReprocessStatus.REJECTED: frozenset(),
    ReprocessStatus.FINISHED: frozenset(),
    ReprocessStatus.FAILED: frozenset(),
}
"""The status machine of a reprocess run; the database repeats it (migration ``0021``)."""


class LayersRefusal(StrEnum):
    """Why ``vibesoar_policy.layers`` refuses (the API's 409 or 404 ``code``)."""

    NO_RULE = "no_rule"
    ROLE_EXCLUDED = "role_excluded"
    """``platform_admin`` and ``auditor`` never read a raw item (LAYERS L7, LG6)."""
    NOT_LINKED = "not_linked"
    """Not linked to a work item the caller reads (the raw view answers 404, no oracle)."""
    CLASSIFICATION = "classification"
    OWN_REQUEST = "own_request"
    """The requester does not also approve or activate (four-eyes, NFR-05)."""
    NOT_REQUESTED = "not_requested"
    PROD_NOT_NEWER = "prod_not_newer"
    """Reprocessing needs a PROD version newer than every one that rejected the items."""
    PROD_CHANGED = "prod_changed"
    """The PROD version changed since the request; request again."""
    WINDOW_OUTSIDE_RETENTION = "window_outside_retention"
    JUSTIFICATION_MISSING = "justification_missing"
    """No valid justification: plain text, 20 to 2000 characters (BD-001)."""
    OUTSOURCING_ASSESSMENT_MISSING = "outsourcing_assessment_missing"
    """The bank's FINMA and DORA outsourcing assessment is not confirmed for the activation
    (L14); its reference in the bank's change management belongs in the justification."""
    BUILTIN_BACKEND = "builtin_backend"
    """The built-in backend is always active: it is never activated, deactivated or replaced."""
    REPORT_MISSING = "report_missing"
    REPORT_MISMATCH = "report_mismatch"
    """The report is for another backend, adapter version or configuration hash."""
    REPORT_FAILED = "report_failed"
    REPORT_UNSIGNED = "report_unsigned"
    """Not a deployment report with a valid signature of the deployment's key."""
    OWNER_APPROVAL_MISSING = "owner_approval_missing"
    OWNER_APPROVAL_USED = "owner_approval_used"
    """An owner approval is good for one activation only: an earlier activation named it, or
    it was decided before the backend's last deactivation (LY-040)."""
    OWNER_NOT_IN_TEAM = "owner_not_in_team"
    OWNER_CONFLICT = "owner_conflict"
    """The owner approver is the requester or the activating admin."""
    ANOTHER_BACKEND_ACTIVE = "another_backend_active"
    ALREADY_ACTIVE = "already_active"
    NOT_ACTIVE = "not_active"
    CAP_TOO_HIGH = "cap_too_high"
    """An external backend's cap above ``confidential``: CID never leaves in v1 (LG8)."""


def _unique(values: list[str], what: str) -> None:
    if len(set(values)) != len(values):
        msg = f"{what} must be unique"
        raise ValueError(msg)


def _finished(
    running: bool, started_at: AwareDatetime | None, ended_at: AwareDatetime | None
) -> None:
    if running and ended_at is not None:
        msg = "a running item has not ended"
        raise ValueError(msg)
    if started_at is not None and ended_at is not None and ended_at < started_at:
        msg = "it ends after it starts"
        raise ValueError(msg)


class LayerRetention(ContractModel):
    """Retention as configured (an env setting now, the ADR 0017 domain ``layers`` later)."""

    unlinked_days: int = Field(
        default=DEFAULT_RETENTION_DAYS, ge=MIN_RETENTION_DAYS, le=MAX_RETENTION_DAYS
    )
    linked: str = Field(
        default="work_item",
        pattern=r"^work_item$",
        description="Items of linked signals are kept as long as their work item.",
    )
    testing_days: int = Field(default=TESTING_RETENTION_DAYS, ge=1, le=TESTING_RETENTION_DAYS)
    seal_years: int = Field(default=SEAL_RETENTION_YEARS, ge=SEAL_RETENTION_YEARS)
    max_bytes_per_source_day: int = Field(
        default=DEFAULT_MAX_BYTES_PER_SOURCE_DAY, ge=1024**2, le=64 * 1024**3
    )


class LayerSourceCounts(ContractModel):
    """One source over the window of a :class:`LayerStatus`, per layer. Counts only:
    never a work item id, a signal id or a value (ADR 0019 section 4, LY-T11)."""

    source_id: ConnectorId
    classification: Classification = Field(
        description="The source's ceiling: the classification of its Bronze items (L6)."
    )
    bronze_enabled: bool = Field(description="False for ``portal``, which Bronze skips.")
    bronze_items: int = Field(default=0, ge=0)
    bronze_bytes: int = Field(default=0, ge=0)
    dropped_budget: int = Field(default=0, ge=0, description="Items stored without payload.")
    silver_signals: int = Field(default=0, ge=0, description="Items the flow emitted.")
    ignored: int = Field(default=0, ge=0)
    rejected: int = Field(default=0, ge=0)
    duplicates: int = Field(default=0, ge=0)
    gold_opened: int = Field(default=0, ge=0, description="Work items its signals opened.")
    gold_joined: int = Field(default=0, ge=0, description="Signals joined to open work items.")

    @model_validator(mode="after")
    def _consistent(self) -> "LayerSourceCounts":
        steps = self.silver_signals + self.ignored + self.rejected + self.duplicates
        if steps > self.bronze_items and self.bronze_enabled:
            msg = "more outcomes than Bronze items"
            raise ValueError(msg)
        if self.dropped_budget > self.bronze_items:
            msg = "more dropped payloads than items"
            raise ValueError(msg)
        if not self.bronze_enabled and (self.bronze_items or self.bronze_bytes):
            msg = "a source Bronze skips has no Bronze items"
            raise ValueError(msg)
        return self


class SealSummary(ContractModel):
    """The seals of the window (L16): counts, the newest seal, and failed checks."""

    sealed_hours: int = Field(default=0, ge=0)
    verified_hours: int = Field(default=0, ge=0)
    failed_hours: int = Field(default=0, ge=0, description="A recomputed hash differed.")
    last_sealed_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _consistent(self) -> "SealSummary":
        if self.verified_hours + self.failed_hours > self.sealed_hours:
            msg = "more checked hours than sealed hours"
            raise ValueError(msg)
        if (self.sealed_hours == 0) != (self.last_sealed_at is None):
            msg = "last_sealed_at is set exactly when an hour is sealed"
            raise ValueError(msg)
        return self


class LayerGap(ContractModel):
    """Bronze items purged locally before an external backend received them."""

    backend_id: BackendId
    source_id: ConnectorId
    day: date
    count: int = Field(ge=1)


class BronzeSeal(ContractModel):
    """One sealed hour of one source: the count and the SHA-256 over the ordered
    ``(id, payloadSha256)`` pairs, written with one audit record (``bronze.sealed``)."""

    source_id: ConnectorId
    hour: AwareDatetime
    row_count: int = Field(ge=0)
    root_sha256: Sha256Hex
    sealed_at: AwareDatetime
    audit_event_id: Uuid = Field(description="The outbox event of its audit record.")

    @model_validator(mode="after")
    def _hour(self) -> "BronzeSeal":
        if self.hour.minute or self.hour.second or self.hour.microsecond:
            msg = "a seal covers a whole hour"
            raise ValueError(msg)
        if self.sealed_at < self.hour + timedelta(hours=1):
            msg = "an hour is sealed after it ended"
            raise ValueError(msg)
        return self


class LayerBackendSummary(ContractModel):
    """A backend as Admin → Layers shows it."""

    id: BackendId
    active: bool
    builtin: bool
    adapter_version: AdapterVersion | None = None
    capabilities: list[LayerBackendCapability] = Field(default_factory=list, max_length=3)
    classification_cap: Classification = Field(
        default=Classification.CID,
        description="The highest classification it holds: ``cid`` for ``builtin``, at most "
        "``confidential`` for an external backend (LG8).",
    )
    instance_id: Slug | None = Field(
        default=None, description="The connector instance an external backend uses (LG12)."
    )
    configuration_sha256: Sha256Hex | None = None
    activated_at: AwareDatetime | None = None
    ship_lag_seconds: int | None = Field(default=None, ge=0)
    unshipped_items: int = Field(default=0, ge=0)
    degraded: bool = Field(
        default=False,
        description="The last canary step ``bronze_shipped`` decided since the activation "
        "failed: the canary's items were not shipped in time (LY-031). Marks the backend, "
        "never a flow; the hot path is unaffected.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> "LayerBackendSummary":
        _unique([c.value for c in self.capabilities], "capabilities")
        if self.builtin != (self.id == BUILTIN_BACKEND):
            msg = "only the backend ``builtin`` is built in"
            raise ValueError(msg)
        if self.builtin and not self.active:
            msg = "the built-in backend is always active"
            raise ValueError(msg)
        if self.builtin and (
            self.instance_id or self.ship_lag_seconds or self.unshipped_items or self.degraded
        ):
            msg = "the built-in backend ships nothing"
            raise ValueError(msg)
        if not self.builtin and self.classification_cap is Classification.CID:
            msg = "an external backend never holds CID (LG8)"
            raise ValueError(msg)
        if (
            not self.builtin
            and self.active
            and (
                self.adapter_version is None
                or self.instance_id is None
                or self.configuration_sha256 is None
                or self.activated_at is None
            )
        ):
            msg = "an active external backend names its version, instance, hash and activation"
            raise ValueError(msg)
        return self


class LayerStatus(ContractModel):
    """Admin → Layers (``getLayers``): the backend in use, retention, counts per layer and
    source, seals, evidence copies and gaps. Counts only (``platform_admin``, ``soc_lead``,
    ``auditor``)."""

    bronze_enabled: bool = Field(description="``VIBESOAR_BRONZE_ENABLED`` (an emergency off).")
    window_from: AwareDatetime
    window_to: AwareDatetime
    retention: LayerRetention
    backends: list[LayerBackendSummary] = Field(min_length=1, max_length=2)
    sources: list[LayerSourceCounts] = Field(default_factory=list, max_length=200)
    seals: SealSummary
    evidence_items: int = Field(default=0, ge=0, description="Items kept with work items.")
    gaps: list[LayerGap] = Field(default_factory=list, max_length=500)
    integrity_failures: int = Field(default=0, ge=0, description="``bronze_integrity`` stops.")

    @model_validator(mode="after")
    def _consistent(self) -> "LayerStatus":
        if self.window_to <= self.window_from:
            msg = "the window ends after it starts"
            raise ValueError(msg)
        builtin = [b for b in self.backends if b.builtin]
        if len(builtin) != 1:
            msg = "the built-in backend is listed exactly once"
            raise ValueError(msg)
        _unique([b.id for b in self.backends], "backends")
        _unique([s.source_id for s in self.sources], "sources")
        return self


class BronzeStatsQuery(ContractModel):
    from_: AwareDatetime = Field(alias="from")
    to: AwareDatetime
    source_id: ConnectorId | None = None

    @model_validator(mode="after")
    def _range(self) -> "BronzeStatsQuery":
        if self.to <= self.from_ or self.to - self.from_ > timedelta(days=MAX_STATS_DAYS):
            msg = "the range is positive and at most 92 days"
            raise ValueError(msg)
        return self


class BronzeStatsDay(ContractModel):
    """``bronze_stats()``: one source and UTC day. Canary items count nowhere."""

    source_id: ConnectorId
    day: date
    items: int = Field(ge=0)
    emitted: int = Field(default=0, ge=0)
    ignored: int = Field(default=0, ge=0)
    rejected: int = Field(default=0, ge=0)
    duplicate: int = Field(default=0, ge=0)
    bytes: int = Field(default=0, ge=0)
    dropped_budget: int = Field(default=0, ge=0)
    awaiting_outcome: int = Field(
        default=0,
        ge=0,
        description="Intake items the broker sealed whose outcome the intake has not written "
        "yet (ND3, NB-024); with the outcomes they add up to the items.",
    )

    @model_validator(mode="after")
    def _sum(self) -> "BronzeStatsDay":
        decided = self.emitted + self.ignored + self.rejected + self.duplicate
        if decided + self.awaiting_outcome != self.items:
            msg = "the outcomes and the items awaiting one add up to the items"
            raise ValueError(msg)
        if self.dropped_budget > self.items:
            msg = "more dropped payloads than items"
            raise ValueError(msg)
        return self


class BronzeStats(ContractModel):
    from_: AwareDatetime = Field(alias="from")
    to: AwareDatetime
    days: list[BronzeStatsDay] = Field(default_factory=list, max_length=200 * MAX_STATS_DAYS)


class BronzeItemMeta(ContractModel):
    """A Bronze item without its payload: what ``auditor`` and lineage readers see."""

    id: Uuid = Field(description="The signal's id (``UUIDv5(source, transport id)``).")
    source_id: ConnectorId
    connector_version: int | None = Field(
        default=None, ge=1, description="The definition version (ADR 0018); absent: code."
    )
    request_name: RequestName | None = None
    event_kind: Slug
    received_at: AwareDatetime | None = Field(
        description="When Bronze received it. ``null`` exactly where the lineage's "
        "``maskedFields`` names it (AN-107); the raw view always carries it."
    )
    occurred_at: AwareDatetime | None = Field(
        description="When it happened at the source. ``null`` exactly where the lineage's "
        "``maskedFields`` names it (AN-107); the raw view always carries it."
    )
    outcome: BronzeOutcome | None = Field(
        default=None,
        description="Absent exactly while the item awaits its outcome (``awaiting_outcome``).",
    )
    reason: ReasonCode | None = None
    step: BronzeStep
    flow_id: Slug | None = None
    flow_version: int | None = Field(default=None, ge=1)
    payload_sha256: Sha256Hex
    payload_bytes: int = Field(ge=0, le=MAX_ITEM_BYTES)
    payload_dropped: PayloadDropped | None = None
    classification: Classification
    testing: bool = False
    state: BronzeState
    held_at: AwareDatetime | None = Field(
        default=None,
        description="When it was kept as evidence with its work item: set on a retained "
        "item, unless the lineage's ``maskedFields`` names it (AN-107).",
    )

    @model_validator(mode="after")
    def _consistent(self) -> "BronzeItemMeta":
        if (self.outcome is BronzeOutcome.REJECTED) != (self.reason is not None):
            msg = "a rejected item, and only a rejected item, names its reason"
            raise ValueError(msg)
        if self.reason in TRANSPORT_REJECTS:
            msg = "transport rejects are never in Bronze"
            raise ValueError(msg)
        if (self.step is BronzeStep.FLOW) != (self.flow_id is not None) or (
            self.flow_id is None
        ) != (self.flow_version is None):
            msg = "a flow step, and only a flow step, names the flow and its version"
            raise ValueError(msg)
        if self.state in (BronzeState.NOT_RECORDED, BronzeState.EXPIRED_BEFORE_LINK):
            msg = "an item that is not recorded has no metadata"
            raise ValueError(msg)
        if self.held_at is not None and self.state is not BronzeState.RETAINED:
            msg = "only a retained item has held_at"
            raise ValueError(msg)
        if (self.outcome is None) != (self.state is BronzeState.AWAITING_OUTCOME):
            msg = "an item awaits its outcome exactly when it has none"
            raise ValueError(msg)
        return self


class BronzeLineage(ContractModel):
    """The Bronze part of one signal's or alert's lineage: the state, and the metadata
    when the item is recorded."""

    state: BronzeState
    item: BronzeItemMeta | None = None
    retained_until: AwareDatetime | None = Field(
        default=None, description="When the item expires: received plus the retention."
    )

    @model_validator(mode="after")
    def _consistent(self) -> "BronzeLineage":
        gone = self.state in (BronzeState.NOT_RECORDED, BronzeState.EXPIRED_BEFORE_LINK)
        if gone != (self.item is None):
            msg = "an item is shown exactly when it is recorded"
            raise ValueError(msg)
        if self.item is not None and self.item.state is not self.state:
            msg = "the item has the lineage's state"
            raise ValueError(msg)
        if self.retained_until is not None and self.state not in (
            BronzeState.RECORDED,
            BronzeState.SEALED,
            BronzeState.AWAITING_OUTCOME,
        ):
            msg = "only an item in bronze_events expires by retention"
            raise ValueError(msg)
        return self


class LineageSignal(ContractModel):
    signal_id: Uuid
    source_id: ConnectorId
    received_at: AwareDatetime | None = Field(
        description="``null`` exactly where the lineage's ``maskedFields`` names it (AN-107)."
    )
    observed_at: AwareDatetime | None = Field(
        description="``null`` exactly where the lineage's ``maskedFields`` names it (AN-107)."
    )
    flow_id: Slug | None = Field(default=None, description="Absent: the Python normaliser.")
    flow_version: int | None = Field(default=None, ge=1)
    flow_run_id: Uuid | None = None
    reprocessed: bool = Field(
        default=False, description="Stored by a reprocess run: shown as late (L9)."
    )
    bronze: BronzeLineage
    raw_viewable: bool = Field(
        default=False,
        description="The caller may open the raw item (``vibesoar_policy.layers"
        ".raw_read_allowed``); the UI shows the button only then.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> "LineageSignal":
        if (self.flow_id is None) != (self.flow_version is None):
            msg = "flow_id and flow_version are set together"
            raise ValueError(msg)
        if self.raw_viewable and self.bronze.item is None:
            msg = "only a recorded item is viewable"
            raise ValueError(msg)
        return self


class LineageAlert(ContractModel):
    """A VS-020 alert of the work item, by its key, with its Bronze item (the tap, L17)."""

    alert_key: str = Field(
        min_length=3, max_length=260, pattern=r"^[a-z][a-z0-9_-]{1,63}:[^\s]{1,190}$"
    )
    event_id: Uuid = Field(description="The outbox event that attached it.")
    attached_at: AwareDatetime | None = Field(
        description="``null`` exactly where the lineage's ``maskedFields`` names it (AN-107)."
    )
    bronze: BronzeLineage


class LineageDecision(ContractModel):
    decision_id: Uuid
    point: DecisionPoint
    status: DecisionStatus
    flow_id: Slug | None = None
    flow_version: int | None = Field(default=None, ge=1)
    fallback_reason: FallbackReason | None = None
    decided_at: AwareDatetime | None = None
    input_refs: list[InputRef] = Field(default_factory=list, max_length=MAX_INPUT_REFS)

    @model_validator(mode="after")
    def _consistent(self) -> "LineageDecision":
        if (self.flow_id is None) != (self.flow_version is None):
            msg = "flow_id and flow_version are set together"
            raise ValueError(msg)
        _unique(self.input_refs, "input_refs")
        return self


class LineageBronzeRef(ContractModel):
    """A sealed Bronze item a context section's answer was made from (ND8): its id and
    state only, never its metadata or content."""

    id: Uuid
    state: BronzeState

    @model_validator(mode="after")
    def _consistent(self) -> "LineageBronzeRef":
        if self.state is BronzeState.AWAITING_OUTCOME:
            msg = "a request's sealed item never awaits an outcome"
            raise ValueError(msg)
        return self


class LineageContext(ContractModel):
    kind: ContextSectionKind
    status: ContextStatus
    source: ConnectorId | None = None
    connector_version: int | None = Field(default=None, ge=1)
    fetched_at: AwareDatetime | None = None
    bronze_refs: list[LineageBronzeRef] = Field(
        default_factory=list,
        max_length=MAX_BRONZE_REFS,
        description="The sealed items a requests notebook answered the section from (ND8, "
        "NB-024): ids and states only. Empty for a section read without a notebook.",
    )

    @model_validator(mode="after")
    def _unique_refs(self) -> "LineageContext":
        _unique([r.id for r in self.bronze_refs], "bronze refs")
        return self


class LineageMaskedField(StrEnum):
    """What ``getTicketLineage`` withholds (``null``) for a reader without need to know
    where the work item's ``updatedAt`` or ``closedAt`` is masked for them (NFR-07, AN-107,
    :mod:`vibesoar_contracts.masked`): every time of the lineage. Attaching an alert moves
    the work item's ``updatedAt`` in the same instant, its signal arrives seconds before,
    and the other times bound them. The ids, versions, states and the order stay; the
    answer's own ``generatedAt`` is the time of the read."""

    SIGNALS_RECEIVED_AT = "signals.receivedAt"
    SIGNALS_OBSERVED_AT = "signals.observedAt"
    SIGNALS_BRONZE_ITEM_RECEIVED_AT = "signals.bronze.item.receivedAt"
    SIGNALS_BRONZE_ITEM_OCCURRED_AT = "signals.bronze.item.occurredAt"
    SIGNALS_BRONZE_ITEM_HELD_AT = "signals.bronze.item.heldAt"
    SIGNALS_BRONZE_RETAINED_UNTIL = "signals.bronze.retainedUntil"
    ALERTS_ATTACHED_AT = "alerts.attachedAt"
    ALERTS_BRONZE_ITEM_RECEIVED_AT = "alerts.bronze.item.receivedAt"
    ALERTS_BRONZE_ITEM_OCCURRED_AT = "alerts.bronze.item.occurredAt"
    ALERTS_BRONZE_ITEM_HELD_AT = "alerts.bronze.item.heldAt"
    ALERTS_BRONZE_RETAINED_UNTIL = "alerts.bronze.retainedUntil"
    DECISIONS_DECIDED_AT = "decisions.decidedAt"
    CONTEXT_FETCHED_AT = "context.fetchedAt"


def _withheld_exactly(values: list[AwareDatetime | None], named: bool, what: str) -> None:
    """A time every item carries is ``null`` exactly where ``maskedFields`` names it, and
    it is named only where there is an item."""
    if named and not values:
        msg = f"{what} is withheld only where there is one"
        raise ValueError(msg)
    if any((value is None) != named for value in values):
        msg = f"{what} is null exactly where maskedFields names it"
        raise ValueError(msg)


def _withheld_optional(values: list[AwareDatetime | None], named: bool, what: str) -> None:
    """A time an item may lack is ``null`` on every item where ``maskedFields`` names it."""
    if named and any(value is not None for value in values):
        msg = f"a withheld {what} is null"
        raise ValueError(msg)


class _BronzeTimes(NamedTuple):
    """The names of the Bronze times of one list of the lineage (signals or alerts)."""

    received_at: LineageMaskedField
    occurred_at: LineageMaskedField
    held_at: LineageMaskedField
    retained_until: LineageMaskedField


SIGNAL_BRONZE_TIMES: Final = _BronzeTimes(
    LineageMaskedField.SIGNALS_BRONZE_ITEM_RECEIVED_AT,
    LineageMaskedField.SIGNALS_BRONZE_ITEM_OCCURRED_AT,
    LineageMaskedField.SIGNALS_BRONZE_ITEM_HELD_AT,
    LineageMaskedField.SIGNALS_BRONZE_RETAINED_UNTIL,
)
ALERT_BRONZE_TIMES: Final = _BronzeTimes(
    LineageMaskedField.ALERTS_BRONZE_ITEM_RECEIVED_AT,
    LineageMaskedField.ALERTS_BRONZE_ITEM_OCCURRED_AT,
    LineageMaskedField.ALERTS_BRONZE_ITEM_HELD_AT,
    LineageMaskedField.ALERTS_BRONZE_RETAINED_UNTIL,
)


def _check_bronze_times(
    found: list[BronzeLineage], named: set[LineageMaskedField], names: _BronzeTimes
) -> None:
    items = [b.item for b in found if b.item is not None]
    _withheld_exactly([i.received_at for i in items], names.received_at in named, names.received_at)
    _withheld_exactly([i.occurred_at for i in items], names.occurred_at in named, names.occurred_at)
    _withheld_exactly(
        [i.held_at for i in items if i.state is BronzeState.RETAINED],
        names.held_at in named,
        names.held_at,
    )
    _withheld_optional(
        [b.retained_until for b in found], names.retained_until in named, names.retained_until
    )


class Lineage(ContractModel):
    """``getTicketLineage``: every Gold record of a work item down to its Bronze items, for
    the work item's readers under row level security (ADR 0019 section 4). Ids, versions,
    hashes and states only; never a payload or a title the work item does not show."""

    ticket_id: TicketId
    signals: list[LineageSignal] = Field(default_factory=list, max_length=MAX_LINEAGE_ITEMS)
    alerts: list[LineageAlert] = Field(default_factory=list, max_length=MAX_LINEAGE_ITEMS)
    decisions: list[LineageDecision] = Field(default_factory=list, max_length=MAX_LINEAGE_ITEMS)
    context: list[LineageContext] = Field(default_factory=list, max_length=len(ContextSectionKind))
    generated_at: AwareDatetime
    masked_fields: list[LineageMaskedField] = Field(
        default_factory=list,
        max_length=len(LineageMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _unique_ids(self) -> "Lineage":
        _unique([s.signal_id for s in self.signals], "signals")
        _unique([d.decision_id for d in self.decisions], "decisions")
        _unique([c.kind.value for c in self.context], "context sections")
        return self

    @model_validator(mode="after")
    def _masked_times(self) -> "Lineage":
        """Every time is ``null`` exactly where ``maskedFields`` names it (AN-107)."""
        unique_masked(self.masked_fields)
        named = set(self.masked_fields)
        _withheld_exactly(
            [s.received_at for s in self.signals],
            LineageMaskedField.SIGNALS_RECEIVED_AT in named,
            "signals.receivedAt",
        )
        _withheld_exactly(
            [s.observed_at for s in self.signals],
            LineageMaskedField.SIGNALS_OBSERVED_AT in named,
            "signals.observedAt",
        )
        _withheld_exactly(
            [a.attached_at for a in self.alerts],
            LineageMaskedField.ALERTS_ATTACHED_AT in named,
            "alerts.attachedAt",
        )
        _check_bronze_times([s.bronze for s in self.signals], named, SIGNAL_BRONZE_TIMES)
        _check_bronze_times([a.bronze for a in self.alerts], named, ALERT_BRONZE_TIMES)
        _withheld_optional(
            [d.decided_at for d in self.decisions],
            LineageMaskedField.DECISIONS_DECIDED_AT in named,
            "decisions.decidedAt",
        )
        _withheld_optional(
            [c.fetched_at for c in self.context],
            LineageMaskedField.CONTEXT_FETCHED_AT in named,
            "context.fetchedAt",
        )
        if any(s.raw_viewable for s in self.signals) and named:
            msg = "a lineage that withholds its times opens no raw item"
            raise ValueError(msg)
        return self


class BronzeRawItem(ContractModel):
    """``getSignalRaw``: one linked Bronze item as the connector produced it, masked by
    need-to-know, its hash checked (LG5). Every view is one ``bronze.raw_viewed`` audit
    record; the answer is ``Cache-Control: no-store``."""

    meta: BronzeItemMeta
    transport_id: str = Field(min_length=1, max_length=200, description="The product's id.")
    entity_ids: list[str] = Field(default_factory=list, max_length=100)
    payload: dict[str, JsonValue] | None = Field(
        default=None,
        description="The canonical payload with masked values replaced by ``[masked]``; "
        "absent when the byte budget dropped it. Shown as preformatted text, never rendered.",
    )
    masked_fields: list[FieldPath] = Field(default_factory=list, max_length=200)
    hash_verified: bool = Field(description="The recomputed SHA-256 equals the stored one.")
    viewed_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> "BronzeRawItem":
        if (self.payload is None) != (self.meta.payload_dropped is not None):
            msg = "the payload is absent exactly when it was dropped"
            raise ValueError(msg)
        if not self.hash_verified:
            msg = "an item whose hash does not match is never shown (bronze_integrity)"
            raise ValueError(msg)
        if self.meta.state not in (
            BronzeState.RECORDED,
            BronzeState.SEALED,
            BronzeState.RETAINED,
            BronzeState.AWAITING_OUTCOME,
        ):
            msg = "only a recorded item is shown"
            raise ValueError(msg)
        meta = self.meta
        if (
            meta.received_at is None
            or meta.occurred_at is None
            or ((meta.state is BronzeState.RETAINED) != (meta.held_at is not None))
        ):
            msg = "the raw view shows every time of its item (AN-107)"
            raise ValueError(msg)
        _unique(self.masked_fields, "masked_fields")
        return self


class ReprocessRequest(ContractModel):
    """``requestFlowReprocess``: send the items the PROD version rejected in ``window`` back
    through the intake with the current PROD version. A ``platform_admin`` names the flow
    (path), the window, the reason and the justification; a ``soc_lead`` who is not the
    requester approves."""

    window: RecordedWindow
    reason_code: ReprocessReason
    justification: Justification
    flow_version: int = Field(
        ge=1, description="The PROD version the requester saw, named again (a stale view)."
    )
    note: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def _consistent(self) -> "ReprocessRequest":
        if self.window.length > timedelta(days=MAX_RETENTION_DAYS):
            msg = "a window lies within the longest retention (90 days)"
            raise ValueError(msg)
        return self


class ReprocessDecision(ContractModel):
    """Approve or reject a reprocess request (``soc_lead``, not the requester)."""

    flow_version: int = Field(ge=1, description="The PROD version named in the request.")
    note: str = Field(default="", max_length=2000)


class ReprocessRunQuery(ContractModel):
    status: ReprocessStatus | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class ReprocessRun(ContractModel):
    """One reprocess run: the request, the decision and the counts. Never a payload."""

    id: Uuid
    flow_id: Slug
    flow_version: int = Field(ge=1, description="The PROD version that reprocesses.")
    window_from: AwareDatetime
    window_to: AwareDatetime
    reason_code: ReprocessReason
    justification: Justification
    status: ReprocessStatus
    requested_by: UserId
    requested_at: AwareDatetime
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None
    started_at: AwareDatetime | None = None
    ended_at: AwareDatetime | None = None
    items_selected: int = Field(default=0, ge=0)
    signals_stored: int = Field(default=0, ge=0)
    duplicates: int = Field(default=0, ge=0)
    rejected_again: int = Field(default=0, ge=0)
    batches: int = Field(default=0, ge=0)
    error_summary: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def _consistent(self) -> "ReprocessRun":
        if self.window_to <= self.window_from:
            msg = "a window ends after it starts"
            raise ValueError(msg)
        undecided = self.status is ReprocessStatus.REQUESTED
        if undecided != (self.decided_by is None) or (self.decided_by is None) != (
            self.decided_at is None
        ):
            msg = "decided_by and decided_at are set exactly once the request is decided"
            raise ValueError(msg)
        if self.decided_by is not None and self.decided_by == self.requested_by:
            msg = "the requester does not decide the request (four-eyes)"
            raise ValueError(msg)
        ran = self.status in (ReprocessStatus.RUNNING, ReprocessStatus.FINISHED)
        if ran and self.started_at is None:
            msg = "a run that ran names its start"
            raise ValueError(msg)
        if self.status in (ReprocessStatus.REQUESTED, ReprocessStatus.REJECTED) and (
            self.started_at is not None or self.items_selected
        ):
            msg = "a request that was not approved never ran"
            raise ValueError(msg)
        _finished(self.status is ReprocessStatus.RUNNING, self.started_at, self.ended_at)
        if (self.status is ReprocessStatus.FINISHED) and self.ended_at is None:
            msg = "a finished run names its end"
            raise ValueError(msg)
        if self.signals_stored + self.duplicates + self.rejected_again > self.items_selected:
            msg = "more outcomes than selected items"
            raise ValueError(msg)
        if (self.status is ReprocessStatus.FAILED) != (self.error_summary is not None):
            msg = "a failed run, and only a failed run, has an error summary"
            raise ValueError(msg)
        return self


class ConformanceCaseResult(ContractModel):
    case: ConformanceCase
    passed: bool
    duration_ms: int = Field(ge=0)
    message: str | None = Field(
        default=None, max_length=300, description="Codes and counts only, never values."
    )


class ConformanceReportUpload(ContractModel):
    """``uploadConformanceReport``: the signed report of ``vs-layers conformance``."""

    adapter_version: AdapterVersion
    configuration_sha256: Sha256Hex
    environment: ConformanceEnvironment
    cases: list[ConformanceCaseResult] = Field(
        min_length=len(ConformanceCase), max_length=len(ConformanceCase)
    )
    ran_at: AwareDatetime
    report_sha256: Sha256Hex = Field(description="SHA-256 of the canonical report.")
    signature: str = Field(
        min_length=16,
        max_length=2048,
        pattern=r"^[A-Za-z0-9+/]+={0,2}$",
        description="The deployment's checkpoint key's signature of ``reportSha256`` (ADR 0006).",
    )
    key_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")

    @model_validator(mode="after")
    def _cases(self) -> "ConformanceReportUpload":
        if sorted(c.case.value for c in self.cases) != sorted(c.value for c in ConformanceCase):
            msg = "a report has every case of the suite exactly once"
            raise ValueError(msg)
        return self


class ConformanceReport(ContractModel):
    id: Uuid
    backend_id: BackendId
    adapter_version: AdapterVersion
    configuration_sha256: Sha256Hex
    environment: ConformanceEnvironment
    cases: list[ConformanceCaseResult] = Field(
        min_length=len(ConformanceCase), max_length=len(ConformanceCase)
    )
    passed: bool
    ran_at: AwareDatetime
    report_sha256: Sha256Hex
    key_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    signature_verified: bool
    uploaded_by: UserId
    uploaded_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> "ConformanceReport":
        if sorted(c.case.value for c in self.cases) != sorted(c.value for c in ConformanceCase):
            msg = "a report has every case of the suite exactly once"
            raise ValueError(msg)
        if self.passed != all(c.passed for c in self.cases):
            msg = "a report passes exactly when every case passed"
            raise ValueError(msg)
        if self.uploaded_at < self.ran_at:
            msg = "a report is uploaded after it ran"
            raise ValueError(msg)
        return self


class LayerBackendActivation(ContractModel):
    """One switch of an external backend, append-only (``layer_backends``)."""

    id: Uuid
    backend_id: BackendId
    kind: LayerBackendActivationKind
    adapter_version: AdapterVersion | None = None
    instance_id: Slug | None = None
    configuration_sha256: Sha256Hex | None = None
    conformance_report_id: Uuid | None = None
    actor_id: UserId = Field(description="Who activated or deactivated it.")
    requested_by: UserId | None = Field(
        default=None, description="Activations: the admin who uploaded the report."
    )
    owner_approved_by: UserId | None = None
    owner_approval_id: Uuid | None = None
    justification: Justification | None = Field(
        default=None, description="Activations: why the backend is switched on (L14)."
    )
    reason: str = Field(default="", max_length=2000)
    at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> "LayerBackendActivation":
        if self.backend_id == BUILTIN_BACKEND:
            msg = "the built-in backend is never switched"
            raise ValueError(msg)
        if self.kind is LayerBackendActivationKind.ACTIVATE:
            needed = (
                self.adapter_version,
                self.instance_id,
                self.configuration_sha256,
                self.conformance_report_id,
                self.requested_by,
                self.owner_approved_by,
                self.owner_approval_id,
                self.justification,
            )
            if any(v is None for v in needed):
                msg = (
                    "an activation names its version, instance, hash, report, people and "
                    "justification"
                )
                raise ValueError(msg)
            if self.actor_id == self.requested_by:
                msg = "a second platform admin activates (LG11)"
                raise ValueError(msg)
            if self.owner_approved_by in (self.actor_id, self.requested_by):
                msg = "the owner approver is neither the requester nor the activating admin"
                raise ValueError(msg)
        elif not self.reason:
            msg = "a deactivation names its reason"
            raise ValueError(msg)
        return self


class LayerShipping(ContractModel):
    """Shipping of one source to an external backend: lag, spool and reconciliation."""

    source_id: ConnectorId
    last_shipped_at: AwareDatetime | None = None
    last_reconciled_at: AwareDatetime | None = None
    lag_seconds: int | None = Field(default=None, ge=0)
    unshipped_items: int = Field(default=0, ge=0)
    files: int = Field(default=0, ge=0)
    mismatched_hours: int = Field(default=0, ge=0)
    gaps: int = Field(default=0, ge=0)


class LayerBackend(ContractModel):
    """``getLayerBackend``: one backend with its activations, reports and shipping."""

    backend: LayerBackendSummary
    activations: list[LayerBackendActivation] = Field(default_factory=list, max_length=200)
    reports: list[ConformanceReport] = Field(default_factory=list, max_length=200)
    shipping: list[LayerShipping] = Field(default_factory=list, max_length=200)

    @model_validator(mode="after")
    def _consistent(self) -> "LayerBackend":
        backend_id = self.backend.id
        if any(a.backend_id != backend_id for a in self.activations) or any(
            r.backend_id != backend_id for r in self.reports
        ):
            msg = "activations and reports are the backend's"
            raise ValueError(msg)
        if self.backend.builtin and (self.activations or self.shipping):
            msg = "the built-in backend has no activations and ships nothing"
            raise ValueError(msg)
        _unique([s.source_id for s in self.shipping], "shipping sources")
        return self


class BackendOwnerApproval(ContractModel):
    """``approveLayerBackendOwner``: an ``approver`` of the owner group (``ciso-office``),
    not the requester, approves activating the backend with exactly this report."""

    conformance_report_id: Uuid
    configuration_sha256: Sha256Hex
    justification: Justification
    note: str = Field(min_length=1, max_length=2000)


class BackendActivate(ContractModel):
    """``activateLayerBackend``: another ``platform_admin`` than the requester, after the
    owner approval, naming everything again (a stale view activates nothing, LG11). The
    bank's outsourcing assessment (FINMA Circular 2018/3, DORA Art. 28 to 30) is recorded in
    the bank's change management and named in the justification (LAYERS L14)."""

    conformance_report_id: Uuid
    adapter_version: AdapterVersion
    configuration_sha256: Sha256Hex
    instance_id: Slug
    owner_approval_id: Uuid
    justification: Justification
    note: str = Field(min_length=1, max_length=2000)
    outsourcing_assessment_confirmed: bool = Field(
        default=False,
        description="The activating admin confirms that the bank's FINMA/DORA outsourcing "
        "assessment exists in change management, referenced in the justification (LAYERS "
        "L14). Never inferred from the justification's text; false refuses the activation "
        "(``outsourcing_assessment_missing``).",
    )


class BackendDeactivate(ContractModel):
    """``deactivateLayerBackend``: any ``platform_admin``, at once, with a reason."""

    reason: str = Field(min_length=1, max_length=2000)
    justification: Justification | None = None
