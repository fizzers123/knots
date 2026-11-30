"""Suppressions the SOC sets, inside guardrails the owners set (FT-030, ADR 0025).

Two levels (ADR 0025 S1): the **guardrails** are versioned content (the configuration
domain ``detection``, ``config/detection/``); a **suppression** is an operational record
the SOC creates within them, approved by a second person before it takes effect (S5, Q2).

A suppression names a closed scope (S2): one source, the kinds and severities it covers, at
least one detection key (category, title, title prefix or the rule id of KNOTS Simple
Detection), and either named entities, the hosts of one inventory service, or neither
(every entity of that detection). There is no free regular expression and no condition
over raw payload fields. Its **width** is derived from the scope, never chosen.

Every refusal names a :class:`SuppressionRefusalReason`, the code the UI shows in the
bank's words; a refusal never carries a value of the request.
"""

import re
from datetime import date, datetime
from enum import StrEnum
from typing import Annotated, Final, Literal, Self

from pydantic import AfterValidator, AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import ApprovalDecision, Classification
from vibesoar_contracts.ids import (
    ConnectorId,
    EntityId,
    ServiceId,
    Sha256Hex,
    Slug,
    SuppressionId,
    TicketId,
    UserId,
    Uuid,
)
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity

MAX_DAYS_CEILING: Final = 90
"""SG5: no suppression lasts longer than 90 days after its activation (code ceiling)."""
MIN_REASON_LENGTH: Final = 20
MAX_REASON_LENGTH: Final = 500
MIN_TITLE_PREFIX_LENGTH: Final = 8
MAX_SCOPE_ENTITIES: Final = 50
"""The schema's bound; the role's ``maxEntities`` in ``guardrails.yaml`` is lower."""

_LINE = r"^[^\x00-\x1f\x7f]*$"
_LINE_RE = re.compile(_LINE)


def _one_line(value: str) -> str:
    """No control character: checked here, not as a schema ``pattern``, so the generated
    zod schemas carry no control-character regular expression (as ``Justification``)."""
    if _LINE_RE.match(value) is None:
        msg = "plain text without control characters"
        raise ValueError(msg)
    return value


PlainLine = AfterValidator(_one_line)
Reason = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=MIN_REASON_LENGTH,
        max_length=MAX_REASON_LENGTH,
    ),
    PlainLine,
]
"""Plain text, never HTML, never logged, never in a notification (S2)."""
DetectionText = Annotated[str, StringConstraints(min_length=1, max_length=300), PlainLine]
GuardrailsVersion = Annotated[str, StringConstraints(pattern=r"^detection:[1-9][0-9]{0,8}$")]
"""``detection:<n>``: the version of the guardrails in force at a request or approval."""


class SuppressionState(StrEnum):
    REQUESTED = "requested"
    """Waiting for its approvals; matches nothing (Q2: nothing is hidden before)."""
    ACTIVE = "active"
    SUSPENDED = "suspended"
    """Stopped hiding while a SOC lead looks (``reviewReason``); resumed or ended."""
    EXPIRED = "expired"
    ENDED = "ended"
    REJECTED = "rejected"
    WITHDRAWN = "withdrawn"
    LAPSED = "lapsed"
    """Not decided within ``requestLapseHours``."""


TERMINAL_STATES: Final = frozenset(
    {
        SuppressionState.EXPIRED,
        SuppressionState.ENDED,
        SuppressionState.REJECTED,
        SuppressionState.WITHDRAWN,
        SuppressionState.LAPSED,
    }
)


class SuppressionOutcome(StrEnum):
    SUPPRESS = "suppress"
    """Close as suppressed: the signal is stored as ``suppressed``; no work item."""
    DOWNGRADE = "downgrade"
    """Lower priority: a work item it opens is created at ``low``."""


class SuppressionWidth(StrEnum):
    """Derived from the scope, narrowest first (the order the guardrails compare)."""

    ENTITIES = "entities"
    """1 to ``maxEntities`` named entities."""
    SERVICE = "service"
    """The hosts of one inventory service."""
    SOURCE_RULE = "source_rule"
    """No entity: every entity of this detection from this source (SG10: SOC lead step)."""


WIDTH_ORDER: Final = tuple(SuppressionWidth)


class SuppressionMatchOutcome(StrEnum):
    """What one match did (``suppression_matches.outcome``, S4)."""

    SUPPRESSED = "suppressed"
    DOWNGRADED = "downgraded"
    JOINED_OPEN_CASE = "joined_open_case"
    """SG4: it would have been suppressed, but joined an open incident: never hidden."""
    CANARY_NOT_SUPPRESSED = "canary_not_suppressed"
    """SG3: a canary always gets its item; the match is recorded only."""


class SuppressionReviewReason(StrEnum):
    """Why a suppression is ``suspended``."""

    REVIEW_REQUIRED = "review_required"
    """A review trigger fired (S4, Q3: suspended at once)."""
    GUARDRAILS_CHANGED = "guardrails_changed"
    """A promoted narrowing put it outside the guardrails (S1)."""
    SUSPENDED_ALL = "suspended_all"
    """A SOC lead's kill switch (S4)."""


class SuppressionReviewTrigger(StrEnum):
    """What started a review (``suppression_reviews``, ADR 0025 S4, Q3: suspended at once)."""

    TRUE_POSITIVE = "true_positive"
    """A ``high`` or ``critical`` signal or incident names an entity the suppression matched
    (within ``lookbackDays``) or names in its scope."""
    FLAGGED = "flagged"
    """An analyst flagged a match as relevant."""
    VOLUME = "volume"
    """More than ``volumeReviewPerDay`` matches in a day."""
    SUSPENDED_ALL = "suspended_all"
    """A SOC lead's kill switch (its reason is the row's note)."""


class SuppressionApprovalStep(StrEnum):
    PEER = "peer"
    """Always: an L2 analyst or a SOC lead other than the creator (Q2)."""
    SOC_LEAD = "soc_lead"
    """When the guardrails require it (S3, SG10)."""


class SuppressionRefusalReason(StrEnum):
    """Every reason a suppression request, approval or renewal is refused (ADR 0025 S3)."""

    SEVERITY_NOT_SUPPRESSIBLE = "severity_not_suppressible"
    """SG1: never ``high`` or ``critical``."""
    KIND_NOT_SUPPRESSIBLE = "kind_not_suppressible"
    """SG2: never a reported mail or a portal report; alerts and events only."""
    SOURCE_NOT_SUPPRESSIBLE = "source_not_suppressible"
    """SG2: never ``report-phishing``, ``portal`` or ``dlp-gateway``."""
    EXPIRY_MISSING = "expiry_missing"
    """SG5."""
    EXPIRY_TOO_LONG = "expiry_too_long"
    """SG5 (90 days in code) or the role's ``maxDays``."""
    CLASSIFICATION_NOT_SUPPRESSIBLE = "classification_not_suppressible"
    """SG6: never ``cid``."""
    TIER0_SCOPE = "tier0_scope"
    """SG7: never an entity of a tier-0 service, nor a tier-0 service scope."""
    SELF_SCOPE = "self_scope"
    """SG8: never the creator's own user entity, nor the approver's."""
    APPROVER_IS_CREATOR = "approver_is_creator"
    """SG9."""
    APPROVER_ALREADY_APPROVED = "approver_already_approved"
    """SG9: one person fills at most one step."""
    APPROVER_LACKS_ROLE = "approver_lacks_role"
    """SG9: the peer step needs ``analyst_l2`` or ``soc_lead``; the SOC lead step ``soc_lead``."""
    SOC_LEAD_REQUIRED = "soc_lead_required"
    """SG10: the widest scope, or a ``user:`` entity, needs the SOC lead step."""
    SCOPE_INVALID = "scope_invalid"
    """SG11: outside the closed scope language."""
    CREATING_TICKET_INVALID = "creating_ticket_invalid"
    """SG12: an incident, threat hunt or problem the creator may update, in a team of
    capability ``detection`` or ``ueba``."""
    SEVERITY_NOT_ALLOWED = "severity_not_allowed"
    """A content guardrail (``config/detection/guardrails.yaml``)."""
    OUTCOME_NOT_ALLOWED = "outcome_not_allowed"
    """A content guardrail (``config/detection/guardrails.yaml``)."""
    SCOPE_TOO_WIDE_FOR_ROLE = "scope_too_wide_for_role"
    """A content guardrail (``config/detection/guardrails.yaml``)."""
    TOO_MANY_ENTITIES = "too_many_entities"
    """A content guardrail (``config/detection/guardrails.yaml``)."""
    ROLE_CANNOT_CREATE = "role_cannot_create"
    """A content guardrail (``config/detection/guardrails.yaml``)."""
    TOO_MANY_ACTIVE = "too_many_active"
    """A content guardrail (``config/detection/guardrails.yaml``)."""
    TOO_MANY_ACTIVE_FOR_SOURCE = "too_many_active_for_source"
    """A content guardrail (``config/detection/guardrails.yaml``)."""
    RENEWAL_TOO_EARLY = "renewal_too_early"
    """A content guardrail (``config/detection/guardrails.yaml``)."""
    RENEWALS_EXHAUSTED = "renewals_exhausted"
    """A content guardrail (``config/detection/guardrails.yaml``)."""
    GUARDRAILS_UNAVAILABLE = "guardrails_unavailable"
    """No ``detection`` version is loaded: nothing is created, approved or renewed."""
    STATE_NOT_ALLOWED = "state_not_allowed"
    """409: the suppression's state does not allow this step (for example a decision on an
    active suppression without a pending renewal, or resuming an expired one)."""
    BINDING_MISMATCH = "binding_mismatch"
    """409: the decision names another revision, scope hash or preview hash than the one
    waiting (ADR 0017 CF-T15: an approval is never replayed onto another scope)."""
    RENEWAL_PENDING = "renewal_pending"
    """409: a renewal of this suppression already waits for its approvals."""
    NOT_THE_CREATOR = "not_the_creator"
    """403: only the creator withdraws a request."""
    END_NOT_ALLOWED = "end_not_allowed"
    """403: only the creator or a SOC lead ends a suppression."""
    REVIEWER_IS_CREATOR = "reviewer_is_creator"
    """403: the creator never resumes or ends their own suppression after a review (Q3)."""
    REVIEWER_LACKS_ROLE = "reviewer_lacks_role"
    """403: resuming, ending after a review and suspending all need ``soc_lead``."""
    ALREADY_FLAGGED = "already_flagged"
    """409: this match was flagged before; one flag starts one review."""


class SuppressionDetectionKey(ContractModel):
    """Which detection: at least one key; every key given must match (S2). Titles are
    compared after the intake's plain-text cleaning, case-insensitively."""

    category: Slug | None = None
    """Exact, as the normaliser gave it (``network-anomaly``)."""
    title: DetectionText | None = None
    """Exact, case-insensitive."""
    title_prefix: DetectionText | None = None
    """Case-insensitive prefix of at least 8 characters (SG11 checks the length)."""
    rule_id: Slug | None = None
    """Exact: the rule id of KNOTS Simple Detection (``vs-builtin-0002``)."""

    @property
    def empty(self) -> bool:
        return (
            self.category is None
            and self.title is None
            and self.title_prefix is None
            and self.rule_id is None
        )


class SuppressionScope(ContractModel):
    """The closed scope language of ADR 0025 S2. What it may cover beyond its shape (a kind,
    a severity, a tier-0 entity) is the guardrails', so a refusal names a reason code."""

    source_id: ConnectorId
    kinds: list[SignalKind] = Field(min_length=1, max_length=4)
    severities: list[SignalSeverity] = Field(min_length=1, max_length=5)
    detection: SuppressionDetectionKey
    entities: list[EntityId] = Field(default_factory=list, max_length=MAX_SCOPE_ENTITIES)
    """Canonical entity ids; a signal matches if it names one of them."""
    service_id: ServiceId | None = None
    """Instead of ``entities``: the hosts of one inventory service, read at match time."""

    @model_validator(mode="after")
    def _unique(self) -> Self:
        for name, values in (
            ("kinds", self.kinds),
            ("severities", self.severities),
            ("entities", self.entities),
        ):
            if len(set(values)) != len(values):
                msg = f"{name} are unique"
                raise ValueError(msg)
        return self

    @property
    def width(self) -> SuppressionWidth:
        """Derived, never chosen (S2)."""
        if self.entities:
            return SuppressionWidth.ENTITIES
        if self.service_id is not None:
            return SuppressionWidth.SERVICE
        return SuppressionWidth.SOURCE_RULE


class SuppressionCreate(ContractModel):
    """A request for a suppression, made from a signal or a ticket (``Suppress similar``)."""

    ticket_id: TicketId
    """The creating ticket: the suppression's home (SG12)."""
    reason: Reason
    scope: SuppressionScope
    outcome: SuppressionOutcome = SuppressionOutcome.SUPPRESS
    expires_at: datetime
    """Required (SG5): at most the role's ``maxDays`` after the activation."""


class Suppression(ContractModel):
    """One suppression and its state (S2). ``reason`` is shown as text, never as HTML."""

    id: SuppressionId
    revision: int = Field(ge=1)
    """1 at creation, +1 per renewal; approvals bind to the revision and its scope hash."""
    state: SuppressionState
    ticket_id: TicketId
    created_by: UserId
    created_at: datetime
    reason: Reason
    scope: SuppressionScope
    width: SuppressionWidth
    outcome: SuppressionOutcome
    starts_at: datetime | None = None
    """Set at the activation (the last approval); ``None`` while requested."""
    expires_at: datetime
    renewals: int = Field(default=0, ge=0)
    guardrails_version: GuardrailsVersion
    classification: Classification
    review_reason: SuppressionReviewReason | None = None
    ended_by: UserId | None = None
    ended_at: datetime | None = None
    end_reason: Reason | None = None
    reviewed_by: UserId | None = None
    """The SOC lead who last resumed or ended it after a review (Q3)."""
    reviewed_at: datetime | None = None
    review_note: Reason | None = None
    pending_revision: int | None = Field(default=None, ge=2)
    """A renewal that waits for its approvals (the record stays in force meanwhile)."""

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.width is not self.scope.width:
            msg = "the width is derived from the scope"
            raise ValueError(msg)
        if self.classification is Classification.CID:
            msg = "a suppression is never cid (SG6)"
            raise ValueError(msg)
        if self.state is SuppressionState.ACTIVE and self.starts_at is None:
            msg = "an active suppression has started"
            raise ValueError(msg)
        if self.starts_at is not None and self.expires_at <= self.starts_at:
            msg = "a suppression expires after it starts"
            raise ValueError(msg)
        if (self.review_reason is not None) != (self.state is SuppressionState.SUSPENDED):
            msg = "a suspended suppression, and only one, names its review reason"
            raise ValueError(msg)
        return self


Note = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=20, max_length=500),
    PlainLine,
]
"""A decision's or a review's note: plain text, never logged, never in a notification."""
MAX_PREVIEW_SIGNAL_IDS: Final = 50
PREVIEW_DAYS: Final = 30
UncheckedKey = Literal["category", "ruleId"]
"""Detection keys the stored signals do not carry: the preview cannot compare them, so its
counts are an upper bound for a scope that names one (the dialog says so)."""


class SuppressionNotificationKind(StrEnum):
    """``notifications.kind`` of the suppressions (ids only, never the reason, NFR-07)."""

    APPROVAL = "suppression_approval"
    """A request or renewal waits for the recipient's step (L2 analysts, SOC leads)."""
    EXPIRY = "suppression_expiry"
    """The creator's suppression expires in three days."""
    REVIEW = "suppression_review"
    """A suppression was suspended for review (the SOC leads)."""


class SuppressionPreviewRequest(ContractModel):
    """What ``Suppress similar`` asks before the request: the scope against 30 days of
    stored signals. A read: it writes nothing."""

    ticket_id: TicketId | None = Field(
        default=None, description="The creating ticket, when known: the refusals then name it."
    )
    scope: SuppressionScope
    outcome: SuppressionOutcome = SuppressionOutcome.SUPPRESS
    expires_at: AwareDatetime | None = Field(
        default=None, description="With it, the preview names the approval steps and refusals."
    )


class SuppressionPreviewCount(ContractModel):
    disposition: SignalDisposition
    """What the signal became when it arrived (``new``: it reached the triage list)."""
    count: int = Field(ge=0)


class SuppressionPreviewDay(ContractModel):
    day: date
    matched: int = Field(ge=0)
    by_disposition: list[SuppressionPreviewCount] = Field(default_factory=list, max_length=4)


class SuppressionPreview(ContractModel):
    """The last 30 days the scope would have matched: counts per day and disposition, and
    up to 50 signal ids the caller may read. Bounded by
    ``VIBESOAR_SUPPRESSIONS_PREVIEW_MAX_ROWS`` (``truncated``). The approvers see the stored
    copy and its hash; a decision binds to that hash."""

    since: AwareDatetime
    until: AwareDatetime
    rows_scanned: int = Field(ge=0)
    truncated: bool = False
    matched: int = Field(ge=0)
    max_per_day: int = Field(ge=0)
    days: list[SuppressionPreviewDay] = Field(default_factory=list, max_length=PREVIEW_DAYS + 1)
    canaries_skipped: int = Field(default=0, ge=0)
    """Canary signals are never suppressed (SG3), so they are not counted."""
    unchecked_keys: list[UncheckedKey] = Field(default_factory=list, max_length=2)
    signal_ids: list[Uuid] = Field(default_factory=list, max_length=MAX_PREVIEW_SIGNAL_IDS)
    approval_steps: list[SuppressionApprovalStep] = Field(default_factory=list, max_length=2)
    """The steps a request with this scope and expiry needs (empty without ``expiresAt``)."""
    refusals: list[SuppressionRefusalReason] = Field(default_factory=list, max_length=40)
    """What a request would be refused with now; empty when it fits."""
    preview_sha256: Sha256Hex
    """SHA-256 of the counts (``since``, ``until``, ``rowsScanned``, ``truncated``,
    ``matched``, ``days``): what an approval binds to."""

    @model_validator(mode="after")
    def _counts(self) -> Self:
        if sum(d.matched for d in self.days) != self.matched:
            msg = "the days add up to the matches"
            raise ValueError(msg)
        if self.until < self.since:
            msg = "a preview ends after it starts"
            raise ValueError(msg)
        return self


class SuppressionQuery(ContractModel):
    ticket_id: TicketId | None = None
    state: SuppressionState | None = None
    source_id: ConnectorId | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class SuppressionApprovalView(ContractModel):
    """One decision on a revision (``approvals``, subject ``suppression``)."""

    revision: int = Field(ge=1)
    step: SuppressionApprovalStep
    approver_id: UserId
    decision: ApprovalDecision
    note: str = Field(default="", max_length=500)
    decided_at: AwareDatetime


class SuppressionRevisionView(ContractModel):
    revision: int = Field(ge=1)
    scope_sha256: Sha256Hex
    preview_sha256: Sha256Hex | None = None
    expires_at: AwareDatetime
    guardrails_version: GuardrailsVersion
    requested_by: UserId
    requested_at: AwareDatetime
    approval_steps: list[SuppressionApprovalStep] = Field(min_length=1, max_length=2)
    preview: SuppressionPreview | None = None


class SuppressionMatchDay(ContractModel):
    """One day of matches, noted once on the creating ticket and chained into the audit
    trail by its digest (``suppression_match_days``, ADR 0025 S4)."""

    day: date
    suppressed: int = Field(default=0, ge=0)
    downgraded: int = Field(default=0, ge=0)
    joined_open_case: int = Field(default=0, ge=0)
    canary_not_suppressed: int = Field(default=0, ge=0)
    first_match_at: AwareDatetime
    last_match_at: AwareDatetime
    digest_sha256: Sha256Hex
    """SHA-256 of the day's sorted match ids."""
    noted_at: AwareDatetime


class SuppressionDetail(ContractModel):
    """``getSuppression``: the record, its revisions and decisions, and its days."""

    suppression: Suppression
    pending_revision: int | None = Field(
        default=None, ge=1, description="The revision that waits for its approvals."
    )
    revisions: list[SuppressionRevisionView] = Field(min_length=1, max_length=10)
    approvals: list[SuppressionApprovalView] = Field(default_factory=list, max_length=40)
    match_days: list[SuppressionMatchDay] = Field(default_factory=list, max_length=100)
    match_count: int = Field(default=0, ge=0)


class SuppressionMatchQuery(ContractModel):
    outcome: SuppressionMatchOutcome | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class SuppressionMatchRecord(ContractModel):
    """One match (``suppression_matches``), as the caller may read it (capped by its
    classification)."""

    id: int = Field(ge=1)
    suppression_id: SuppressionId
    revision: int = Field(ge=1)
    signal_id: Uuid | None = None
    """``None`` once the signal was purged (after 90 days); the match stays."""
    source_id: ConnectorId
    kind: SignalKind
    severity: SignalSeverity
    observed_at: AwareDatetime
    matched_at: AwareDatetime
    entity_ids: list[EntityId] = Field(default_factory=list, max_length=100)
    classification: Classification
    outcome: SuppressionMatchOutcome
    ticket_id: TicketId | None = None
    flagged: bool = False


class SuppressionDecision(ContractModel):
    """``decideSuppression``: one step of the waiting revision. The hashes are the ones the
    approver saw; another scope or preview is refused (``binding_mismatch``)."""

    revision: int = Field(ge=1)
    step: SuppressionApprovalStep
    decision: ApprovalDecision
    scope_sha256: Sha256Hex
    preview_sha256: Sha256Hex
    note: Annotated[str, Field(max_length=500), PlainLine] = ""


class SuppressionRenew(ContractModel):
    """A new revision with a new expiry, the same scope; approved like a creation."""

    expires_at: AwareDatetime


class SuppressionEnd(ContractModel):
    reason: Reason


class SuppressionWithdraw(ContractModel):
    """Withdraw a request, or a renewal that waits for its approvals."""

    note: Annotated[str, Field(max_length=500), PlainLine] = ""


class SuppressionReviewDecision(StrEnum):
    RESUME = "resume"
    END = "end"


class SuppressionReview(ContractModel):
    """A SOC lead other than the creator resumes or ends a suspended suppression, always
    with a note (Q3). Resuming keeps the expiry and needs the guardrails in force."""

    decision: SuppressionReviewDecision
    note: Note


class SuppressionSuspendAll(ContractModel):
    """The kill switch: every active suppression stops hiding at once."""

    reason: Reason
    dry_run: bool = Field(
        default=False,
        description="Name what would be suspended and change nothing (NFR-16): the "
        "confirmation shows the count before the SOC lead suspends.",
    )


class SuppressionSuspendAllResult(ContractModel):
    suspended_ids: list[SuppressionId] = Field(default_factory=list, max_length=1000)
    """The suppressions suspended, or with ``dryRun`` the ones a real call would suspend now."""
    dry_run: bool = False


class SuppressionFlag(ContractModel):
    """``flagSuppressionMatch``: "this one matters". Starts a review (suspended at once)."""

    note: Note


CONTEXT_DAYS: Final = 30
MAX_CONTEXT_ITEMS: Final = 200


class SuppressionContextQuery(ContractModel):
    ticket_id: TicketId
    """The work item (an incident) whose entities are looked up."""


class SuppressionContextItem(ContractModel):
    """N signals on one entity of the work item were suppressed by one suppression in the
    last 30 days (ADR 0025 S4, "where the analyst sees it")."""

    suppression_id: SuppressionId
    state: SuppressionState
    entity_id: EntityId
    count: int = Field(ge=1)
    last_matched_at: AwareDatetime


class SuppressionContext(ContractModel):
    """``getSuppressionContext``: the suppressed signals on the entities of a work item's
    signals, per suppression and entity, counts only. Only suppressions the caller may read
    are listed, and only matches within the caller's clearance are counted."""

    ticket_id: TicketId
    since: AwareDatetime
    until: AwareDatetime
    items: list[SuppressionContextItem] = Field(default_factory=list, max_length=MAX_CONTEXT_ITEMS)
    truncated: bool = False


class SuppressionEvidenceQuery(ContractModel):
    since: AwareDatetime
    until: AwareDatetime

    @model_validator(mode="after")
    def _window(self) -> Self:
        if self.until <= self.since:
            msg = "the window ends after it starts"
            raise ValueError(msg)
        return self


class SuppressionEvidenceItem(ContractModel):
    """One suppression for internal audit: who, why (by ticket), how wide, how long, who
    approved, what it hid. Ids, counts and dates only; the reason stays on the ticket."""

    id: SuppressionId
    ticket_id: TicketId
    state: SuppressionState
    created_by: UserId
    created_at: AwareDatetime
    source_id: ConnectorId
    width: SuppressionWidth
    outcome: SuppressionOutcome
    entity_count: int = Field(ge=0)
    starts_at: AwareDatetime | None = None
    expires_at: AwareDatetime
    renewals: int = Field(ge=0)
    guardrails_version: GuardrailsVersion
    approvals: list[SuppressionApprovalView] = Field(default_factory=list, max_length=40)
    review_count: int = Field(default=0, ge=0)
    suppressed: int = Field(default=0, ge=0)
    downgraded: int = Field(default=0, ge=0)
    joined_open_case: int = Field(default=0, ge=0)
    canary_not_suppressed: int = Field(default=0, ge=0)
    ended_by: UserId | None = None
    ended_at: AwareDatetime | None = None


class SuppressionEvidence(ContractModel):
    """``getSuppressionEvidence``: every suppression that was in force or requested in the
    window. Reading it writes one audit record (``suppression.evidence_read``)."""

    since: AwareDatetime
    until: AwareDatetime
    generated_at: AwareDatetime
    items: list[SuppressionEvidenceItem] = Field(default_factory=list, max_length=1000)
    truncated: bool = False
    report_sha256: Sha256Hex
