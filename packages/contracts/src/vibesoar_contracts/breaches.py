"""Personal-data breaches (ADR 0028): the assessment, the DPO's sign-off, the stored
authority drafts, the data-subject notices and the breach register.

> **Decision support, not legal advice.** KNOTS suggests, computes, drafts and records. A
> person decides. The vocabularies follow ADR 0028's reading of the FADP (SR 235.1), its
> ordinance (DSV, SR 235.11) and the GDPR; the bank's DPO and Legal check them.

A breach is a ticket of type ``data_breach`` (``SEC-PDB``, PD1), usually the child of the
incident that revealed it. Its assessment (PD2) is revised in place, every revision kept;
its hash binds the sign-off. Drafts and notices are stored with their hash, so four-eyes
approves something fixed (PD3). The recipient list of a notice never enters KNOTS: only
the channel, the count, the time and the mailing's reference (Q3 A). Completeness (the
documentation of GDPR Art. 33(5) and DSV Art. 15(4), PD4) is a code check of
``vibesoar_api.breaches``; these models only refuse what is never valid.
"""

import re
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Final, Self

from pydantic import AfterValidator, AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.compliance import DeadlineDispensation, DeadlineKind
from vibesoar_contracts.compliance import DispensationGround as DispensationGround
from vibesoar_contracts.compliance import SubjectInformation as SubjectInformation
from vibesoar_contracts.enums import (
    ApprovalDecision,
    AssessmentStatus,
    Classification,
    Priority,
    TicketType,
)
from vibesoar_contracts.ids import (
    GroupId,
    Sha256Hex,
    Slug,
    TicketId,
    UserId,
    Uuid,
    ticket_type_for_id,
)
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked
from vibesoar_contracts.tickets import MAX_MARKDOWN
from vibesoar_contracts.workflows import workflow_for

BREACH_TICKET_ID_PATTERN: Final = r"^SEC-PDB-[0-9]{4,9}$"
BreachTicketId = Annotated[str, StringConstraints(pattern=BREACH_TICKET_ID_PATTERN)]
"""A ``data_breach`` ticket, for example ``SEC-PDB-48301``."""

VocabularyId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,63}$")]
"""An entry of a closed vocabulary of the ``privacy`` configuration (data categories,
likely harms), for example ``account_financial``."""

ControllerId = Slug
"""A controller of ``privacy`` (PD6), for example ``example-privatbank-ag``."""

MAX_COUNT: Final = 1_000_000_000
MAX_VOCABULARY: Final = 64
MAX_NOTE: Final = 2000
MAX_REFERENCE: Final = 200
MAX_LINE: Final = 300

_LINE_RE = re.compile(r"^[^\x00-\x1f\x7f-\x9f]*$")


def _one_line(value: str) -> str:
    """No control character: a validator, not a schema ``pattern``, so the generated zod
    schemas carry no control-character regular expression (as ``Justification``)."""
    if _LINE_RE.match(value) is None:
        msg = "plain text on one line, without control characters"
        raise ValueError(msg)
    return value


PlainLine = Annotated[str, AfterValidator(_one_line)]


def _unique(values: list[str], what: str) -> None:
    if len(set(values)) != len(values):
        msg = f"{what} must be unique"
        raise ValueError(msg)


def _breach_ticket(ticket_id: str) -> None:
    if ticket_type_for_id(ticket_id) is not TicketType.DATA_BREACH:
        msg = "a breach is a data_breach ticket (SEC-PDB)"
        raise ValueError(msg)


class BreachSignal(StrEnum):
    """The compliance signals a breach assessment gives (PD2, PD5). The regimes of the
    privacy family (``fadp-art24``, ``gdpr-art33``, ``gdpr-art34``) map them to criteria in
    data (NFR-13); they come from the assessment, never from the entity graph."""

    PERSONAL_DATA_AFFECTED = "personal_data_affected"
    """At least one data category is assessed."""
    SENSITIVE_DATA_AFFECTED = "sensitive_data_affected"
    """A category of FADP Art. 5 let. c or GDPR Art. 9 and 10 (``special_category``,
    ``criminal_proceedings``, ``health``, ``social_assistance``, ...), as the ``privacy``
    configuration marks them."""
    RISK_PRESENT = "risk_present"
    """The confirmed rating is ``risk`` or ``high`` (GDPR Art. 33(1): not "unlikely")."""
    RISK_HIGH = "risk_high"
    """The confirmed rating is ``high`` (FADP Art. 24(1), GDPR Art. 34(1))."""
    CONTROLLER_CH = "controller_ch"
    """The breach's controller is Swiss (FADP)."""
    CONTROLLER_EU = "controller_eu"
    """The breach's controller is in an EU member state (GDPR)."""
    SUBJECT_INFORMATION_NEEDED = "subject_information_needed"
    """``subjectInformationNeeded`` is ``yes`` (FADP Art. 24(4), GDPR Art. 34(1))."""


class BreachType(StrEnum):
    """FADP Art. 5 let. h, GDPR Art. 4(12): loss of confidentiality, integrity or
    availability of personal data."""

    CONFIDENTIALITY = "confidentiality"
    INTEGRITY = "integrity"
    AVAILABILITY = "availability"


class SubjectCategory(StrEnum):
    """The categories of data subjects (DSV Art. 15(1)(d), GDPR Art. 33(3)(a))."""

    CLIENTS = "clients"
    PROSPECTS = "prospects"
    EMPLOYEES = "employees"
    APPLICANTS = "applicants"
    COUNTERPARTIES = "counterparties"
    OTHER = "other"


class Jurisdiction(StrEnum):
    """Where the data subjects are: Switzerland, an EU member state (ISO 3166-1 alpha-2),
    or elsewhere."""

    CH = "CH"
    AT = "AT"
    BE = "BE"
    BG = "BG"
    CY = "CY"
    CZ = "CZ"
    DE = "DE"
    DK = "DK"
    EE = "EE"
    ES = "ES"
    FI = "FI"
    FR = "FR"
    GR = "GR"
    HR = "HR"
    HU = "HU"
    IE = "IE"
    IT = "IT"
    LT = "LT"
    LU = "LU"
    LV = "LV"
    MT = "MT"
    NL = "NL"
    PL = "PL"
    PT = "PT"
    RO = "RO"
    SE = "SE"
    SI = "SI"
    SK = "SK"
    OTHER = "other"


EU_MEMBER_STATES: Final = frozenset(j for j in Jurisdiction if j not in {"CH", "other"})
"""The 27 member states (GDPR applies to a controller established in one)."""


class DataProtection(StrEnum):
    """Whether the data were unintelligible to the attacker (FDPIC §1.6, GDPR Art. 34(3)(a))."""

    ENCRYPTED_KEY_SAFE = "encrypted_key_safe"
    ENCRYPTED_KEY_EXPOSED = "encrypted_key_exposed"
    PSEUDONYMISED = "pseudonymised"
    NONE = "none"


class RiskLevel(StrEnum):
    """``likelihood`` and ``severity`` of the bank's risk method (PD2)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class BreachRiskRating(StrEnum):
    """GDPR Art. 33(1) "unlikely to result in a risk", Art. 34(1) and FADP Art. 24(1)
    "high risk"."""

    UNLIKELY = "unlikely"
    RISK = "risk"
    HIGH = "high"


class NoticeChannel(StrEnum):
    """How the bank's client communication sent a notice; KNOTS never sends it (Q3 A)."""

    LETTER = "letter"
    E_BANKING_MESSAGE = "e_banking_message"
    EMAIL = "email"
    PUBLIC_ANNOUNCEMENT = "public_announcement"


class NoticeSection(StrEnum):
    """The sections every data-subject notice has (DSV Art. 15(3), GDPR Art. 34(2)); a
    notice missing one is never approved (``notice_section_missing``)."""

    BREACH_TYPE = "breach_type"
    CONSEQUENCES = "consequences"
    MEASURES = "measures"
    """The measures taken, and what the person can do."""
    CONTACT = "contact"


class BreachApprovalStatus(StrEnum):
    """Where a sign-off, a draft or a notice stands in its four-eyes."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    LAPSED = "lapsed"
    """Bound to a revision or text that changed since; kept in history, never used."""


class DocumentationPart(StrEnum):
    """What complete documentation names (PD4; GDPR Art. 33(5), DSV Art. 15(4)): the facts,
    the effects and the remedial action. ``documentation_incomplete`` lists the missing ones."""

    BREACH_TYPES = "breach_types"
    DATA_CATEGORIES = "data_categories"
    SUBJECT_CATEGORIES = "subject_categories"
    SUBJECTS_APPROX = "subjects_approx"
    RECORDS_APPROX = "records_approx"
    CONSEQUENCES = "consequences"
    RISK_RATING = "risk_rating"
    RATIONALE = "rationale"
    MEASURES = "measures"


class BreachExportFormat(StrEnum):
    JSONL = "jsonl"
    CSV = "csv"


class BreachController(ContractModel):
    """A controller of the ``privacy`` configuration (PD1, PD6): it decides which regimes
    can apply and whose DPO team signs off."""

    id: ControllerId
    name: str = Field(min_length=1, max_length=200)
    jurisdiction: Jurisdiction
    dpo_team_id: GroupId

    @model_validator(mode="after")
    def _a_controller_jurisdiction(self) -> Self:
        if self.jurisdiction is Jurisdiction.OTHER:
            msg = "a controller is Swiss or established in an EU member state (PRV1)"
            raise ValueError(msg)
        return self


MAX_LABEL: Final = 200
MAX_GUIDANCE: Final = 2000
MAX_CONTROLLERS: Final = 16
MAX_TEMPLATES: Final = 16


class BreachVocabularyEntry(ContractModel):
    """An entry of a closed vocabulary of the ``privacy`` configuration (likely harms), with
    its label as the configuration names it."""

    id: VocabularyId
    label: str = Field(min_length=1, max_length=MAX_LABEL)


class BreachDataCategory(BreachVocabularyEntry):
    """A data category (DSV Art. 15(1)(c), GDPR Art. 33(3)(a)). ``sensitive``: FADP Art. 5
    let. c, GDPR Art. 9 and 10; ``clientIdentifying``: naming it makes the breach ``cid``."""

    sensitive: bool = False
    client_identifying: bool = False


class BreachSubjectCategoryEntry(ContractModel):
    """A category of data subjects with its label (DSV Art. 15(1)(d))."""

    id: SubjectCategory
    label: str = Field(min_length=1, max_length=MAX_LABEL)


class BreachRatingFloor(ContractModel):
    """A floor of the bank's risk method: when the assessment names one of ``categories``,
    the severity is at least ``severity``. ``floor_<id>`` is a ``suggestionInputs`` entry."""

    id: VocabularyId
    categories: list[VocabularyId] = Field(min_length=1, max_length=MAX_VOCABULARY)
    severity: RiskLevel
    why: str | None = Field(default=None, max_length=MAX_LABEL)


class BreachTemplateSection(ContractModel):
    section: NoticeSection
    heading: str = Field(min_length=1, max_length=MAX_LABEL)
    guidance: str = Field(min_length=1, max_length=MAX_GUIDANCE)


class BreachNoticeTemplate(ContractModel):
    """A data-subject notice template (PD3): the sections a notice is written in."""

    id: Slug
    name: str = Field(min_length=1, max_length=MAX_LABEL)
    sections: list[BreachTemplateSection] = Field(max_length=len(NoticeSection))


class BreachVocabularies(ContractModel):
    """``getBreachVocabularies``: what the ``privacy`` version in force offers the breach
    pages (PD2, PD3, PD6): the controllers, the vocabularies with their labels, the floors
    of the risk method (to explain ``suggestionInputs``) and the notice templates. Content
    of the configuration, never business data; ``validated: false`` is a demo example."""

    validated: bool
    controllers: list[BreachController] = Field(min_length=1, max_length=MAX_CONTROLLERS)
    data_categories: list[BreachDataCategory] = Field(min_length=1, max_length=MAX_VOCABULARY)
    subject_categories: list[BreachSubjectCategoryEntry] = Field(
        min_length=1, max_length=len(SubjectCategory)
    )
    likely_harms: list[BreachVocabularyEntry] = Field(
        default_factory=list, max_length=MAX_VOCABULARY
    )
    rating_floors: list[BreachRatingFloor] = Field(default_factory=list, max_length=32)
    notice_templates: list[BreachNoticeTemplate] = Field(min_length=1, max_length=MAX_TEMPLATES)
    retention_years: int = Field(ge=1, le=100)


class BreachCreate(ContractModel):
    """``createBreach``: a breach of one controller, from the ticket that revealed it or
    stand-alone. Routed to the controller's DPO team. ``discoveredAt`` is when the
    controller became aware (PD1): never after the creation, never before the parent's
    own ``discoveredAt`` (code)."""

    controller_id: ControllerId
    parent_id: TicketId | None = None
    title: PlainLine = Field(min_length=1, max_length=MAX_LINE)
    discovered_at: AwareDatetime
    discovered_rationale: PlainLine = Field(
        min_length=1, max_length=MAX_LINE, description="Why this is the moment of awareness."
    )
    priority: Priority | None = Field(
        default=None, description="Absent: the routing's priority for the controller."
    )
    classification: Classification = Field(
        default=Classification.CONFIDENTIAL,
        description="``confidential`` or ``cid``, never ``internal`` (PD1).",
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.classification is Classification.INTERNAL:
            msg = "a breach is confidential or cid"
            raise ValueError(msg)
        if self.parent_id is not None and (
            ticket_type_for_id(self.parent_id) is TicketType.DATA_BREACH
        ):
            msg = "a breach is never the child of another breach"
            raise ValueError(msg)
        return self


class BreachDiscoveredCorrection(ContractModel):
    """``correctBreachDiscoveredAt``: asks for a later change of a breach's ``discoveredAt``,
    to an **earlier** time only, with a reason (PD1). It applies once another member of the
    controller's DPO team approves it (four-eyes, NFR-05, AN-060); the clocks then run from
    the earlier time."""

    discovered_at: AwareDatetime
    reason: PlainLine = Field(min_length=20, max_length=500)


MAX_REASON: Final = 500
MAX_DISCOVERY_RECORDS: Final = 100
"""At most this many corrections and requests in ``getBreachDiscovery``."""


class BreachDiscoveryRequest(ContractModel):
    """A requested correction of awareness (approval subject ``breach_discovery``), bound to
    its hash: SHA-256 of the canonical JSON of ``{ticketId, previousAt, discoveredAt,
    reason}``. ``lapsed`` once the awareness moved away from ``previousAt`` or the breach
    closed. ``reason`` reads ``[CID masked]`` on a ``cid`` breach without need-to-know."""

    id: Uuid
    previous_at: AwareDatetime
    discovered_at: AwareDatetime
    reason: str = Field(min_length=1, max_length=MAX_REASON)
    sha256: Sha256Hex
    status: BreachApprovalStatus
    requested_by: UserId
    requested_at: AwareDatetime
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None
    note: str = Field(default="", max_length=MAX_NOTE)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.discovered_at >= self.previous_at:
            msg = "a correction moves awareness earlier only"
            raise ValueError(msg)
        decided = self.status in {BreachApprovalStatus.APPROVED, BreachApprovalStatus.REJECTED}
        if decided != (self.decided_by is not None):
            msg = "decidedBy is set exactly for a decided request"
            raise ValueError(msg)
        if self.decided_at is not None and not decided:
            msg = "decidedAt is set only for a decided request"
            raise ValueError(msg)
        if self.decided_by is not None and self.decided_by == self.requested_by:
            msg = "the requester never approves their own correction"
            raise ValueError(msg)
        return self


class BreachDiscoveryCorrection(ContractModel):
    """A correction of awareness as applied: the time before and after, the reason, who asked
    and who approved it (``approvedBy`` absent for a correction applied before AN-060)."""

    previous_at: AwareDatetime
    corrected_at: AwareDatetime
    reason: str = Field(min_length=1, max_length=MAX_REASON)
    requested_by: UserId
    approved_by: UserId | None = None
    applied_at: AwareDatetime | None = Field(
        description="``null`` exactly where the discovery's ``maskedFields`` names "
        "``corrections.appliedAt`` (AN-107)."
    )

    @model_validator(mode="after")
    def _four_eyes(self) -> Self:
        if self.approved_by is not None and self.approved_by == self.requested_by:
            msg = "the requester never approves their own correction"
            raise ValueError(msg)
        return self


MIN_DELAY_REASON: Final = 20
MAX_DELAY_REASON: Final = 2000


class BreachDelayReasonCreate(ContractModel):
    """``giveBreachDelayReason`` (AN-081): the reasons for the delay of a submission sent on
    time that is late now, because a correction of awareness (or a ``compliance`` version
    with a shorter rule) put its due time before it. Bound to the due time the person saw
    (``dueAt``, 409 ``due_moved`` when it moved since). Append-only: the submission never
    changes, a later reason never replaces an earlier one."""

    submission_id: Uuid
    due_at: AwareDatetime
    reason: str = Field(min_length=MIN_DELAY_REASON, max_length=MAX_DELAY_REASON)


class BreachDelayReason(ContractModel):
    """A reason given after the sending (AN-081): the due time it explains, its SHA-256 (of
    the canonical JSON of ``{ticketId, submissionId, dueAt, reason}``), who gave it and
    when, and ``correctedAt``, the awareness of the correction in force when it was given
    (absent when none was). ``reason`` reads ``[CID masked]`` on a ``cid`` breach without
    need-to-know."""

    id: Uuid
    due_at: AwareDatetime
    reason: str = Field(min_length=1, max_length=MAX_DELAY_REASON)
    sha256: Sha256Hex
    given_by: UserId
    given_at: AwareDatetime
    corrected_at: AwareDatetime | None = None


class BreachLateSubmission(ContractModel):
    """A submission that met a legal deadline (``statutory``) and was sent without reasons
    for a delay, as it was on time then, and is late now (``late``) or has reasons given
    afterwards (AN-081). ``reasonMissing``: late, and no reason given for this due time or
    an earlier one; closing the breach waits for it (``delay_reason_missing``). Computed
    from the clocks and the reasons, never stored. ``reasons``: newest first."""

    submission_id: Uuid
    regime_id: Slug
    rule_id: Slug
    submitted_at: AwareDatetime
    due_at: AwareDatetime
    late: bool
    reason_missing: bool
    reasons: list[BreachDelayReason] = Field(default_factory=list, max_length=MAX_DISCOVERY_RECORDS)

    @model_validator(mode="after")
    def _missing_only_when_late(self) -> Self:
        if self.reason_missing and not self.late:
            msg = "a reason is missing only for a late submission"
            raise ValueError(msg)
        return self


class BreachDiscoveryMaskedField(StrEnum):
    """What ``getBreachDiscovery`` masks on a ``cid`` breach without need to know (NFR-07,
    :mod:`vibesoar_contracts.masked`): the rationale, every correction's and request's
    reason, every decided request's note that has one, and every reason for a delay given
    after the sending (AN-081). Where the breach's ``updatedAt`` or ``closedAt`` is masked
    for the reader, also when each request was decided and each correction applied
    (``null``, AN-107): a decided correction moves the breach's ``updatedAt`` in the same
    instant. Each list is withheld as a whole; it keeps its times only where the reader
    decided every one of them: their own acts."""

    DISCOVERED_RATIONALE = "discoveredRationale"
    CORRECTIONS_REASON = "corrections.reason"
    REQUESTS_REASON = "requests.reason"
    REQUESTS_NOTE = "requests.note"
    LATE_SUBMISSIONS_REASONS_REASON = "lateSubmissions.reasons.reason"
    REQUESTS_DECIDED_AT = "requests.decidedAt"
    CORRECTIONS_APPLIED_AT = "corrections.appliedAt"


class BreachDiscovery(ContractModel):
    """``getBreachDiscovery``: when the controller became aware (the anchor of every clock
    that counts from awareness), why, the corrections applied (oldest first), the
    requests (newest first, at most 100) and the submissions late without reasons sent
    with them (AN-081). A sensitive read; the rationale and the reasons read ``[CID
    masked]`` on a ``cid`` breach without need-to-know."""

    ticket_id: BreachTicketId
    discovered_at: AwareDatetime
    discovered_rationale: str = Field(min_length=1, max_length=MAX_LINE)
    corrections: list[BreachDiscoveryCorrection] = Field(
        default_factory=list, max_length=MAX_DISCOVERY_RECORDS
    )
    requests: list[BreachDiscoveryRequest] = Field(
        default_factory=list, max_length=MAX_DISCOVERY_RECORDS
    )
    late_submissions: list[BreachLateSubmission] = Field(
        default_factory=list, max_length=MAX_DISCOVERY_RECORDS
    )
    masked_fields: list[BreachDiscoveryMaskedField] = Field(
        default_factory=list,
        max_length=len(BreachDiscoveryMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> Self:
        unique_masked(self.masked_fields)
        if BreachDiscoveryMaskedField.CORRECTIONS_REASON in self.masked_fields and (
            not self.corrections
        ):
            msg = "corrections.reason is masked only where there is a correction"
            raise ValueError(msg)
        if BreachDiscoveryMaskedField.REQUESTS_REASON in self.masked_fields and not self.requests:
            msg = "requests.reason is masked only where there is a request"
            raise ValueError(msg)
        if BreachDiscoveryMaskedField.LATE_SUBMISSIONS_REASONS_REASON in self.masked_fields and (
            not any(s.reasons for s in self.late_submissions)
        ):
            msg = "lateSubmissions.reasons.reason is masked only where a reason was given"
            raise ValueError(msg)
        named = set(self.masked_fields)
        applied_withheld = BreachDiscoveryMaskedField.CORRECTIONS_APPLIED_AT in named
        if applied_withheld and not self.corrections:
            msg = "corrections.appliedAt is withheld only where there is a correction"
            raise ValueError(msg)
        if any((c.applied_at is None) != applied_withheld for c in self.corrections):
            msg = "every correction's appliedAt is null exactly where maskedFields names it"
            raise ValueError(msg)
        decided = [r for r in self.requests if r.decided_by is not None]
        decided_withheld = BreachDiscoveryMaskedField.REQUESTS_DECIDED_AT in named
        if decided_withheld and not decided:
            msg = "requests.decidedAt is withheld only where a request was decided"
            raise ValueError(msg)
        if any((r.decided_at is None) != decided_withheld for r in decided):
            msg = "every decided request's decidedAt is null exactly where maskedFields names it"
            raise ValueError(msg)
        return self


class ApproximateCount(ContractModel):
    """A number, or a range, "approximate" in both texts (DSV Art. 15(1)(c)-(d), GDPR
    Art. 33(3)(a)). ``estimate`` stays true until the number is confirmed."""

    min: int = Field(ge=0, le=MAX_COUNT)
    max: int = Field(ge=0, le=MAX_COUNT)
    estimate: bool = True

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.min > self.max:
            msg = "min is above max"
            raise ValueError(msg)
        return self


class ProcessorReport(ContractModel):
    """A processor's report of the breach (FADP Art. 24(3), GDPR Art. 33(2)); its time is
    the controller's awareness for such a breach (PD1)."""

    name: PlainLine = Field(min_length=1, max_length=200)
    notified_at: AwareDatetime


class BreachAssessmentContent(ContractModel):
    """The fields of PD2, as they are documented (DSV Art. 15(1), GDPR Art. 33(3)). Free
    text is plain language; categories and counts, never names, account numbers or CID.
    An empty list or ``null`` is "not assessed yet": completeness is a code check."""

    breach_types: list[BreachType] = Field(default_factory=list, max_length=len(BreachType))
    occurred_from: AwareDatetime | None = None
    occurred_to: AwareDatetime | None = None
    data_categories: list[VocabularyId] = Field(default_factory=list, max_length=MAX_VOCABULARY)
    subject_categories: list[SubjectCategory] = Field(
        default_factory=list, max_length=len(SubjectCategory)
    )
    subjects_approx: ApproximateCount | None = None
    records_approx: ApproximateCount | None = None
    subject_jurisdictions: list[Jurisdiction] = Field(
        default_factory=list, max_length=len(Jurisdiction)
    )
    processor: ProcessorReport | None = None
    data_protected: DataProtection | None = None
    consequences_md: str = Field(default="", max_length=MAX_MARKDOWN)
    likely_harms: list[VocabularyId] = Field(default_factory=list, max_length=MAX_VOCABULARY)
    measures_md: str = Field(default="", max_length=MAX_MARKDOWN)
    likelihood: RiskLevel | None = None
    severity: RiskLevel | None = None
    risk_rating: BreachRiskRating | None = Field(
        default=None,
        description="Confirmed by a person. Below the suggestion only with the rationale, "
        "and the DPO signs it off (PD2, PD3).",
    )
    subject_information_needed: SubjectInformation | None = None
    subject_information_ground: DispensationGround | None = Field(
        default=None, description="Exactly when ``subjectInformationNeeded`` is ``dispensed``."
    )
    rationale_md: str = Field(min_length=1, max_length=MAX_MARKDOWN)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _unique([t.value for t in self.breach_types], "breachTypes")
        _unique(self.data_categories, "dataCategories")
        _unique([c.value for c in self.subject_categories], "subjectCategories")
        _unique([j.value for j in self.subject_jurisdictions], "subjectJurisdictions")
        _unique(self.likely_harms, "likelyHarms")
        if (
            self.occurred_from is not None
            and self.occurred_to is not None
            and self.occurred_from > self.occurred_to
        ):
            msg = "occurredFrom is after occurredTo"
            raise ValueError(msg)
        dispensed = self.subject_information_needed is SubjectInformation.DISPENSED
        if dispensed != (self.subject_information_ground is not None):
            msg = "a ground is given exactly when subject information is dispensed"
            raise ValueError(msg)
        return self


class BreachAssessmentUpdate(ContractModel):
    """``updateBreachAssessment``: the whole content, against the revision the caller saw
    (``0`` for the first). Another revision in between answers ``409``: nothing is lost
    silently, and a sign-off never covers what its signer did not see."""

    base_revision: int = Field(ge=0)
    content: BreachAssessmentContent


class BreachSignOff(ContractModel):
    """The DPO's sign-off of one revision (PD3, approval subject ``breach_assessment``,
    step ``dpo``), bound to the revision's hash. A later edit makes it ``lapsed``."""

    revision: int = Field(ge=1)
    sha256: Sha256Hex
    status: BreachApprovalStatus
    requested_by: UserId
    requested_at: AwareDatetime
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None
    note: str = Field(default="", max_length=MAX_NOTE)

    @model_validator(mode="after")
    def _decided(self) -> Self:
        decided = self.status in {BreachApprovalStatus.APPROVED, BreachApprovalStatus.REJECTED}
        if decided != (self.decided_by is not None):
            msg = "decidedBy is set exactly for a decided sign-off"
            raise ValueError(msg)
        if self.decided_at is not None and not decided:
            msg = "decidedAt is set only for a decided sign-off"
            raise ValueError(msg)
        if self.decided_by is not None and self.decided_by == self.requested_by:
            msg = "the requester never signs off"
            raise ValueError(msg)
        return self


class BreachAssessmentMaskedField(StrEnum):
    """What ``getBreachAssessment`` masks on a ``cid`` breach without need to know
    (NFR-07, :mod:`vibesoar_contracts.masked`). Where the breach's ``updatedAt`` or
    ``closedAt`` is masked for the reader, also when the revision was saved and the sign-off
    decided (``null``, AN-107): saving an assessment and signing it off move the breach's
    ``updatedAt`` in the same instant. The editor's and the signer's own read keeps theirs."""

    CONTENT_CONSEQUENCES_MD = "content.consequencesMd"
    CONTENT_MEASURES_MD = "content.measuresMd"
    CONTENT_RATIONALE_MD = "content.rationaleMd"
    SIGN_OFF_NOTE = "signOff.note"
    SIGN_OFF_DECIDED_AT = "signOff.decidedAt"
    ASSESSED_AT = "assessedAt"


class BreachAssessment(ContractModel):
    """``getBreachAssessment``: the current revision with its hash, the suggestion of the
    bank's risk method (the active ``privacy`` version) and the hints from the graph."""

    ticket_id: BreachTicketId
    controller_id: ControllerId
    revision: int = Field(ge=1)
    sha256: Sha256Hex
    """Of the canonical JSON of ``content`` (``vibesoar_api.breaches``)."""
    content: BreachAssessmentContent
    assessed_by: UserId
    """The last editor: never the signer (PD3)."""
    assessed_at: AwareDatetime | None
    """When the revision was saved; ``null`` exactly where ``maskedFields`` names it
    (AN-107)."""
    suggested_rating: BreachRiskRating | None = Field(
        default=None,
        description="The matrix and floors of ``privacy``; absent until "
        "``likelihood`` and ``severity`` are set.",
    )
    suggestion_inputs: list[VocabularyId] = Field(
        default_factory=list,
        max_length=MAX_VOCABULARY,
        description="What produced the suggestion: the matrix cell and the floors applied.",
    )
    suggested_data_categories: list[VocabularyId] = Field(
        default_factory=list,
        max_length=MAX_VOCABULARY,
        description="Hints from the signals of the parent's graph (``credential_theft`` "
        "suggests ``credentials``); never applied without a person.",
    )
    suggested_jurisdictions: list[Jurisdiction] = Field(
        default_factory=list, max_length=len(Jurisdiction)
    )
    sign_off: BreachSignOff | None = None
    masked_fields: list[BreachAssessmentMaskedField] = Field(
        default_factory=list,
        max_length=len(BreachAssessmentMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> Self:
        unique_masked(self.masked_fields)
        if BreachAssessmentMaskedField.SIGN_OFF_NOTE in self.masked_fields and (
            self.sign_off is None
        ):
            msg = "signOff.note is masked only on a sign-off"
            raise ValueError(msg)
        decided = self.sign_off is not None and self.sign_off.decided_by is not None
        time_missing = decided and self.sign_off is not None and self.sign_off.decided_at is None
        if time_missing != (BreachAssessmentMaskedField.SIGN_OFF_DECIDED_AT in self.masked_fields):
            msg = "signOff.decidedAt of a decided sign-off is null exactly where it is named"
            raise ValueError(msg)
        if (self.assessed_at is None) != (
            BreachAssessmentMaskedField.ASSESSED_AT in self.masked_fields
        ):
            msg = "assessedAt is null exactly where maskedFields names it"
            raise ValueError(msg)
        return self


class BreachSignOffRequest(ContractModel):
    """``requestBreachSignOff``: the revision and hash the assessor asks the DPO to sign."""

    revision: int = Field(ge=1)
    sha256: Sha256Hex


class BreachDecision(ContractModel):
    """A four-eyes decision on a sign-off, a draft or a notice. ``sha256`` is the hash the
    decider reviewed: another one answers ``409`` (the subject changed)."""

    decision: ApprovalDecision
    sha256: Sha256Hex
    note: str = Field(default="", max_length=MAX_NOTE)


class BreachDraftCreate(ContractModel):
    """``createBreachDraft``: a notification to the authority of one regime's rule, written
    from the assessment. Stored with its hash; CID removed, and refused if a CID pattern
    remains. KNOTS never submits it (NFR-02)."""

    regime_id: Slug
    rule_id: Slug
    text_md: str = Field(min_length=1, max_length=MAX_MARKDOWN)


MAX_BREACH_RECORDS: Final = 100
"""``listBreachDrafts`` and ``listBreachNotices`` answer at most this many, newest first."""


def _decision_time(
    status: BreachApprovalStatus,
    decided_by: str | None,
    decided_at: datetime | None,
    *,
    withheld: bool,
    what: str,
) -> None:
    """A decided draft or notice names its decider, and when, unless ``maskedFields``
    withholds the time (AN-107); an undecided one names neither."""
    decided = status in {BreachApprovalStatus.APPROVED, BreachApprovalStatus.REJECTED}
    if decided != (decided_by is not None):
        msg = f"decidedBy is set exactly for a decided {what}"
        raise ValueError(msg)
    if withheld and not decided:
        msg = f"decidedAt is withheld only on a decided {what}"
        raise ValueError(msg)
    if decided and (decided_at is None) != withheld:
        msg = f"decidedAt of a decided {what} is null exactly where maskedFields names it"
        raise ValueError(msg)
    if not decided and decided_at is not None:
        msg = f"decidedAt is set only for a decided {what}"
        raise ValueError(msg)


class BreachDraftMaskedField(StrEnum):
    """What a draft masks on a ``cid`` breach without need to know (NFR-07,
    :mod:`vibesoar_contracts.masked`). Where the breach's ``updatedAt`` or ``closedAt`` is
    masked for the reader, also when it was decided (``null``, AN-107), except for its
    decider: a decision can be the breach's last change, so its time can be the masked
    ``updatedAt``."""

    TEXT_MD = "textMd"
    DECIDED_AT = "decidedAt"


class BreachDraft(ContractModel):
    """A stored authority draft (``createBreachDraft``, ``listBreachDrafts``): on a ``cid``
    breach without need-to-know ``textMd`` reads ``[CID masked]``."""

    id: Uuid
    ticket_id: BreachTicketId
    regime_id: Slug
    rule_id: Slug
    text_md: str = Field(max_length=MAX_MARKDOWN)
    sha256: Sha256Hex
    cid_removed: bool
    assessment_revision: int = Field(
        ge=1,
        description="The assessment revision it was written from; a later revision makes "
        "an undecided or approved one ``lapsed``.",
    )
    author_id: UserId
    created_at: AwareDatetime
    status: BreachApprovalStatus
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None
    masked_fields: list[BreachDraftMaskedField] = Field(
        default_factory=list,
        max_length=len(BreachDraftMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _four_eyes(self) -> Self:
        unique_masked(self.masked_fields)
        _decision_time(
            self.status,
            self.decided_by,
            self.decided_at,
            withheld=BreachDraftMaskedField.DECIDED_AT in self.masked_fields,
            what="draft",
        )
        if self.decided_by is not None and self.decided_by == self.author_id:
            msg = "the author never approves their own draft"
            raise ValueError(msg)
        return self


class BreachNoticeSectionText(ContractModel):
    section: NoticeSection
    text_md: str = Field(min_length=1, max_length=MAX_MARKDOWN)


class BreachNoticeCreate(ContractModel):
    """``createBreachNotice``: a notice to the data subjects from a template of the
    ``privacy`` configuration. A missing section is stored, and never approved."""

    template_id: Slug
    sections: list[BreachNoticeSectionText] = Field(min_length=1, max_length=len(NoticeSection))

    @model_validator(mode="after")
    def _once(self) -> Self:
        _unique([s.section.value for s in self.sections], "sections")
        return self


class BreachNoticeSent(ContractModel):
    """``recordBreachNoticeSent``: what the bank's client communication confirmed. Never the
    recipients (data minimisation, Q3 A): the count only."""

    channel: NoticeChannel
    recipient_count: int = Field(ge=1, le=MAX_COUNT)
    sent_at: AwareDatetime
    mailing_reference: PlainLine = Field(min_length=1, max_length=MAX_REFERENCE)


class BreachNoticeMaskedField(StrEnum):
    """What a notice masks on a ``cid`` breach without need to know (NFR-07,
    :mod:`vibesoar_contracts.masked`): the text of every section, the mailing reference.
    Where the breach's ``updatedAt`` or ``closedAt`` is masked for the reader, also when it
    was decided (``null``, AN-107), except for its decider: a decision can be the breach's
    last change, so its time can be the masked ``updatedAt``."""

    SECTIONS_TEXT_MD = "sections.textMd"
    SENT_MAILING_REFERENCE = "sent.mailingReference"
    DECIDED_AT = "decidedAt"


class BreachNotice(ContractModel):
    """A data-subject notice (``createBreachNotice``, ``listBreachNotices``): on a ``cid``
    breach without need-to-know the sections' text and the mailing reference read
    ``[CID masked]``."""

    id: Uuid
    ticket_id: BreachTicketId
    template_id: Slug
    sections: list[BreachNoticeSectionText] = Field(min_length=1, max_length=len(NoticeSection))
    sha256: Sha256Hex
    assessment_revision: int = Field(
        ge=1,
        description="The assessment revision it was written from; a later revision makes "
        "an undecided or approved one ``lapsed``.",
    )
    author_id: UserId
    created_at: AwareDatetime
    status: BreachApprovalStatus
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None
    sent: BreachNoticeSent | None = None
    confirmed_by: UserId | None = Field(default=None, description="Who recorded the sending.")
    masked_fields: list[BreachNoticeMaskedField] = Field(
        default_factory=list,
        max_length=len(BreachNoticeMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _four_eyes(self) -> Self:
        unique_masked(self.masked_fields)
        if BreachNoticeMaskedField.SENT_MAILING_REFERENCE in self.masked_fields and (
            self.sent is None
        ):
            msg = "sent.mailingReference is masked only on a sent notice"
            raise ValueError(msg)
        _unique([s.section.value for s in self.sections], "sections")
        _decision_time(
            self.status,
            self.decided_by,
            self.decided_at,
            withheld=BreachNoticeMaskedField.DECIDED_AT in self.masked_fields,
            what="notice",
        )
        if self.decided_by is not None and self.decided_by == self.author_id:
            msg = "the author never approves their own notice"
            raise ValueError(msg)
        if (self.sent is None) != (self.confirmed_by is None):
            msg = "a sent notice names who confirmed it"
            raise ValueError(msg)
        if self.sent is not None and self.status is not BreachApprovalStatus.APPROVED:
            msg = "only an approved notice is sent"
            raise ValueError(msg)
        return self


class BreachDeadlineSummary(ContractModel):
    rule_id: Slug
    kind: DeadlineKind
    due_at: AwareDatetime | None = None
    met_at: AwareDatetime | None = None
    late: bool = False
    delay_reason: str | None = Field(
        default=None,
        max_length=2000,
        description="The reasons for the delay: sent with the submission, else the newest "
        "given afterwards for this due time or an earlier one (AN-081).",
    )
    delay_reason_missing: bool = Field(
        default=False,
        description="Late, sent without reasons when it was on time, and no reason given "
        "afterwards for this due time (AN-081): closing waits for it.",
    )
    not_required: DeadlineDispensation | None = Field(
        default=None,
        description="A data-subject clock that needs no notice (status ``not_required``, "
        "AN-059): the decision, its ground, the revision and the DPO who signed it off. "
        "Never met, never late; in the register and in the export.",
    )

    @model_validator(mode="after")
    def _not_required(self) -> Self:
        if self.not_required is not None and (self.met_at is not None or self.late):
            msg = "a clock that needs no notice is neither met nor late"
            raise ValueError(msg)
        if self.delay_reason_missing and not self.late:
            msg = "a reason is missing only for a late clock"
            raise ValueError(msg)
        return self


class BreachSubmissionSummary(ContractModel):
    rule_id: Slug
    submitted_at: AwareDatetime
    authority_reference: str = Field(min_length=1, max_length=MAX_REFERENCE)


class BreachObligationSummary(ContractModel):
    """One regime of the breach: the person's decision, the clocks and what was submitted."""

    regime_id: Slug
    status: AssessmentStatus
    deadlines: list[BreachDeadlineSummary] = Field(default_factory=list, max_length=20)
    submissions: list[BreachSubmissionSummary] = Field(default_factory=list, max_length=50)


class BreachRegisterExport(ContractModel):
    """One breach as the export writes it (a JSON line, or a CSV row with these names): the
    facts of PD2, the decisions, the deadlines met or missed with the reason, the
    references. ``rationaleMd`` is absent for a ``cid`` breach without need-to-know; names,
    recipients and CID are never in it."""

    ticket_id: BreachTicketId
    controller_id: ControllerId
    state: Slug
    classification: Classification
    discovered_at: AwareDatetime
    created_at: AwareDatetime
    closed_at: AwareDatetime | None = None
    breach_types: list[BreachType] = Field(default_factory=list, max_length=len(BreachType))
    occurred_from: AwareDatetime | None = None
    occurred_to: AwareDatetime | None = None
    data_categories: list[VocabularyId] = Field(default_factory=list, max_length=MAX_VOCABULARY)
    subject_categories: list[SubjectCategory] = Field(
        default_factory=list, max_length=len(SubjectCategory)
    )
    subjects_approx: ApproximateCount | None = None
    records_approx: ApproximateCount | None = None
    data_protected: DataProtection | None = None
    risk_rating: BreachRiskRating | None = None
    rationale_md: str | None = Field(default=None, max_length=MAX_MARKDOWN)
    signed_off_by: UserId | None = None
    signed_off_at: AwareDatetime | None = None
    obligations: list[BreachObligationSummary] = Field(default_factory=list, max_length=20)
    notices: list[BreachNoticeSent] = Field(default_factory=list, max_length=50)
    documentation_complete: bool

    @model_validator(mode="after")
    def _signed(self) -> Self:
        """A sign-off time never stands without its signer. The signer may stand without
        the time: the export withholds it, like ``closedAt``, where the breach's dates are
        masked for the reader (AN-107); the export names no masked fields, and the list
        entry's ``maskedFields`` says it."""
        if self.signed_off_at is not None and self.signed_off_by is None:
            msg = "signedOffAt is never set without signedOffBy"
            raise ValueError(msg)
        return self


class BreachRegisterMaskedField(StrEnum):
    """What a register entry masks on a ``cid`` breach without need to know (NFR-07,
    :mod:`vibesoar_contracts.masked`): the title, the rationale (withheld: ``null``), the
    reasons for a delay and the mailing references. Where the breach's ``updatedAt`` or
    ``closedAt`` is masked for the reader, also ``closedAt`` (a copy of the ticket's), the
    sign-off's time and the dispensations' (``null``, AN-107): signing off moves the
    breach's ``updatedAt`` in the same instant. Never in the export."""

    TITLE = "title"
    RATIONALE_MD = "rationaleMd"
    OBLIGATIONS_DEADLINES_DELAY_REASON = "obligations.deadlines.delayReason"
    NOTICES_MAILING_REFERENCE = "notices.mailingReference"
    CLOSED_AT = "closedAt"
    SIGNED_OFF_AT = "signedOffAt"
    OBLIGATIONS_DEADLINES_NOT_REQUIRED_DECIDED_AT = "obligations.deadlines.notRequired.decidedAt"


class BreachRegisterEntry(BreachRegisterExport):
    """One breach in ``listBreachRegister``: what the export holds, plus the title (masked
    on a ``cid`` breach without need-to-know), the parent and the missing parts."""

    title: str = Field(min_length=1, max_length=MAX_LINE)
    parent_id: TicketId | None = None
    missing_parts: list[DocumentationPart] = Field(
        default_factory=list, max_length=len(DocumentationPart)
    )
    masked_fields: list[BreachRegisterMaskedField] = Field(
        default_factory=list,
        max_length=len(BreachRegisterMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _complete(self) -> Self:
        unique_masked(self.masked_fields)
        if BreachRegisterMaskedField.RATIONALE_MD in self.masked_fields and (
            self.rationale_md is not None
        ):
            msg = "a withheld rationale is null"
            raise ValueError(msg)
        self._check_times()
        if self.documentation_complete == bool(self.missing_parts):
            msg = "documentationComplete is true exactly when no part is missing"
            raise ValueError(msg)
        return self

    def _check_times(self) -> None:
        """A withheld time is ``null`` and named, and no other is missing (AN-107)."""
        named = set(self.masked_fields)
        if BreachRegisterMaskedField.CLOSED_AT in named and self.closed_at is not None:
            msg = "a withheld closedAt is null"
            raise ValueError(msg)
        unsigned = self.signed_off_by is not None and self.signed_off_at is None
        if unsigned != (BreachRegisterMaskedField.SIGNED_OFF_AT in named):
            msg = "signedOffAt of a signed-off breach is null exactly where it is named"
            raise ValueError(msg)
        dispensations = [
            d.not_required
            for o in self.obligations
            for d in o.deadlines
            if d.not_required is not None
        ]
        withheld = BreachRegisterMaskedField.OBLIGATIONS_DEADLINES_NOT_REQUIRED_DECIDED_AT in named
        if withheld and not dispensations:
            msg = "obligations.deadlines.notRequired.decidedAt is withheld only on a dispensation"
            raise ValueError(msg)
        if any((d.decided_at is None) != withheld for d in dispensations):
            msg = "a dispensation's decidedAt is null exactly where maskedFields names it"
            raise ValueError(msg)


class BreachDeadlineFilter(StrEnum):
    """The register's deadline filter (AN-060). A clock that needs no notice (``notRequired``,
    AN-059) is neither."""

    OVERDUE = "overdue"
    """A deadline open past its due time: the work that needs action now."""
    LATE = "late"
    """A deadline the register marks ``late``: open past its due time, or met after it (the
    audit list)."""


class BreachRatingFilter(StrEnum):
    """The register's rating filter: a rating of the current revision, or ``none`` (no
    revision, or no rating yet)."""

    UNLIKELY = "unlikely"
    RISK = "risk"
    HIGH = "high"
    NONE = "none"


def _breach_state(value: str | None) -> str | None:
    if value is not None and value not in workflow_for(TicketType.DATA_BREACH).states:
        msg = "not a state of the data_breach workflow"
        raise ValueError(msg)
    return value


class BreachRegisterQuery(ContractModel):
    """``listBreachRegister``: the breaches of the caller's DPO teams (scope ``work``), every
    breach for ``auditor``, filtered on the server and paged by cursor (AN-060). Every page
    read is one sensitive-read audit record, with the filters.

    ``discoveredFrom`` (inclusive) and ``discoveredTo`` (exclusive) bound the awareness;
    ``regimeId`` keeps the breaches with that regime decided as applying; ``reported`` those
    with (or without) a submission recorded."""

    controller_id: ControllerId | None = None
    include_closed: bool = True
    state: Annotated[Slug | None, AfterValidator(_breach_state)] = None
    regime_id: Slug | None = None
    deadline: BreachDeadlineFilter | None = None
    discovered_from: AwareDatetime | None = None
    discovered_to: AwareDatetime | None = None
    risk_rating: BreachRatingFilter | None = None
    reported: bool | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)

    @model_validator(mode="after")
    def _period(self) -> Self:
        if (
            self.discovered_from is not None
            and self.discovered_to is not None
            and self.discovered_from >= self.discovered_to
        ):
            msg = "discoveredFrom is before discoveredTo"
            raise ValueError(msg)
        return self


class BreachRegisterExportQuery(ContractModel):
    """``exportBreachRegister``: JSON lines or CSV. One audit record with the file's hash."""

    format: BreachExportFormat = BreachExportFormat.JSONL
    controller_id: ControllerId | None = None


def breach_subject_id(ticket_id: str, revision: int) -> str:
    """The ``approvals.subject_id`` of a sign-off: ``SEC-PDB-<n>:<revision>``."""
    _breach_ticket(ticket_id)
    if revision < 1:
        msg = "revisions start at 1"
        raise ValueError(msg)
    return f"{ticket_id}:{revision}"
