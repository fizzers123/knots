"""Control frameworks, reporting regimes and reporting obligations (NFR-13).

Regimes are data. A deadline is the earliest of its offsets, so "4 hours after
classification and no later than 24 hours after discovery" is one rule with two offsets.
"""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import AssessmentStatus, Capability, DeadlineAnchor, DurationUnit
from vibesoar_contracts.ids import Slug, TicketId, UserId, Uuid
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked
from vibesoar_contracts.tickets import MAX_MARKDOWN


class Control(ContractModel):
    id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=300)
    capabilities: list[Capability] = Field(default_factory=list)
    evidence_queries: list[Slug] = Field(default_factory=list)
    out_of_scope: bool = False


class ControlFramework(ContractModel):
    id: Slug
    name: str = Field(min_length=1, max_length=200)
    version: str = Field(min_length=1, max_length=50)
    controls: list[Control]


class Criterion(ContractModel):
    id: Slug
    description: str = Field(min_length=1, max_length=1000)


class DeadlineOffset(ContractModel):
    anchor: DeadlineAnchor
    amount: int = Field(gt=0)
    unit: DurationUnit
    submission_ref: Slug | None = Field(
        default=None, description="Rule id of the previous submission, for that anchor only."
    )

    @model_validator(mode="after")
    def _ref_only_for_previous(self) -> "DeadlineOffset":
        needs_ref = self.anchor is DeadlineAnchor.PREVIOUS_SUBMISSION
        if needs_ref != (self.submission_ref is not None):
            msg = "submission_ref is required for, and only for, anchor previous_submission"
            raise ValueError(msg)
        return self


class DeadlineKind(StrEnum):
    """What a deadline is (ADR 0028 PD5): the law's number, or the bank's reading of "as
    quickly as possible" or "without undue delay". The UI labels them "legal deadline"
    and "bank target"."""

    STATUTORY = "statutory"
    TARGET = "target"


def _is_statutory(kind: DeadlineKind) -> bool:
    return kind is DeadlineKind.STATUTORY


def _is_none(value: object) -> bool:
    return value is None


def _is_false(value: object) -> bool:
    return value is False


MAX_DELAY_REASON = 2000
"""The reasons for a late notification (GDPR Art. 33(1), second sentence)."""


class DeadlineRule(ContractModel):
    id: Slug
    name: str = Field(min_length=1, max_length=200)
    offsets: list[DeadlineOffset] = Field(min_length=1)
    extend_over_weekends: bool = False
    kind: DeadlineKind = Field(
        default=DeadlineKind.STATUTORY,
        exclude_if=_is_statutory,
        description="``statutory`` (the default, left out of the JSON) or ``target``: the "
        "bank's own deadline for a duty the law sets no number for (ADR 0028 PD5).",
    )
    satisfied_by_notice: bool = Field(
        default=False,
        exclude_if=_is_false,
        description="True for a clock of informing the data subjects (FADP Art. 24(4), GDPR "
        "Art. 34): a breach notice approved under four-eyes and recorded as sent meets it, "
        "and so does a documented dispensation (AN-051). Only on a ``target`` rule of a "
        "regime for ``data_breach`` tickets (guardrail CMP9). False (the default) is left "
        "out of the JSON, so the regimes that set it nowhere compile byte for byte as before.",
    )


class ReportingRegime(ContractModel):
    id: Slug
    name: str = Field(min_length=1, max_length=200)
    authority: str = Field(min_length=1, max_length=200)
    criteria: list[Criterion] = Field(min_length=1)
    deadlines: list[DeadlineRule] = Field(min_length=1)

    @model_validator(mode="after")
    def _refs_exist(self) -> "ReportingRegime":
        rule_ids = {d.id for d in self.deadlines}
        for rule in self.deadlines:
            for offset in rule.offsets:
                if offset.submission_ref is not None and offset.submission_ref not in rule_ids:
                    msg = f"{rule.id} refers to unknown rule {offset.submission_ref}"
                    raise ValueError(msg)
        return self


class EvidenceLink(ContractModel):
    label: str = Field(min_length=1, max_length=200)
    ref: str = Field(min_length=1, max_length=256, description="Ticket, entity or event id.")


class AssessmentSuggestion(ContractModel):
    applies: bool
    criteria_met: list[Slug]
    evidence: list[EvidenceLink] = Field(default_factory=list)


class Assessment(ContractModel):
    """Decision support, not legal advice. A human decides."""

    status: AssessmentStatus
    criteria_met: list[Slug] = Field(default_factory=list)
    suggestion: AssessmentSuggestion | None = None
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None
    rationale: str = Field(default="", max_length=MAX_MARKDOWN)


class SubjectInformation(StrEnum):
    """Whether the data subjects are informed (FADP Art. 24(4)-(5), GDPR Art. 34)."""

    YES = "yes"
    NO = "no"
    DISPENSED = "dispensed"
    """Limited, delayed or dispensed with, on a ground of :class:`DispensationGround`."""


class DispensationGround(StrEnum):
    """FADP Art. 24(5) and GDPR Art. 34(3)."""

    THIRD_PARTY_INTEREST = "third_party_interest"
    CONFIDENTIALITY_DUTY = "confidentiality_duty"
    IMPOSSIBLE_OR_DISPROPORTIONATE = "impossible_or_disproportionate"
    PUBLIC_ANNOUNCEMENT = "public_announcement"
    ENCRYPTED = "encrypted"
    RISK_NO_LONGER_LIKELY = "risk_no_longer_likely"


class DeadlineDispensation(ContractModel):
    """A data-subject clock that needs no notice (AN-059): its status is ``not_required``.

    The breach's assessment decided that the persons concerned are not informed
    (``subjectInformationNeeded`` ``no``, or ``dispensed`` on a ground of FADP Art. 24(5)
    or GDPR Art. 34(3)), and the controller's DPO signed that revision off. Only a rule
    the regime data marks ``satisfiedByNotice`` is dispensed. It holds while that revision
    is signed off: a later revision lapses it, and the clock runs again with its due time
    unchanged. Enums, ids and times only, never the rationale's text."""

    subject_information: SubjectInformation = Field(
        description="``no`` or ``dispensed``, never ``yes``."
    )
    ground: DispensationGround | None = Field(
        default=None,
        exclude_if=_is_none,
        description="Exactly when ``subjectInformation`` is ``dispensed``.",
    )
    revision: int = Field(ge=1, description="The signed-off revision that decided it.")
    decided_by: UserId = Field(description="The DPO who signed the revision off.")
    decided_at: AwareDatetime | None = Field(
        description="When the DPO signed it off. ``null`` exactly where the answer's "
        "``maskedFields`` names it: ``obligations.deadlines.notRequired.decidedAt`` in the "
        "breach register (AN-107), ``deadlines.notRequired.decidedAt`` on an obligation and "
        "``notRequired.decidedAt`` on an overview item (AN-110)."
    )

    @model_validator(mode="after")
    def _decision(self) -> "DeadlineDispensation":
        if self.subject_information is SubjectInformation.YES:
            msg = "a dispensation is subject information no or dispensed"
            raise ValueError(msg)
        dispensed = self.subject_information is SubjectInformation.DISPENSED
        if dispensed != (self.ground is not None):
            msg = "a ground is given exactly when subject information is dispensed"
            raise ValueError(msg)
        return self


def _signed_off_time(dispensations: list[DeadlineDispensation], *, withheld: bool) -> None:
    """A dispensation's sign-off time is ``null`` exactly where ``maskedFields`` names it,
    and it is named only where there is a dispensation (AN-110)."""
    if withheld and not dispensations:
        msg = "notRequired.decidedAt is withheld only on a dispensation"
        raise ValueError(msg)
    if any((d.decided_at is None) != withheld for d in dispensations):
        msg = "a dispensation's decidedAt is null exactly where maskedFields names it"
        raise ValueError(msg)


_NOT_REQUIRED = (
    "Set when the clock needs no notice (status ``not_required``, AN-059): the decision, "
    "its ground, the revision and the DPO who signed it off. Left out of the JSON otherwise."
)


class ComputedDeadline(ContractModel):
    rule_id: Slug
    due_at: AwareDatetime | None = Field(description="Absent until its anchor is known.")
    met_at: AwareDatetime | None = None
    kind: DeadlineKind = Field(
        default=DeadlineKind.STATUTORY,
        exclude_if=_is_statutory,
        description="The rule's kind: ``target`` is shown as a bank target, never as a legal "
        "deadline (ADR 0028 PD5).",
    )
    not_required: DeadlineDispensation | None = Field(
        default=None, exclude_if=_is_none, description=_NOT_REQUIRED
    )

    @model_validator(mode="after")
    def _met_or_not_required(self) -> "ComputedDeadline":
        if self.met_at is not None and self.not_required is not None:
            msg = "a deadline is met or not required, never both"
            raise ValueError(msg)
        return self


class Submission(ContractModel):
    id: Uuid
    rule_id: Slug
    submitted_at: AwareDatetime
    submitted_by: UserId
    authority_reference: str = Field(min_length=1, max_length=200)
    delay_reason: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_DELAY_REASON,
        exclude_if=_is_none,
        description="Why a ``statutory`` deadline was missed (GDPR Art. 33(1); every regime, "
        "AN-051); left out of the JSON when there is none.",
    )


class ObligationMaskedField(StrEnum):
    """What an obligation of a ``cid`` ticket masks without need to know (NFR-07,
    :mod:`vibesoar_contracts.masked`): the assessment's rationale, every delay reason.
    Where the breach's ``updatedAt`` or ``closedAt`` is masked for the reader, also when
    the dispensation of its data-subject clocks was signed off (``null``, AN-110): signing
    off moves the breach's ``updatedAt`` in the same instant. The signer keeps it."""

    ASSESSMENT_RATIONALE = "assessment.rationale"
    SUBMISSIONS_DELAY_REASON = "submissions.delayReason"
    DEADLINES_NOT_REQUIRED_DECIDED_AT = "deadlines.notRequired.decidedAt"


class ReportingObligation(ContractModel):
    ticket_id: TicketId
    regime_id: Slug
    assessment: Assessment
    deadlines: list[ComputedDeadline] = Field(default_factory=list)
    submissions: list[Submission] = Field(default_factory=list)
    masked_fields: list[ObligationMaskedField] = Field(
        default_factory=list,
        max_length=len(ObligationMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> "ReportingObligation":
        unique_masked(self.masked_fields)
        _signed_off_time(
            [d.not_required for d in self.deadlines if d.not_required is not None],
            withheld=ObligationMaskedField.DEADLINES_NOT_REQUIRED_DECIDED_AT in self.masked_fields,
        )
        return self


class AssessmentDecision(ContractModel):
    applies: bool
    criteria_met: list[Slug] = Field(default_factory=list)
    rationale: str = Field(min_length=1, max_length=MAX_MARKDOWN)


class ReportDraft(ContractModel):
    rule_id: Slug
    text_md: str = Field(max_length=MAX_MARKDOWN)
    cid_removed: bool = Field(description="True unless the caller asked to keep CID.")


class ReportDraftRequest(ContractModel):
    rule_id: Slug


class SubmissionCreate(ContractModel):
    """Records a submission made outside KNOTS. KNOTS never submits itself."""

    rule_id: Slug
    submitted_at: AwareDatetime
    authority_reference: str = Field(min_length=1, max_length=200)
    delay_reason: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_DELAY_REASON,
        exclude_if=_is_none,
        description="Required when a ``statutory`` deadline of the rule has passed at "
        "``submittedAt``, for every regime (``422 delay_reason_required``, ADR 0028 PD5, "
        "AN-051); a reason of whitespace only counts as none.",
    )


class DeadlineOverviewMaskedField(StrEnum):
    """What an overview item masks without need to know (NFR-07,
    :mod:`vibesoar_contracts.masked`): where the breach's ``updatedAt`` or ``closedAt`` is
    masked for the reader, when its dispensation was signed off (``null``, AN-110). The
    signer keeps it."""

    NOT_REQUIRED_DECIDED_AT = "notRequired.decidedAt"


class DeadlineOverviewItem(ContractModel):
    ticket_id: TicketId
    regime_id: Slug
    rule_id: Slug
    due_at: AwareDatetime
    met_at: AwareDatetime | None = None
    kind: DeadlineKind = Field(
        default=DeadlineKind.STATUTORY,
        exclude_if=_is_statutory,
        description="The rule's kind, so the overview sorts and labels both (ADR 0028 PD5).",
    )
    not_required: DeadlineDispensation | None = Field(
        default=None, exclude_if=_is_none, description=_NOT_REQUIRED
    )
    masked_fields: list[DeadlineOverviewMaskedField] = Field(
        default_factory=list,
        max_length=len(DeadlineOverviewMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _met_or_not_required(self) -> "DeadlineOverviewItem":
        if self.met_at is not None and self.not_required is not None:
            msg = "a deadline is met or not required, never both"
            raise ValueError(msg)
        unique_masked(self.masked_fields)
        _signed_off_time(
            [] if self.not_required is None else [self.not_required],
            withheld=DeadlineOverviewMaskedField.NOT_REQUIRED_DECIDED_AT in self.masked_fields,
        )
        return self
