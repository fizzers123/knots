"""Insider risk cases (ADR 0029): the trigger, the pseudonymised subject, the reveal, the
collection request, the review date and the outcome, and the stub the SOC sees.

> **Decision support, not legal advice.** The legal statements are ADR 0029's reading of
> the cited texts (ArGV 3 Art. 26 and SECO's guidance on it, OR Art. 328 and 328b, FADP
> Art. 5 let. c no. 5 and Art. 22, GDPR Art. 4(5) and 88). The bank's Legal, its DPO and the
> employee representatives decide how the bank applies them.

A case is a ticket of type ``insider_case`` (``SEC-ITP``, IR1). It is never the child of
its trigger, only linked to it, and its title is always :data:`INSIDER_CASE_TITLE`, so no
list, search, notification or reference names what it is about. Its subject is a
pseudonym (``Subject <letter>``, ``psn-<16 hex>``, random per case, IR4); the link to the
person lives in the database table ``insider_case_subjects``, which the application login
cannot read. Only a reveal (IR5: HR, then Legal, two distinct people, neither the
requester nor a named reader) shows the identity, to the named readers only, until it
ends. These models carry the pseudonym, never the identity, except :class:`CaseSubject`,
which only ``getCaseSubject`` answers to a reveal holder.

The floors IRG1 to IRG8 (never from UEBA, never automatic, no watchlists, the subject in
the trigger, ...) and the time limits of IR6 are code (``vibesoar_api.insider_cases``,
AN-022, with the ``insider`` configuration of AN-021); these models refuse only what is
never valid.
"""

import re
from datetime import date
from enum import StrEnum
from typing import Annotated, Final, Self

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.activity import (
    MAX_FILE_NAME,
    AttachmentKind,
    AttachmentMediaType,
    AttachmentScanStatus,
)
from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.breaches import MAX_NOTE, MAX_REFERENCE, PlainLine
from vibesoar_contracts.config import MAX_JUSTIFICATION, Justification
from vibesoar_contracts.enums import (
    ActivityKind,
    ApprovalDecision,
    Classification,
    ContextSectionKind,
    ContextStatus,
    TicketType,
)
from vibesoar_contracts.ids import (
    TICKET_ID_PATTERN,
    TICKET_TYPE_BY_PREFIX,
    EntityId,
    GroupId,
    Sha256Hex,
    Slug,
    TicketId,
    UserId,
    Uuid,
    ticket_type_for_id,
)
from vibesoar_contracts.legal_holds import LegalHoldId
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.tickets import INSIDER_CASE_TITLE, MAX_MARKDOWN

INSIDER_TICKET_ID_PATTERN: Final = r"^SEC-ITP-[0-9]{4,9}$"
InsiderCaseId = Annotated[str, StringConstraints(pattern=INSIDER_TICKET_ID_PATTERN)]
"""An ``insider_case`` ticket, for example ``SEC-ITP-48401``."""

PSEUDONYM_ID_PATTERN: Final = r"^psn-[0-9a-f]{16}$"
PseudonymId = Annotated[str, StringConstraints(pattern=PSEUDONYM_ID_PATTERN)]
"""The subject's pseudonym id, random per case (IR4): ``psn-<16 hex>``. Audit records and
events carry it, never the user id."""

PseudonymLabel = Annotated[str, StringConstraints(pattern=r"^Subject [A-Z]{1,2}$")]
"""How the case names its subject: ``Subject A``, ``Subject B``, ... (IR4)."""

LegalEntityId = Slug
"""A legal entity of the ``insider`` configuration (IRG8), for example
``example-privatbank-ag`` or ``eu-subsidiary``."""

MAX_READERS: Final = 4
"""Named readers of a reveal besides the requester (IR5)."""
MAX_REVEAL_DAYS: Final = 30
DEFAULT_REVEAL_DAYS: Final = 14
MAX_EXTENSION_DAYS: Final = 90
"""The review period's ceiling in code (IR6); the ``insider`` configuration sets a lower one."""
MAX_COLLECTION_SOURCES: Final = 10
MAX_EARLIER_CASES: Final = 50
MIN_SUMMARY: Final = 20
MAX_CASE_REQUESTS: Final = 50
"""Reveal, collection and extension requests listed on a case (AN-025)."""
MAX_REVEAL_FILE_READS: Final = 200
"""Downloads listed on one reveal (AN-061); the audit trail holds every one."""
MASKED_DESCRIPTION: Final = (
    "True if this object's free text is masked for the caller (NFR-07, AN-063): a reader not "
    "cleared for the case's classification reads the marker in place of the text (kept for "
    "API clients that read it). Show the app's own message, never the marker."
)
"""The ``masked`` flag next to a masked text: the API sets it, so no client compares strings."""


INSIDER_FILE_MEDIA_TYPES: Final[tuple[str, ...]] = (
    "image/png",
    "image/jpeg",
    "application/pdf",
    "text/plain",
    "text/csv",
)
"""The stored types ``downloadInsiderCaseFile`` sends as they are (AN-061): inert formats
only. Every other stored type leaves as :data:`INSIDER_FILE_FALLBACK_TYPE`."""
INSIDER_FILE_FALLBACK_TYPE: Final = "application/octet-stream"


_TICKET_ID = re.compile(TICKET_ID_PATTERN)


def _ticket_type_of(reference: str) -> TicketType | None:
    """The ticket type of a reference shaped like a ticket id, else ``None``."""
    if _TICKET_ID.match(reference) is None:
        return None
    return TICKET_TYPE_BY_PREFIX.get(reference.rsplit("-", 1)[0])


def _insider_case(ticket_id: str) -> None:
    if ticket_type_for_id(ticket_id) is not TicketType.INSIDER_CASE:
        msg = "an insider case is an insider_case ticket (SEC-ITP)"
        raise ValueError(msg)


def _unique(values: list[str], what: str) -> None:
    if len(set(values)) != len(values):
        msg = f"{what} must be unique"
        raise ValueError(msg)


class InsiderTriggerKind(StrEnum):
    """What a case may open from (IR2). There is no UEBA kind: a UEBA score, band, verdict
    or factor is never a trigger (IRG1, ``trigger_ueba_not_allowed``)."""

    DLP_INCIDENT = "dlp_incident"
    """An ``incident`` whose signals come from a DLP source or carry ``data-loss``, for
    example ``SEC-INC-48198``; opened by a member of the owning team."""
    SECURITY_INCIDENT = "security_incident"
    """An ``incident`` in which the subject's own conduct is suspected (not a victim), with
    the incident responder's note; opened by a member of the owning team."""
    HR_REFERRAL = "hr_referral"
    """HR's written referral by its reference number (the text stays with HR); opened by a
    ``hr_case_officer``."""
    WHISTLEBLOWING_REPORT = "whistleblowing_report"
    """The reference in the bank's whistleblowing system (the report stays there); opened
    by a member of the owning team, with Legal's approval before the case leaves ``open``."""
    LEGAL_REQUEST = "legal_request"
    """Legal's reference, for example a prosecutor's request; opened by a ``legal_counsel``."""


TICKET_TRIGGERS: Final = frozenset(
    {InsiderTriggerKind.DLP_INCIDENT, InsiderTriggerKind.SECURITY_INCIDENT}
)
"""The trigger kinds whose reference is a KNOTS ``incident`` (``SEC-INC-…``)."""


class InsiderTrigger(ContractModel):
    """Why the case exists. Recorded at opening and never changed (IR2)."""

    kind: InsiderTriggerKind
    reference: PlainLine = Field(
        min_length=1,
        max_length=MAX_REFERENCE,
        description="For ``dlp_incident`` and ``security_incident`` the incident's id "
        "(``SEC-INC-…``), linked to the case, never its parent; otherwise the reference of "
        "HR, the whistleblowing system or Legal, never their text.",
    )
    summary: Justification = Field(
        description="Why this trigger concerns this subject, in plain text (20 to 2000 "
        "characters). Written with the pseudonym, never the name."
    )

    @model_validator(mode="after")
    def _reference_fits_the_kind(self) -> Self:
        is_ticket = _TICKET_ID.match(self.reference) is not None
        if self.kind in TICKET_TRIGGERS:
            if _ticket_type_of(self.reference) is not TicketType.INCIDENT:
                msg = f"a {self.kind} trigger references an incident (SEC-INC-…)"
                raise ValueError(msg)
        elif is_ticket:
            msg = f"a {self.kind} trigger references HR, the whistleblowing system or Legal"
            raise ValueError(msg)
        return self


class InsiderCaseTrigger(InsiderTrigger):
    """The trigger as a case reader sees it (``InsiderCase.trigger``): ``summary`` masked for
    a reader not cleared for the case's classification, except HR and Legal, who decide on
    it (IR5)."""

    masked: bool = Field(default=False, description=MASKED_DESCRIPTION)


class SubjectPseudonym(ContractModel):
    """How every reader without a reveal sees the subject (IR4)."""

    id: PseudonymId
    label: PseudonymLabel


class CaseSubject(ContractModel):
    """The identity behind a pseudonym (``getCaseSubject``): only for a named reader of an
    active reveal, inside the case. Every answer is one ``insider.subject_read`` audit
    record (IR3)."""

    ticket_id: InsiderCaseId
    pseudonym: SubjectPseudonym
    user_entity_id: EntityId = Field(description="``user:<login>``")
    display_name: str = Field(min_length=1, max_length=200)
    legal_entity_id: LegalEntityId
    reveal_id: Uuid
    reveal_expires_at: AwareDatetime

    @model_validator(mode="after")
    def _a_user(self) -> Self:
        _insider_case(self.ticket_id)
        if not self.user_entity_id.startswith("user:"):
            msg = "the subject of an insider case is a user entity"
            raise ValueError(msg)
        return self


class InsiderOutcomeKind(StrEnum):
    NO_FINDING = "no_finding"
    """Closed without a finding: deleted after the configured retention (IR6), except its
    stub, trigger kind and approvals."""
    REFERRED_HR = "referred_hr"
    """Referred to HR with HR's reference."""
    REFERRED_LEGAL = "referred_legal"
    """Referred to Legal with Legal's reference; kept until Legal releases its hold."""


REFERRALS: Final = frozenset({InsiderOutcomeKind.REFERRED_HR, InsiderOutcomeKind.REFERRED_LEGAL})


class InsiderReferral(ContractModel):
    """``referInsiderCase``: ``investigating`` to ``referred``."""

    outcome: InsiderOutcomeKind
    reference: PlainLine = Field(min_length=1, max_length=MAX_REFERENCE)

    @model_validator(mode="after")
    def _a_referral(self) -> Self:
        if self.outcome not in REFERRALS:
            msg = "a referral is referred_hr or referred_legal"
            raise ValueError(msg)
        return self


class InsiderClosure(ContractModel):
    """``closeInsiderCase``: from ``investigating`` with the outcome ``no_finding`` and its
    rationale; from ``referred`` with the receiving function's outcome recorded (its
    reference and date, never its content)."""

    rationale: Justification | None = None
    receiving_reference: PlainLine | None = Field(
        default=None, min_length=1, max_length=MAX_REFERENCE
    )
    receiving_recorded_on: date | None = None

    @model_validator(mode="after")
    def _one_shape(self) -> Self:
        receiving = (self.receiving_reference, self.receiving_recorded_on)
        if self.rationale is not None:
            if any(v is not None for v in receiving):
                msg = "a no_finding closure has a rationale and nothing of a referral"
                raise ValueError(msg)
        elif any(v is None for v in receiving):
            msg = "closing a referred case records the receiving reference and its date"
            raise ValueError(msg)
        return self


class InsiderOutcome(ContractModel):
    """The case's outcome as recorded."""

    kind: InsiderOutcomeKind
    reference: PlainLine | None = Field(default=None, min_length=1, max_length=MAX_REFERENCE)
    rationale: Justification | None = None
    recorded_by: UserId
    recorded_at: AwareDatetime
    receiving_reference: PlainLine | None = Field(
        default=None, min_length=1, max_length=MAX_REFERENCE
    )
    receiving_recorded_on: date | None = None
    masked: bool = Field(
        default=False, description=f"{MASKED_DESCRIPTION} The text is ``rationale``."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.kind is InsiderOutcomeKind.NO_FINDING:
            if self.rationale is None or self.reference is not None:
                msg = "no_finding has a rationale and no reference"
                raise ValueError(msg)
            if self.receiving_reference is not None or self.receiving_recorded_on is not None:
                msg = "no_finding has no receiving outcome"
                raise ValueError(msg)
        else:
            if self.reference is None:
                msg = f"{self.kind} has the receiving function's reference"
                raise ValueError(msg)
            if (self.receiving_reference is None) != (self.receiving_recorded_on is None):
                msg = "the receiving outcome has its reference and its date"
                raise ValueError(msg)
        return self


class InsiderCaseCreate(ContractModel):
    """``openInsiderCase``. The title is always :data:`INSIDER_CASE_TITLE`; the subject is
    named by the opener and stored only as the database link (IR4)."""

    trigger: InsiderTrigger
    subject_entity_id: EntityId = Field(
        description="``user:<login>``. For a ticket trigger it must be among the trigger's "
        "entity references or signals (IRG4, ``subject_not_in_trigger``)."
    )
    assignment_group_id: GroupId = Field(description="The team that owns insider risk.")
    classification: Classification = Field(
        default=Classification.CONFIDENTIAL,
        description="Never below the trigger's (AN-047, ADR 0029 IR1): an incident "
        "trigger's own classification, else ``triggerClassification`` "
        "(422 ``classification_below_trigger``).",
    )
    trigger_classification: Classification | None = Field(
        default=None,
        description="For a trigger outside KNOTS (``hr_referral``, "
        "``whistleblowing_report``, ``legal_request``): the classification the referenced "
        "report carries in its own system, declared by the opener; required for those kinds "
        "(422 ``trigger_classification_unknown``). Never for an incident trigger: KNOTS "
        "reads the incident's own.",
    )
    description_md: str = Field(
        default="",
        max_length=MAX_MARKDOWN,
        description="Written with the pseudonym; the serializer replaces every alias of "
        "the subject anyway (IR4).",
    )

    @model_validator(mode="after")
    def _a_user_at_confidential(self) -> Self:
        if not self.subject_entity_id.startswith("user:"):
            msg = "the subject of an insider case is a user entity"
            raise ValueError(msg)
        if self.classification is Classification.INTERNAL:
            msg = "an insider case is at least confidential"
            raise ValueError(msg)
        if self.trigger_classification is not None and self.trigger.kind in TICKET_TRIGGERS:
            msg = "an incident trigger's classification is the incident's own"
            raise ValueError(msg)
        return self


_LEVELS: Final = (Classification.INTERNAL, Classification.CONFIDENTIAL, Classification.CID)


def _above(higher: Classification, lower: Classification) -> bool:
    return _LEVELS.index(higher) > _LEVELS.index(lower)


class InsiderRaiseSource(StrEnum):
    """Why a case's classification rose after the opening (AN-054, ADR 0029 IR1)."""

    TRIGGER = "trigger"
    """Its trigger incident rose: KNOTS raised the case in the same transaction."""
    INVESTIGATOR = "investigator"
    """A person who works the case raised it, with a note (for example a report outside
    KNOTS that now carries client-identifying data)."""


class InsiderCaseRaiseCreate(ContractModel):
    """``raiseInsiderCaseClassification``: only upward (422 ``classification_not_raised``),
    by a person who works the case and is cleared for the new level, with a note (stored
    pseudonymised, its hash in the audit record). A case is never lowered."""

    classification: Classification
    note: Justification


class InsiderClassificationRaise(ContractModel):
    """One raise of the case's classification, as the case's readers see it: the levels,
    the trigger that rose or the person who raised it, and when. The note is pseudonymised
    and masked for a reader not cleared for the case's classification."""

    id: Uuid
    ticket_id: InsiderCaseId
    source: InsiderRaiseSource
    from_classification: Classification
    to_classification: Classification
    trigger_ticket_id: TicketId | None = Field(
        default=None, description="The trigger incident that rose (source ``trigger``)."
    )
    raised_by: UserId | None = Field(
        default=None, description="The person (source ``investigator``); KNOTS otherwise."
    )
    raised_at: AwareDatetime
    note: str | None = Field(
        default=None,
        max_length=MAX_JUSTIFICATION,
        description="The investigator's note; ``null`` for a trigger's raise and once the "
        "retention sweep deleted the case's texts.",
    )
    masked: bool = Field(default=False, description=f"{MASKED_DESCRIPTION} The text is ``note``.")

    @model_validator(mode="after")
    def _upward(self) -> Self:
        _insider_case(self.ticket_id)
        if not _above(self.to_classification, self.from_classification):
            msg = "a raise only goes up"
            raise ValueError(msg)
        if self.source is InsiderRaiseSource.TRIGGER:
            if self.trigger_ticket_id is None or self.raised_by is not None or self.note:
                msg = "a trigger's raise names the trigger, no person and no note"
                raise ValueError(msg)
            if ticket_type_for_id(self.trigger_ticket_id) is not TicketType.INCIDENT:
                msg = "a trigger that rises is an incident (SEC-INC-…)"
                raise ValueError(msg)
        elif self.raised_by is None or self.trigger_ticket_id is not None:
            msg = "an investigator's raise names the person and no trigger"
            raise ValueError(msg)
        return self


class RevealStatus(StrEnum):
    REQUESTED = "requested"
    """Waiting for HR, then Legal."""
    APPROVED = "approved"
    """Both steps approved: the named readers see the identity until ``expiresAt``."""
    REJECTED = "rejected"
    """One rejection ends the request."""
    EXPIRED = "expired"
    """Its time ran out, or the case closed: a reveal never outlives the case."""


class RevealGrant(ContractModel):
    """The caller's active reveal on a case, for the banner "Revealed to you until … by …
    and …" (AN-025)."""

    reveal_id: Uuid
    expires_at: AwareDatetime
    approved_by: list[UserId] = Field(min_length=2, max_length=2)


class InsiderCase(ContractModel):
    """``getInsiderCase``: the case as its readers see it, pseudonymised (IR3). Reading it
    is one sensitive-read audit record; the identity is never here."""

    ticket_id: InsiderCaseId
    pseudonym: SubjectPseudonym
    state: Slug
    classification: Classification
    assignment_group_id: GroupId
    assignee_id: UserId | None = None
    description_md: str = Field(
        default="",
        max_length=MAX_MARKDOWN,
        description="Stored pseudonymised, and pseudonymised again for every reader without "
        "an active reveal (IR4); empty for a reader not cleared for the case's classification.",
    )
    description_html: str = Field(
        default="", description="Server-rendered, sanitized HTML of ``descriptionMd``."
    )
    trigger: InsiderCaseTrigger
    legal_entity_id: LegalEntityId
    opened_by: UserId
    opened_at: AwareDatetime
    review_at: AwareDatetime
    review_overdue: bool = Field(
        description="Past the review date: no new evidence until Legal extends it or the "
        "case closes (IR1)."
    )
    outcome: InsiderOutcome | None = None
    earlier_cases: list[InsiderCaseId] = Field(
        default_factory=list,
        max_length=MAX_EARLIER_CASES,
        description="Earlier cases about the same subject, found by a keyed hash on the "
        "server (IR4): their ids only, never who.",
    )
    legal_hold_ids: list[LegalHoldId] = Field(default_factory=list, max_length=50)
    reveal: RevealGrant | None = Field(
        default=None, description="The caller's own active reveal, if any."
    )
    reveals: list["RevealRequest"] = Field(
        default_factory=list,
        max_length=MAX_CASE_REQUESTS,
        description="The case's reveal requests, newest first (AN-025): state, named readers, "
        "window and deciders, the reason pseudonymised; never the identity.",
    )
    collections: list["CollectionRequest"] = Field(
        default_factory=list,
        max_length=MAX_CASE_REQUESTS,
        description="The case's collection requests (IRG6), newest first.",
    )
    extensions: list["InsiderExtension"] = Field(
        default_factory=list,
        max_length=MAX_CASE_REQUESTS,
        description="The case's extension requests (IR6), newest first.",
    )
    start_approvals: list["StartApproval"] = Field(
        default_factory=list,
        max_length=MAX_CASE_REQUESTS,
        description="Legal's approvals of the start of a whistleblowing case (IR2), newest "
        "first; always empty for every other trigger kind.",
    )
    classification_raises: list[InsiderClassificationRaise] = Field(
        default_factory=list,
        max_length=MAX_CASE_REQUESTS,
        description="Every raise of the classification after the opening (AN-054), newest "
        "first: from the trigger, or by a person who works the case.",
    )
    masked: bool = Field(
        default=False,
        description="True if the caller is not cleared for the case's classification "
        "(NFR-07, AN-063): its free texts read masked (``descriptionMd`` and every text whose "
        "own ``masked`` is true) and the caller works none of the case (403 "
        "``classification``). HR and Legal still read the texts they decide on (IR5).",
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _insider_case(self.ticket_id)
        owners = [r.ticket_id for r in self.reveals] + [c.ticket_id for c in self.collections]
        owners += [e.ticket_id for e in self.extensions]
        owners += [a.ticket_id for a in self.start_approvals]
        owners += [r.ticket_id for r in self.classification_raises]
        if any(owner != self.ticket_id for owner in owners):
            msg = "a case lists its own requests only"
            raise ValueError(msg)
        if self.ticket_id in self.earlier_cases:
            msg = "a case is not its own earlier case"
            raise ValueError(msg)
        _unique(self.earlier_cases, "earlier cases")
        if self.review_at <= self.opened_at:
            msg = "the review date is after the opening"
            raise ValueError(msg)
        if self.classification is Classification.INTERNAL:
            msg = "an insider case is at least confidential"
            raise ValueError(msg)
        if not self.masked and any(self._masked_texts()):
            msg = "a reader cleared for the case reads none of its texts masked"
            raise ValueError(msg)
        return self

    def _masked_texts(self) -> list[bool]:
        flags = [self.trigger.masked, *(r.masked for r in self.reveals)]
        flags += [*(c.masked for c in self.collections), *(e.masked for e in self.extensions)]
        flags += [*(a.masked for a in self.start_approvals)]
        flags += [*(r.masked for r in self.classification_raises)]
        flags += [f.masked for r in self.reveals for f in r.file_reads]
        return [*flags, self.outcome is not None and self.outcome.masked]


class TicketStub(ContractModel):
    """What a SOC reader outside the owning team sees of an insider case (IR3): that it
    exists, its state, team and dates, under the fixed title. Never the trigger, the
    subject, the description, the activity, the evidence, the links or the priority."""

    id: InsiderCaseId
    type: TicketType
    state: Slug
    assignment_group_id: GroupId
    created_at: AwareDatetime
    review_at: AwareDatetime
    title: str = Field(default=INSIDER_CASE_TITLE, min_length=1, max_length=300)

    @model_validator(mode="after")
    def _fixed(self) -> Self:
        _insider_case(self.id)
        if self.type is not TicketType.INSIDER_CASE:
            msg = "a stub is an insider_case"
            raise ValueError(msg)
        if self.title != INSIDER_CASE_TITLE:
            msg = f"a stub's title is always {INSIDER_CASE_TITLE!r}"
            raise ValueError(msg)
        return self


class RevealRequestCreate(ContractModel):
    """``requestSubjectReveal`` by a member of the owning team: the reason, the readers
    besides the requester (at most 4: the owning team, ``hr_case_officer`` or
    ``legal_counsel``) and the duration (default 14 days, at most 30)."""

    reason: Justification
    readers: list[UserId] = Field(default_factory=list, max_length=MAX_READERS)
    duration_days: int = Field(default=DEFAULT_REVEAL_DAYS, ge=1, le=MAX_REVEAL_DAYS)

    @model_validator(mode="after")
    def _unique_readers(self) -> Self:
        _unique(self.readers, "readers")
        return self


class RevealFileRead(ContractModel):
    """One download of a case file under a reveal (``downloadInsiderCaseFile``, AN-061):
    who read which file and when, with the SHA-256 checked before the first byte left. The
    file name is pseudonymised for every reader, as in the evidence list and in the activity
    entry of the download. Each is one ``insider.file_read`` audit record."""

    attachment_id: Uuid
    file_name: str = Field(min_length=1, max_length=MAX_FILE_NAME)
    sha256: Sha256Hex
    read_by: UserId
    read_at: AwareDatetime
    masked: bool = Field(
        default=False, description=f"{MASKED_DESCRIPTION} The text is ``fileName``."
    )


class RevealRequest(ContractModel):
    """A reveal and its two steps (subject ``insider_reveal``): ``hr_case_officer`` of the
    HR group, then ``legal_counsel`` of the Legal group (the ``rbac`` content).
    ``fileReads`` is the reveal's use: every case file downloaded under it (AN-061)."""

    id: Uuid
    ticket_id: InsiderCaseId
    requested_by: UserId
    requested_at: AwareDatetime
    reason: Justification
    readers: list[UserId] = Field(max_length=MAX_READERS)
    duration_days: int = Field(ge=1, le=MAX_REVEAL_DAYS)
    status: RevealStatus
    approved_by: list[UserId] = Field(default_factory=list, max_length=2)
    approved_at: AwareDatetime | None = None
    expires_at: AwareDatetime | None = None
    file_reads: list[RevealFileRead] = Field(
        default_factory=list,
        max_length=MAX_REVEAL_FILE_READS,
        description="The case files downloaded under this reveal, oldest first (AN-061).",
    )
    masked: bool = Field(default=False, description=f"{MASKED_DESCRIPTION} The text is ``reason``.")

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _insider_case(self.ticket_id)
        _unique(self.readers, "readers")
        self._reads_while_running()
        if self.requested_by in self.readers:
            msg = "the requester is a reader anyway, never named twice"
            raise ValueError(msg)
        deciders = set(self.approved_by)
        if len(deciders) != len(self.approved_by):
            msg = "the two approvers are distinct persons"
            raise ValueError(msg)
        if deciders & {self.requested_by, *self.readers}:
            msg = "neither approver is the requester or a named reader"
            raise ValueError(msg)
        granted = self.status in {RevealStatus.APPROVED, RevealStatus.EXPIRED}
        if granted != (self.approved_at is not None):
            msg = "approvedAt is set exactly for an approved (or expired) reveal"
            raise ValueError(msg)
        if (self.approved_at is None) != (self.expires_at is None):
            msg = "approvedAt and expiresAt are set together"
            raise ValueError(msg)
        if self.status is RevealStatus.APPROVED and len(self.approved_by) != 2:
            msg = "an approved reveal has both approvers"
            raise ValueError(msg)
        if (
            self.approved_at is not None
            and self.expires_at is not None
            and self.expires_at <= self.approved_at
        ):
            msg = "a reveal expires after its approval"
            raise ValueError(msg)
        return self

    def _reads_while_running(self) -> None:
        holders = {self.requested_by, *self.readers}
        for read in self.file_reads:
            if read.read_by not in holders:
                msg = "a file is read under a reveal only by its requester or a named reader"
                raise ValueError(msg)
            if self.approved_at is None or self.expires_at is None:
                msg = "a file is read only under an approved reveal"
                raise ValueError(msg)
            if not self.approved_at <= read.read_at < self.expires_at:
                msg = "a file is read only while its reveal runs"
                raise ValueError(msg)


class RevealDecision(ContractModel):
    """``decideSubjectReveal``: one step, HR or Legal. The approvers decide without the
    identity: they see the pseudonymised case, the trigger and the reason (IR5)."""

    decision: ApprovalDecision
    note: PlainLine = Field(default="", max_length=MAX_NOTE)


class CaseRequestStatus(StrEnum):
    REQUESTED = "requested"
    APPROVED = "approved"
    REJECTED = "rejected"


class CaseDecision(ContractModel):
    """Legal's decision on a collection request or an extension, never by the requester."""

    decision: ApprovalDecision
    note: PlainLine = Field(default="", max_length=MAX_NOTE)


class CollectionRequestCreate(ContractModel):
    """``requestCollection``: a review of what existing logs already hold over a past window
    (IRG6). Real-time covert monitoring of the subject is not a KNOTS function."""

    sources: list[Slug] = Field(min_length=1, max_length=MAX_COLLECTION_SOURCES)
    window_start: AwareDatetime
    window_end: AwareDatetime
    reason: Justification

    @model_validator(mode="after")
    def _a_window(self) -> Self:
        _unique(self.sources, "sources")
        if self.window_end <= self.window_start:
            msg = "the window ends after it starts"
            raise ValueError(msg)
        return self


class CollectionRequest(ContractModel):
    """A collection request and Legal's decision (subject ``insider_collection``). The
    window is never longer than the configured maximum and never in the future (code)."""

    id: Uuid
    ticket_id: InsiderCaseId
    sources: list[Slug] = Field(min_length=1, max_length=MAX_COLLECTION_SOURCES)
    window_start: AwareDatetime
    window_end: AwareDatetime
    reason: Justification
    requested_by: UserId
    requested_at: AwareDatetime
    status: CaseRequestStatus
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None
    masked: bool = Field(default=False, description=f"{MASKED_DESCRIPTION} The text is ``reason``.")

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _insider_case(self.ticket_id)
        _unique(self.sources, "sources")
        if self.window_end <= self.window_start or self.window_end > self.requested_at:
            msg = "the window is in the past, and ends after it starts"
            raise ValueError(msg)
        _decided(self.status, self.requested_by, self.decided_by, self.decided_at)
        return self


class InsiderExtensionCreate(ContractModel):
    """``requestInsiderExtension`` by the owning team: Legal extends the review date by at
    most the review period, with a reason (IR6). The total case duration stays within the
    ceiling in code (365 days)."""

    days: int = Field(ge=1, le=MAX_EXTENSION_DAYS)
    reason: Justification


class InsiderExtension(ContractModel):
    """An extension and Legal's decision (subject ``insider_extension``)."""

    id: Uuid
    ticket_id: InsiderCaseId
    days: int = Field(ge=1, le=MAX_EXTENSION_DAYS)
    reason: Justification
    requested_by: UserId
    requested_at: AwareDatetime
    status: CaseRequestStatus
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None
    review_at: AwareDatetime | None = Field(
        default=None, description="The new review date, once approved."
    )
    masked: bool = Field(default=False, description=f"{MASKED_DESCRIPTION} The text is ``reason``.")

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _insider_case(self.ticket_id)
        _decided(self.status, self.requested_by, self.decided_by, self.decided_at)
        if (self.status is CaseRequestStatus.APPROVED) != (self.review_at is not None):
            msg = "reviewAt is the new review date of an approved extension only"
            raise ValueError(msg)
        return self


class StartApprovalDecision(ContractModel):
    """Legal's decision on the start of a whistleblowing case (IR2), never by the requester,
    always with a note: why the report justifies an investigation, or why it does not."""

    decision: ApprovalDecision
    note: PlainLine = Field(min_length=1, max_length=MAX_NOTE)


class StartApproval(ContractModel):
    """Legal's approval before a whistleblowing case leaves ``open`` (ADR 0029 IR2's trigger
    table; subject ``insider_start``). The owning team asks without free text (the report
    stays in the whistleblowing system); a ``legal_counsel`` who is not the requester decides
    with a note. One open request at a time; a rejection ends that request, and the team may
    ask again. The investigation starts only after an approved one (code)."""

    id: Uuid
    ticket_id: InsiderCaseId
    requested_by: UserId
    requested_at: AwareDatetime
    status: CaseRequestStatus
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None
    note: PlainLine | None = Field(
        default=None,
        max_length=MAX_NOTE,
        description="Legal's note with the decision, pseudonymised; none while requested.",
    )
    masked: bool = Field(default=False, description=f"{MASKED_DESCRIPTION} The text is ``note``.")

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _insider_case(self.ticket_id)
        _decided(self.status, self.requested_by, self.decided_by, self.decided_at)
        if (self.note is None) != (self.decided_by is None):
            msg = "a decided start approval carries Legal's note, an open one none"
            raise ValueError(msg)
        return self


def _decided(
    status: CaseRequestStatus,
    requested_by: str,
    decided_by: str | None,
    decided_at: AwareDatetime | None,
) -> None:
    if (decided_by is None) != (decided_at is None):
        msg = "decidedBy and decidedAt are set together"
        raise ValueError(msg)
    if (status is CaseRequestStatus.REQUESTED) != (decided_by is None):
        msg = "a decided request names its decider, an open one none"
        raise ValueError(msg)
    if decided_by is not None and decided_by == requested_by:
        msg = "the requester never decides their own request"
        raise ValueError(msg)


INSIDER_ENTITY_REF_PATTERN: Final = (
    r"^(psn-[0-9a-f]{16}(/device-[1-9][0-9]{0,2})?|[a-z_]+:[^\s/]{1,250})$"
)
InsiderEntityRef = Annotated[str, StringConstraints(pattern=INSIDER_ENTITY_REF_PATTERN)]
"""An entity reference as a case reader sees it: the subject's user entity as its pseudonym
id (``psn-<16 hex>``), the subject's devices as ``psn-<16 hex>/device-<n>``, every other
entity as its id (``<kind>:<key>``)."""
MAX_INSIDER_EVIDENCE: Final = 200


class InsiderAttachment(ContractModel):
    """The metadata of a file on the case, its name pseudonymised for every reader, a reveal
    holder included (IR4). The bytes leave only through ``downloadInsiderCaseFile``, to a
    holder of a running reveal of the owning team, as an attachment (AN-061)."""

    id: Uuid
    entry_id: Uuid
    file_name: str = Field(min_length=1, max_length=MAX_FILE_NAME)
    media_type: AttachmentMediaType
    kind: AttachmentKind
    size_bytes: int = Field(ge=0)
    scan_status: AttachmentScanStatus
    created_by: UserId | None = None
    created_at: AwareDatetime
    masked: bool = Field(
        default=False, description=f"{MASKED_DESCRIPTION} The text is ``fileName``."
    )


class InsiderActivityEntry(ContractModel):
    """One entry of the case's activity (``listInsiderCaseActivity``), pseudonymised for
    every reader without an active reveal (IR4, IR10)."""

    id: Uuid
    ticket_id: InsiderCaseId
    kind: ActivityKind
    actor_id: UserId | None = None
    via: Slug | None = None
    text_md: str = Field(max_length=MAX_MARKDOWN)
    html: str = Field(default="", description="Server-rendered, sanitized HTML of ``textMd``.")
    entity_ref: InsiderEntityRef | None = None
    created_at: AwareDatetime
    edited_at: AwareDatetime | None = None
    attachments: list[InsiderAttachment] = Field(default_factory=list, max_length=5)
    masked: bool = Field(default=False, description=f"{MASKED_DESCRIPTION} The text is ``textMd``.")

    @model_validator(mode="after")
    def _a_case(self) -> Self:
        _insider_case(self.ticket_id)
        return self


class InsiderActivityQuery(ContractModel):
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class InsiderCommentCreate(ContractModel):
    """``addInsiderCaseComment``: a comment of the owning team, stored pseudonymised (every
    alias of the subject is replaced before it is written). No files, no mentions."""

    text_md: str = Field(min_length=1, max_length=MAX_MARKDOWN)


class InsiderEvidenceSignal(ContractModel):
    """A signal linked to the case, pseudonymised: its metadata, never its raw row."""

    id: Uuid
    source_id: Slug
    kind: SignalKind
    severity: SignalSeverity
    title: str = Field(min_length=1, max_length=300)
    observed_at: AwareDatetime
    entity_refs: list[InsiderEntityRef] = Field(default_factory=list, max_length=100)
    masked: bool = Field(default=False, description=f"{MASKED_DESCRIPTION} The text is ``title``.")


class InsiderEvidenceSection(ContractModel):
    """An enrichment section of the case, its data pseudonymised."""

    kind: ContextSectionKind
    status: ContextStatus
    source: Slug | None = None
    fetched_at: AwareDatetime | None = None
    data: dict[str, JsonValue] = Field(default_factory=dict)


class InsiderCaseEvidence(ContractModel):
    """``getInsiderCaseEvidence``: what the case holds, through the pseudonymising
    serializer (IR4): attachment metadata, linked signals and enrichment sections. Raw
    Bronze rows are never served (counted only); file bytes only through
    ``downloadInsiderCaseFile`` (AN-061)."""

    ticket_id: InsiderCaseId
    attachments: list[InsiderAttachment] = Field(
        default_factory=list, max_length=MAX_INSIDER_EVIDENCE
    )
    signals: list[InsiderEvidenceSignal] = Field(
        default_factory=list, max_length=MAX_INSIDER_EVIDENCE
    )
    context_sections: list[InsiderEvidenceSection] = Field(default_factory=list, max_length=20)
    bronze_rows: int = Field(
        default=0, ge=0, description="Linked Bronze evidence rows: a count, never their content."
    )

    @model_validator(mode="after")
    def _a_case(self) -> Self:
        _insider_case(self.ticket_id)
        return self


InsiderCase.model_rebuild()
