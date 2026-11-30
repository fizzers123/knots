"""Legal holds (ADR 0029 IR7): a record, not a ticket, that freezes the evidence of one or
more tickets of any type.

> **Decision support, not legal advice.** Legal orders and releases a hold; KNOTS records
> it and makes its own delete paths obey it.

A hold (``LH-<n>``) is ordered by a ``legal_counsel`` with Legal's own reference (for
example ``LH-2026-019``) and a reason, over tickets with their children and links. It holds
their attachments, their linked signals and those signals' Bronze rows (copied into
``bronze_evidence`` at once), a snapshot of their enrichment sections, their action-run
results and their activity. Every delete path checks holds first and refuses with
``legal_hold`` (AN-024 lists them). External holds (a mailbox, a OneDrive, a device image)
are done in the product and tracked here as tasks (ADR 0029 Q8 A). A release is requested
by a ``legal_counsel`` and decided by a second person, never the requester or the orderer
(NFR-05); who that is, is the ``rbac`` content's release step.
"""

from enum import StrEnum
from typing import Annotated, Final, Self

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.breaches import MAX_NOTE, MAX_REFERENCE, PlainLine
from vibesoar_contracts.config import Justification
from vibesoar_contracts.enums import ApprovalDecision
from vibesoar_contracts.ids import Slug, TicketId, UserId, Uuid

LEGAL_HOLD_ID_PATTERN: Final = r"^LH-[1-9][0-9]{0,8}$"
LegalHoldId = Annotated[str, StringConstraints(pattern=LEGAL_HOLD_ID_PATTERN)]
"""``LH-<n>``, from a sequence. Not Legal's own reference, which is a field of its own."""

MAX_HELD_TICKETS: Final = 50
MAX_TASKS: Final = 50


def _unique(values: list[str], what: str) -> None:
    if len(set(values)) != len(values):
        msg = f"{what} must be unique"
        raise ValueError(msg)


class LegalHoldStatus(StrEnum):
    ACTIVE = "active"
    RELEASE_REQUESTED = "release_requested"
    """Still holding: a release waits for the second person."""
    RELEASED = "released"
    """Normal retention runs again from the release's day."""


class LegalHoldObjectKind(StrEnum):
    """What a hold freezes (IR7)."""

    TICKET = "ticket"
    ATTACHMENT = "attachment"
    SIGNAL = "signal"
    BRONZE_ROW = "bronze_row"
    ENRICHMENT_SNAPSHOT = "enrichment_snapshot"
    ACTION_RUN_RESULT = "action_run_result"


class LegalHoldCreate(ContractModel):
    """``orderLegalHold`` by a ``legal_counsel``."""

    legal_reference: PlainLine = Field(
        min_length=1, max_length=MAX_REFERENCE, description="Legal's own reference."
    )
    reason: Justification
    ticket_ids: list[TicketId] = Field(min_length=1, max_length=MAX_HELD_TICKETS)
    include_children: bool = True
    include_links: bool = True

    @model_validator(mode="after")
    def _unique_tickets(self) -> Self:
        _unique(self.ticket_ids, "ticketIds")
        return self


class LegalHoldTaskCreate(ContractModel):
    """``addLegalHoldTask``: an external hold to be done in the product (Q8 A)."""

    product: Slug = Field(description="For example ``exchange``, ``onedrive``, ``defender``.")
    object_ref: PlainLine = Field(
        min_length=1,
        max_length=MAX_REFERENCE,
        description="What to hold, in the product's terms and with the case's pseudonyms.",
    )


class LegalHoldTaskConfirm(ContractModel):
    """``confirmLegalHoldTask``: the product's own hold is in place."""

    product_reference: PlainLine = Field(min_length=1, max_length=MAX_REFERENCE)
    note: PlainLine = Field(default="", max_length=MAX_NOTE)


class LegalHoldTask(ContractModel):
    id: Uuid
    product: Slug
    object_ref: PlainLine = Field(min_length=1, max_length=MAX_REFERENCE)
    created_by: UserId
    created_at: AwareDatetime
    confirmed_by: UserId | None = None
    confirmed_at: AwareDatetime | None = None
    product_reference: PlainLine | None = Field(
        default=None, min_length=1, max_length=MAX_REFERENCE
    )

    @model_validator(mode="after")
    def _confirmed_together(self) -> Self:
        confirmed = (self.confirmed_by, self.confirmed_at, self.product_reference)
        if any(v is None for v in confirmed) and any(v is not None for v in confirmed):
            msg = "confirmedBy, confirmedAt and productReference are set together"
            raise ValueError(msg)
        return self


class LegalHoldReleaseRequest(ContractModel):
    """``requestLegalHoldRelease`` by a ``legal_counsel``."""

    reason: Justification


class LegalHoldReleaseDecision(ContractModel):
    """``decideLegalHoldRelease`` by the release step's person (subject
    ``legal_hold_release``): never the requester or the orderer."""

    decision: ApprovalDecision
    note: PlainLine = Field(default="", max_length=MAX_NOTE)


class LegalHoldRelease(ContractModel):
    id: Uuid
    requested_by: UserId
    requested_at: AwareDatetime
    reason: Justification
    decision: ApprovalDecision | None = None
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _decided_together(self) -> Self:
        decided = (self.decision, self.decided_by, self.decided_at)
        if any(v is None for v in decided) and any(v is not None for v in decided):
            msg = "decision, decidedBy and decidedAt are set together"
            raise ValueError(msg)
        if self.decided_by is not None and self.decided_by == self.requested_by:
            msg = "the requester never decides the release"
            raise ValueError(msg)
        return self


class LegalHold(ContractModel):
    """A hold as ``legal_counsel``, ``auditor`` and (as a banner) the held tickets'
    readers see it."""

    id: LegalHoldId
    legal_reference: PlainLine = Field(min_length=1, max_length=MAX_REFERENCE)
    reason: Justification
    status: LegalHoldStatus
    ordered_by: UserId
    ordered_at: AwareDatetime
    ticket_ids: list[TicketId] = Field(min_length=1, max_length=MAX_HELD_TICKETS)
    object_counts: dict[LegalHoldObjectKind, int] = Field(
        default_factory=dict, description="What the hold froze, by kind: counts, never values."
    )
    tasks: list[LegalHoldTask] = Field(default_factory=list, max_length=MAX_TASKS)
    release: LegalHoldRelease | None = None
    released_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _unique(self.ticket_ids, "ticketIds")
        if any(count < 0 for count in self.object_counts.values()):
            msg = "object counts are not negative"
            raise ValueError(msg)
        released = self.status is LegalHoldStatus.RELEASED
        if released != (self.released_at is not None):
            msg = "releasedAt is set exactly for a released hold"
            raise ValueError(msg)
        approved = self.release is not None and self.release.decision is ApprovalDecision.APPROVE
        if released and not approved:
            msg = "a released hold has its approved release"
            raise ValueError(msg)
        pending = self.status is LegalHoldStatus.RELEASE_REQUESTED
        if pending and (self.release is None or self.release.decision is not None):
            msg = "a release-requested hold has its open release"
            raise ValueError(msg)
        if self.release is not None and self.release.decided_by == self.ordered_by:
            msg = "the orderer never decides the release"
            raise ValueError(msg)
        return self


class LegalHoldQuery(ContractModel):
    """``listLegalHolds``: holds on one ticket, or every hold (``legal_counsel``,
    ``auditor``)."""

    ticket_id: TicketId | None = None
    status: list[LegalHoldStatus] = Field(default_factory=list, max_length=3)
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)
