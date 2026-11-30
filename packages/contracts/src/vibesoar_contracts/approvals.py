"""Four-eyes approvals (NFR-05)."""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalStepLabel,
    ApprovalStepStatus,
    ApprovalSubjectType,
)
from vibesoar_contracts.ids import GroupId, UserId, Uuid
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked


class ApprovalMaskedField(StrEnum):
    """What an approval replaces for a reader without need to know (NFR-07, AN-107,
    :mod:`vibesoar_contracts.masked`): the note, where the title or the description of its
    ticket is masked for the reader. A note is free text that can repeat them, so it keeps
    the marker. The approver reading their own note sees it: their own act."""

    NOTE = "note"


class Approval(ContractModel):
    id: Uuid
    subject_type: ApprovalSubjectType
    subject_id: str = Field(min_length=1, max_length=64)
    step: int = Field(ge=1, description="1 for the first approver, 2 for the second, ...")
    requested_by: UserId
    approver_group_id: GroupId | None = None
    approver_id: UserId | None = None
    decision: ApprovalDecision | None = None
    note: str = Field(default="", max_length=2000)
    decided_at: AwareDatetime | None = None
    masked_fields: list[ApprovalMaskedField] = Field(
        default_factory=list,
        max_length=len(ApprovalMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _decided_consistently(self) -> "Approval":
        unique_masked(self.masked_fields)
        if ApprovalMaskedField.NOTE in self.masked_fields and not self.note:
            msg = "note is masked only where there is one"
            raise ValueError(msg)
        decided = (self.decision, self.approver_id, self.decided_at)
        if any(v is None for v in decided) and any(v is not None for v in decided):
            msg = "decision, approver_id and decided_at are set together"
            raise ValueError(msg)
        if self.approver_id is not None and self.approver_id == self.requested_by:
            msg = "requester and approver must differ"
            raise ValueError(msg)
        return self


class ApprovalQuery(ContractModel):
    pending: bool = True
    subject_type: ApprovalSubjectType | None = None


class ApprovalDecisionRequest(ContractModel):
    decision: ApprovalDecision
    note: str = Field(default="", max_length=2000)


DECIDED_STEP = frozenset({ApprovalStepStatus.APPROVED, ApprovalStepStatus.REJECTED})


class ApprovalProgressStep(ContractModel):
    """One approval step in role terms (``label``), never naming a person: what a
    requester sees of the approval progress.

    ``decidedAt`` belongs to an approved or rejected step only. Whether every decided step
    carries it is the list's rule (:func:`check_steps`): it is withheld (``null``) exactly
    where the item's ``maskedFields`` names it, because the ticket's own dates are masked
    for the reader (NFR-07, AN-105)."""

    step: int = Field(ge=1)
    label: ApprovalStepLabel
    status: ApprovalStepStatus
    decided_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _decided(self) -> "ApprovalProgressStep":
        if self.decided_at is not None and self.status not in DECIDED_STEP:
            msg = "decided_at is set only for an approved or rejected step"
            raise ValueError(msg)
        return self


def check_steps(steps: list[ApprovalProgressStep], *, decided_at_withheld: bool = False) -> None:
    """Steps are numbered 1..n in order, and every approved or rejected step says when it
    was decided, unless its item withholds ``decidedAt`` (AN-105): then no step carries
    it, and at least one step is decided, since a withheld field is one the item has."""
    if [s.step for s in steps] != list(range(1, len(steps) + 1)):
        msg = "steps are numbered 1..n in order"
        raise ValueError(msg)
    decided = [s for s in steps if s.status in DECIDED_STEP]
    if decided_at_withheld:
        if not decided or any(s.decided_at is not None for s in steps):
            msg = "a withheld decidedAt is one a decided step has, and no step carries it"
            raise ValueError(msg)
    elif any(s.decided_at is None for s in decided):
        msg = "decided_at is set exactly for an approved or rejected step"
        raise ValueError(msg)
