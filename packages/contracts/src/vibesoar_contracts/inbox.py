"""The approvals inbox: what an approver needs to decide, in one item per request.

``listApprovalInbox`` lists every subject (request ticket, action run, JIT access session,
SOC suppression) whose next approval step the caller may decide now. Each item carries the
context to decide without opening the ticket, and only what the caller may read on that ticket: the
title CID-masked as for them, no summary of a masked ticket, earlier approvers by name
(an approver may know who decided before them), and segregation-of-duties conflicts in
full (as ``getMyRequest`` shows them to routed approvers).
"""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.approvals import DECIDED_STEP, ApprovalProgressStep, check_steps
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import ApprovalSubjectType, FourEyesRule, RiskClass, TicketType
from vibesoar_contracts.ids import (
    ActionId,
    ConnectorId,
    EntityId,
    Sha256Hex,
    Slug,
    SuppressionId,
    TicketId,
    UserId,
    Uuid,
    ticket_type_for_id,
)
from vibesoar_contracts.inventory import Environment
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked
from vibesoar_contracts.portal import EntitlementKind, PortService, SodConflict
from vibesoar_contracts.suppressions import SuppressionOutcome, SuppressionWidth

MAX_STEPS = 10


class ApprovalInboxStep(ApprovalProgressStep):
    """A step with who decided it (``approverId`` and name set exactly when decided, also
    where the item withholds ``decidedAt``: who decided is four-eyes context, not a time)."""

    approver_id: UserId | None = None
    approver_name: str | None = Field(default=None, max_length=200)

    @model_validator(mode="after")
    def _approver(self) -> "ApprovalInboxStep":
        if (self.approver_id is not None) != (self.status in DECIDED_STEP):
            msg = "approver_id is set exactly for a decided step"
            raise ValueError(msg)
        if self.approver_name is not None and self.approver_id is None:
            msg = "approver_name needs approver_id"
            raise ValueError(msg)
        return self


class ApprovalInboxEntitlement(ContractModel):
    id: Slug
    name: str = Field(min_length=1, max_length=200)
    kind: EntitlementKind


class ApprovalInboxFirewallRule(ContractModel):
    source_id: EntityId
    source_name: str | None = Field(default=None, max_length=300)
    destination_id: EntityId
    destination_name: str | None = Field(default=None, max_length=300)
    service: PortService
    environment: Environment
    temporary_until: AwareDatetime | None = Field(
        default=None, description="Absent for a permanent rule."
    )


class ApprovalInboxAction(ContractModel):
    action_id: ActionId
    title: str = Field(min_length=1, max_length=200)
    target_count: int = Field(ge=0)


class ApprovalInboxAccess(ContractModel):
    target_entity_id: EntityId
    role: str = Field(min_length=1, max_length=200)


class ApprovalInboxSuppression(ContractModel):
    """What a suppression's approver decides on (ADR 0025 S5): the scope in counts and
    enums, the binding hashes, never the reason text (it stays on the creating ticket)."""

    suppression_id: SuppressionId
    revision: int = Field(ge=1)
    source_id: ConnectorId
    width: SuppressionWidth
    outcome: SuppressionOutcome
    entity_count: int = Field(ge=0)
    days: int = Field(ge=1, le=90)
    renewal: bool = False
    scope_sha256: Sha256Hex
    preview_sha256: Sha256Hex
    preview_matched: int = Field(ge=0)


class ApprovalInboxMaskedField(StrEnum):
    """What an inbox item masks or withholds without need to know (NFR-07, AN-083): the
    title, as the ticket's ``maskedFields`` names it, and the summary of a request ticket
    whose text is masked (``null``, an empty list). ``requestedForName`` and ``riskClass``
    are derived from ``requestedForId`` and ``entitlement``, so withheld with them and not
    named (:mod:`vibesoar_contracts.masked`).

    ``steps.decidedAt`` (AN-105): a request ticket whose ``updatedAt`` or ``closedAt`` is
    masked for the reader withholds when its earlier steps were decided (``null``), since a
    decision sets the ticket's ``updatedAt`` and a rejection its ``closedAt``."""

    TITLE = "title"
    REQUESTED_FOR_ID = "requestedForId"
    ENTITLEMENT = "entitlement"
    FIREWALL_RULE = "firewallRule"
    SOD_CONFLICTS = "sodConflicts"
    STEPS_DECIDED_AT = "steps.decidedAt"


class ApprovalInboxItem(ContractModel):
    subject_type: ApprovalSubjectType
    subject_id: str = Field(min_length=1, max_length=64)
    approval_id: Uuid | None = Field(
        default=None,
        description="The caller's pending step for ``decideApproval`` (action runs and "
        "access sessions). Absent for request tickets, which are decided with "
        "``decideTicket``, and for suppressions, decided with ``decideSuppression``.",
    )
    ticket_id: TicketId
    ticket_type: TicketType
    title: str | None = Field(
        default=None,
        max_length=300,
        description="The ticket title as the caller sees it (CID mask without need to "
        "know); absent when the caller does not read the ticket.",
    )
    requested_by: UserId
    requester_name: str | None = Field(default=None, max_length=200)
    requested_for_id: UserId | None = Field(
        default=None, description="The person the access is for."
    )
    requested_for_name: str | None = Field(default=None, max_length=200)
    requested_at: AwareDatetime
    risk_class: RiskClass | None = None
    entitlement: ApprovalInboxEntitlement | None = None
    firewall_rule: ApprovalInboxFirewallRule | None = None
    action: ApprovalInboxAction | None = None
    access: ApprovalInboxAccess | None = None
    suppression: ApprovalInboxSuppression | None = None
    step: int = Field(ge=1, description="The step the caller decides.")
    steps_total: int = Field(ge=1, le=MAX_STEPS)
    steps: list[ApprovalInboxStep] = Field(min_length=1, max_length=MAX_STEPS)
    rule: FourEyesRule
    sod_conflicts: list[SodConflict] = Field(default_factory=list, max_length=50)
    masked_fields: list[ApprovalInboxMaskedField] = Field(
        default_factory=list,
        max_length=len(ApprovalInboxMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> "ApprovalInboxItem":
        unique_masked(self.masked_fields)
        named = set(self.masked_fields)
        if ApprovalInboxMaskedField.TITLE in named and self.title is None:
            msg = "a masked title is one the caller reads"
            raise ValueError(msg)
        withheld = {
            ApprovalInboxMaskedField.REQUESTED_FOR_ID: self.requested_for_id is None
            and self.requested_for_name is None,
            ApprovalInboxMaskedField.ENTITLEMENT: self.entitlement is None
            and self.risk_class is None,
            ApprovalInboxMaskedField.FIREWALL_RULE: self.firewall_rule is None,
            ApprovalInboxMaskedField.SOD_CONFLICTS: not self.sod_conflicts,
        }
        if any(name in named and not empty for name, empty in withheld.items()):
            msg = "a withheld field of the summary is empty"
            raise ValueError(msg)
        if named - {ApprovalInboxMaskedField.TITLE} and (
            self.subject_type is not ApprovalSubjectType.TICKET
        ):
            msg = "only a request ticket withholds its summary"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _consistent(self) -> "ApprovalInboxItem":
        if ticket_type_for_id(self.ticket_id) is not self.ticket_type:
            msg = f"id {self.ticket_id} does not match type {self.ticket_type}"
            raise ValueError(msg)
        decided_elsewhere = self.subject_type in (
            ApprovalSubjectType.TICKET,
            ApprovalSubjectType.SUPPRESSION,
        )
        if (self.approval_id is None) != decided_elsewhere:
            msg = "approval_id is set exactly for action runs and access sessions"
            raise ValueError(msg)
        if (self.suppression is not None) != (self.subject_type is ApprovalSubjectType.SUPPRESSION):
            msg = "a suppression item, and only one, names its suppression"
            raise ValueError(msg)
        if self.subject_type is ApprovalSubjectType.TICKET and self.subject_id != self.ticket_id:
            msg = "a ticket subject is the ticket itself"
            raise ValueError(msg)
        check_steps(
            list(self.steps),
            decided_at_withheld=ApprovalInboxMaskedField.STEPS_DECIDED_AT in self.masked_fields,
        )
        if len(self.steps) != self.steps_total or self.step > self.steps_total:
            msg = "step and steps must fit steps_total"
            raise ValueError(msg)
        return self


class ApprovalInboxQuery(ContractModel):
    subject_type: ApprovalSubjectType | None = None
    limit: int = Field(default=50, ge=1, le=200)
