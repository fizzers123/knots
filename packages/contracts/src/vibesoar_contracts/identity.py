"""Identity management: group memberships with provenance, joiner/mover/leaver, access
reviews and incident response actions on accounts (VS-024)."""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.actions import ActionRun
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.entities import Provenance
from vibesoar_contracts.ids import EntityId, GroupId, Slug, TicketId, UserId
from vibesoar_contracts.masked import MASK_MARKER, MASKED_FIELDS_DESCRIPTION, unique_masked


class Directory(StrEnum):
    """Where a group lives. The values are the connector ids that provision it."""

    ACTIVE_DIRECTORY = "active-directory"
    ENTRA_ID = "entra-id"


class MembershipState(StrEnum):
    REQUESTED = "requested"
    """Waiting for the request ticket's approvals."""
    PROVISIONING = "provisioning"
    """Approved; the add-member action runs."""
    ACTIVE = "active"
    SUSPENDING = "suspending"
    """Temporary removal requested; the remove action waits for approval or runs."""
    SUSPENDED = "suspended"
    """Temporarily removed until the incident is resolved."""
    RESTORING = "restoring"
    """The incident is resolved; the add-member action runs."""
    REMOVING = "removing"
    REMOVED = "removed"
    REJECTED = "rejected"
    """The request ticket was rejected or closed before provisioning."""
    FAILED = "failed"
    """A connector action failed. Needs a person."""


class ReviewDecision(StrEnum):
    CONFIRM = "confirm"
    REVOKE = "revoke"


class ResponseActionKind(StrEnum):
    RESET_PASSWORD = "reset_password"  # noqa: S105 an action name, not a secret
    REVOKE_SESSIONS = "revoke_sessions"
    REQUIRE_MFA_REREGISTRATION = "require_mfa_reregistration"


class LeaverStatus(StrEnum):
    SCHEDULED = "scheduled"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class RoleTemplate(ContractModel):
    """The access a job role gets, for example Finance Accountant."""

    id: Slug
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=500)
    group_ids: list[GroupId] = Field(min_length=1, max_length=50)


class IdentityGroup(ContractModel):
    id: GroupId
    entity_id: EntityId
    display_name: str = Field(min_length=1, max_length=300)
    directory: Directory
    owner_id: UserId | None = Field(description="Business owner. Approves requests and reviews.")
    technical_owner_group_id: GroupId | None = None


class TemporaryRemoval(ContractModel):
    incident_ticket_id: TicketId
    requested_by: UserId
    requested_at: AwareDatetime
    reason: str = Field(max_length=2000)
    restored_at: AwareDatetime | None = None
    cancelled: bool = Field(
        default=False, description="Reverted before the removal ran, or ended by a leaver."
    )


class MembershipReview(ContractModel):
    ticket_id: TicketId
    decision: ReviewDecision | None = None
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None


class MembershipMaskedField(StrEnum):
    """What a membership replaces for a reader without need to know (NFR-07, AN-112,
    :mod:`vibesoar_contracts.masked`); its provenance names its own (``Provenance``).

    - ``updatedAt`` is withheld (``null``) where a ticket it can equal masks its dates for
      the reader, or does not load for them (fail closed): every ticket the membership
      names (request, pending change, scheduled removal, review, incident) and, for a
      removed membership, the person's mover and leaver tickets. Submitting a request and
      the pass that implements it move the ticket in the same instant as the membership.
    - ``temporaryRemoval.reason`` keeps the marker where the incident masks its description
      for the reader, or does not load for them: free text that can repeat the incident.
    - ``temporaryRemoval.restoredAt`` is withheld where the incident masks its dates, or
      does not load: the restore follows the incident's resolution within one pass."""

    UPDATED_AT = "updatedAt"
    TEMPORARY_REMOVAL_REASON = "temporaryRemoval.reason"
    TEMPORARY_REMOVAL_RESTORED_AT = "temporaryRemoval.restoredAt"


class Membership(ContractModel):
    """One user in one group, with the request that granted it (provenance)."""

    id: EntityId
    user_id: UserId
    group_id: GroupId
    group_name: str = Field(min_length=1, max_length=300)
    directory: Directory
    state: MembershipState
    provenance: Provenance
    pending_run_ids: list[str] = Field(default_factory=list)
    temporary_removal: TemporaryRemoval | None = None
    review: MembershipReview | None = None
    scheduled_removal_at: AwareDatetime | None = None
    updated_at: AwareDatetime | None = Field(
        description="``null`` exactly where ``maskedFields`` names it (AN-112)."
    )
    masked_fields: list[MembershipMaskedField] = Field(
        default_factory=list,
        max_length=len(MembershipMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> "Membership":
        """``updatedAt`` is null exactly where named; a named removal field needs a
        removal, its reason then is the marker (``MASK_MARKER``) and its restore time is
        null."""
        unique_masked(self.masked_fields)
        named = set(self.masked_fields)
        if (self.updated_at is None) != (MembershipMaskedField.UPDATED_AT in named):
            msg = "updatedAt is null exactly where maskedFields names it"
            raise ValueError(msg)
        removal = self.temporary_removal
        removal_named = named - {MembershipMaskedField.UPDATED_AT}
        if removal_named and removal is None:
            msg = "a masked removal field needs a temporary removal"
            raise ValueError(msg)
        if removal is None:
            return self
        if (
            MembershipMaskedField.TEMPORARY_REMOVAL_REASON in named
            and removal.reason != MASK_MARKER
        ):
            msg = "temporaryRemoval.reason is named masked, so it holds the marker"
            raise ValueError(msg)
        if (
            MembershipMaskedField.TEMPORARY_REMOVAL_RESTORED_AT in named
            and removal.restored_at is not None
        ):
            msg = "temporaryRemoval.restoredAt is named masked, so it is null"
            raise ValueError(msg)
        return self


class LeaverSchedule(ContractModel):
    ticket_id: TicketId
    effective_at: AwareDatetime
    status: LeaverStatus
    run_ids: list[str] = Field(default_factory=list)


class UserIdentity(ContractModel):
    user_id: UserId
    entity_id: EntityId
    display_name: str = Field(min_length=1, max_length=300)
    template_id: Slug | None = None
    leaver: LeaverSchedule | None = None
    memberships: list[Membership]


class AccessRequestCreate(ContractModel):
    """Attach a membership to an ``open`` ACC-REQ ticket and submit it for approval."""

    ticket_id: TicketId
    user_id: UserId
    group_id: GroupId
    reason: str = Field(min_length=1, max_length=2000)


class JoinerCreate(ContractModel):
    ticket_id: TicketId
    user_id: UserId
    display_name: str = Field(min_length=1, max_length=200)
    template_id: Slug


class MoverCreate(ContractModel):
    ticket_id: TicketId
    user_id: UserId
    template_id: Slug
    effective_at: AwareDatetime | None = Field(
        default=None, description="When the old role's groups go. Default: once approved."
    )


class LeaverCreate(ContractModel):
    ticket_id: TicketId
    user_id: UserId
    effective_at: AwareDatetime


class LifecyclePlan(ContractModel):
    """What a joiner, mover or leaver will do."""

    ticket_id: TicketId
    user_id: UserId
    ticket_state: Slug
    add_group_ids: list[GroupId] = Field(default_factory=list)
    remove_group_ids: list[GroupId] = Field(default_factory=list)
    effective_at: AwareDatetime | None = None
    memberships: list[Membership] = Field(default_factory=list)


class AccessReviewCreate(ContractModel):
    ticket_id: TicketId
    group_id: GroupId


class AccessReview(ContractModel):
    ticket_id: TicketId
    group_id: GroupId
    owner_id: UserId | None
    items: list[Membership]
    open_items: int = Field(ge=0)


class ReviewDecisionRequest(ContractModel):
    user_id: UserId
    decision: ReviewDecision
    note: str = Field(default="", max_length=2000)


class ResponseActionCreate(ContractModel):
    """A response action on an incident. The reason goes to the connector as the ticket id."""

    ticket_id: TicketId
    user_id: UserId
    action: ResponseActionKind


class TemporaryRemovalCreate(ContractModel):
    """Remove a user from groups until the incident is resolved, then restore them."""

    ticket_id: TicketId
    user_id: UserId
    group_ids: list[GroupId] = Field(min_length=1, max_length=20)
    reason: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def _distinct(self) -> "TemporaryRemovalCreate":
        if len(set(self.group_ids)) != len(self.group_ids):
            msg = "groupIds must be distinct"
            raise ValueError(msg)
        return self


class IdentityActionRun(ContractModel):
    """An action run requested by the identity module, with its approval steps."""

    run: ActionRun
    title: str = Field(min_length=1, max_length=200)
    approvals: list[Approval] = Field(default_factory=list)


class ResponseOutcome(ContractModel):
    ticket_id: TicketId
    user_id: UserId
    runs: list[IdentityActionRun]
    memberships: list[Membership] = Field(default_factory=list)


class GroupMembers(ContractModel):
    group: IdentityGroup
    memberships: list[Membership]
