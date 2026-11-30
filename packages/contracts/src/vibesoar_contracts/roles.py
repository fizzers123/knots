"""Role activation (LV-040): eligible roles, active roles and their time boxes.

The identity provider's realm roles are what a person is **eligible** for. A KNOTS session
starts with the default role only; the person activates further eligible roles for a time
box, with a justification. The rules (time boxes, step-up, the conflict matrix) live in
``vibesoar_policy.roles``.
"""

from enum import StrEnum
from typing import Self

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Role
from vibesoar_contracts.ids import TicketId, UserId, Uuid

JUSTIFICATION_MAX = 200
"""Characters of an activation's justification (R2)."""
ACTIVATION_MINUTES_MIN = 15
ACTIVATION_MINUTES_MAX = 480
"""The longest time box of any role (8 h). Shorter caps per role: ``RoleActivationPolicy``."""


class ActiveRoleSource(StrEnum):
    ALWAYS = "always"
    """``employee``: active for the whole session whenever the person is eligible."""
    DEFAULT = "default"
    """The person's default role, opened at sign-in."""
    REQUESTED = "requested"
    """Activated by the person, with a justification."""


class RoleActivationReason(StrEnum):
    """Why an activation row exists."""

    DEFAULT = "default"
    REQUESTED = "requested"


class RoleActivationEndReason(StrEnum):
    DEACTIVATED = "deactivated"
    """The person ended it early."""
    EXPIRED = "expired"
    """The time box ran out (server side)."""
    SESSION_ENDED = "session_ended"
    """Sign-out, session timeout, or the identity provider ended the session."""
    INELIGIBLE = "ineligible"
    """The identity provider no longer lists the role for the person."""


class RoleConflictRule(StrEnum):
    AUDITOR_ALONE = "auditor_alone"
    """``auditor`` is active alone (``employee`` aside)."""
    PLATFORM_ADMIN_SEPARATE = "platform_admin_separate"
    """``platform_admin`` is never active together with a business role."""
    CASE_ROLE_ALONE = "case_role_alone"
    """``hr_case_officer`` and ``legal_counsel`` are each active alone (``employee`` aside;
    ADR 0029 IR3): an HR or Legal session reads no signal and decides no action run."""


class ActiveRole(ContractModel):
    """A role the caller holds right now. ``expiresAt`` is when it ends at the latest."""

    role: Role
    source: ActiveRoleSource
    since: AwareDatetime
    expires_at: AwareDatetime
    activation_id: Uuid | None = Field(
        default=None, description="The activation row; absent for an always-active role."
    )
    ticket_id: TicketId | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.expires_at <= self.since:
            raise ValueError("expiresAt must be after since")
        if (self.source is ActiveRoleSource.ALWAYS) != (self.activation_id is None):
            raise ValueError("exactly the always-active roles have no activation")
        return self


class RoleConflict(ContractModel):
    """``role`` cannot be active together with ``conflictsWith`` (both eligible roles)."""

    role: Role
    rule: RoleConflictRule
    conflicts_with: list[Role] = Field(min_length=1)


class RoleActivationPolicy(ContractModel):
    """How the caller may activate one of their eligible roles."""

    role: Role
    always_active: bool = False
    """``employee``: never activated or deactivated."""
    step_up_required: bool
    step_up_max_age_seconds: int | None = Field(default=None, ge=1)
    """How recent the step-up must be when ``stepUpRequired``."""
    default_duration_minutes: int = Field(ge=ACTIVATION_MINUTES_MIN, le=ACTIVATION_MINUTES_MAX)
    max_duration_minutes: int = Field(ge=ACTIVATION_MINUTES_MIN, le=ACTIVATION_MINUTES_MAX)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.default_duration_minutes > self.max_duration_minutes:
            raise ValueError("defaultDurationMinutes exceeds maxDurationMinutes")
        if self.step_up_required != (self.step_up_max_age_seconds is not None):
            raise ValueError("stepUpMaxAgeSeconds goes with stepUpRequired")
        return self


class RoleActivation(ContractModel):
    """One activation, as recorded (``listRoleActivations``)."""

    id: Uuid
    user_id: UserId
    role: Role
    reason: RoleActivationReason
    session_id: Uuid
    """The public session reference of the audit records, never the cookie."""
    started_at: AwareDatetime
    expires_at: AwareDatetime
    ended_at: AwareDatetime | None = None
    end_reason: RoleActivationEndReason | None = None
    justification: str | None = Field(default=None, min_length=1, max_length=JUSTIFICATION_MAX)
    ticket_id: TicketId | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.expires_at <= self.started_at:
            raise ValueError("expiresAt must be after startedAt")
        if (self.ended_at is None) != (self.end_reason is None):
            raise ValueError("endedAt and endReason go together")
        if self.ended_at is not None and self.ended_at < self.started_at:
            raise ValueError("endedAt is before startedAt")
        if (self.reason is RoleActivationReason.REQUESTED) != (self.justification is not None):
            raise ValueError("a requested activation has a justification, a default one none")
        return self


class RoleActivationCreate(ContractModel):
    """``activateRole``. The justification is plain text without client data."""

    role: Role
    duration_minutes: int | None = Field(
        default=None,
        ge=ACTIVATION_MINUTES_MIN,
        le=ACTIVATION_MINUTES_MAX,
        description="Absent: the role's default time box (RoleActivationPolicy).",
    )
    justification: str = Field(min_length=3, max_length=JUSTIFICATION_MAX)
    ticket_id: TicketId | None = Field(
        default=None, description="A work item the activation is for; the caller must read it."
    )


class RoleActivationQuery(ContractModel):
    """``listRoleActivations``: the caller's own; an active auditor sees everyone's."""

    user_id: UserId | None = None
    active_only: bool = False
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)
