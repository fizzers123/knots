"""Just-in-time privileged access sessions."""

from pydantic import AwareDatetime, Field

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import AccessEndReason, AccessMethod, AccessSessionStatus
from vibesoar_contracts.ids import ConnectorId, EntityId, Slug, TicketId, UserId, Uuid

MAX_SESSION_MINUTES = 240


class AccessSession(ContractModel):
    id: Uuid
    ticket_id: TicketId
    target_entity_id: EntityId
    role: Slug
    pam_provider: ConnectorId
    account: str = Field(min_length=1, max_length=128)
    method: AccessMethod
    status: AccessSessionStatus
    started_at: AwareDatetime | None = None
    expires_at: AwareDatetime | None = None
    ended_at: AwareDatetime | None = None
    end_reason: AccessEndReason | None = None
    recording_ref: str | None = Field(default=None, max_length=256)
    review_required: bool = Field(
        default=False, description="Auto-approved; needs an after-the-fact review."
    )
    reviewed_by: UserId | None = None
    created_at: AwareDatetime | None = None


class AccessSessionCreate(ContractModel):
    target_entity_id: EntityId
    role: Slug | None = Field(default=None, description="Defaults to the role for the target.")
    minutes: int = Field(default=60, ge=15, le=MAX_SESSION_MINUTES)


class AccessSessionExtend(ContractModel):
    minutes: int = Field(ge=15, le=MAX_SESSION_MINUTES)
