"""Users, assignment groups and step providers."""

from pydantic import AwareDatetime, Field

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Capability, Role, Step, Topic
from vibesoar_contracts.ids import GroupId, ProviderId, UserId
from vibesoar_contracts.roles import ActiveRole, RoleActivationPolicy, RoleConflict


class User(ContractModel):
    id: UserId
    display_name: str = Field(min_length=1, max_length=200)
    roles: list[Role] = Field(
        description="The roles the caller works in now: active and still eligible (LV-040)."
    )
    group_ids: list[GroupId] = Field(default_factory=list)


class UserSummary(ContractModel):
    """A person of the directory cache by name, for people pickers and display names."""

    id: UserId
    display_name: str = Field(min_length=1, max_length=200)


class UserQuery(ContractModel):
    """``listUsers``: active people, by ID; ``q`` matches the ID or the display name."""

    q: str | None = Field(default=None, min_length=2, max_length=100)
    group_id: GroupId | None = Field(default=None, description="Members of this team only.")
    cursor: UserId | None = Field(default=None, description="The last ID of the page before.")
    limit: int = Field(default=50, ge=1, le=200)


class Session(ContractModel):
    """The caller's session (``GET /me``). Contains no tokens (NFR-08)."""

    user: User
    expires_at: AwareDatetime
    idle_expires_at: AwareDatetime
    step_up_at: AwareDatetime | None = None
    direct_reports: list[UserSummary] = Field(
        default_factory=list,
        max_length=200,
        description="Active people whose line manager the caller is (directory), for the "
        "portal's 'a person I manage'.",
    )
    eligible_roles: list[Role] = Field(
        default_factory=list,
        description="Every role the identity provider lists for the caller (LV-040 R1).",
    )
    active_roles: list[ActiveRole] = Field(
        default_factory=list,
        description="The roles active now, each with its expiry; their roles are user.roles.",
    )
    default_role: Role | None = Field(
        default=None, description="The role a new session starts with."
    )
    conflicts: list[RoleConflict] = Field(
        default_factory=list,
        description="Pairs of eligible roles that are never active together (R3).",
    )
    demo_password_only: bool | None = Field(
        default=None,
        description="True when this stack accepts sign-ins and step-ups without a second "
        "factor (VIBESOAR_AUTH_DEMO_PASSWORD_ONLY, demo stacks only): show a 'Demo: no MFA' "
        "notice. Set for every session, whichever factor it used. Absent otherwise.",
    )
    role_rules: list[RoleActivationPolicy] = Field(
        default_factory=list,
        description="Per eligible role: time box and whether a step-up is needed (R2).",
    )


class AssignmentGroup(ContractModel):
    id: GroupId
    name: str = Field(min_length=1, max_length=200)
    capability: Capability
    topic: Topic = Field(
        description="What the team works on (ADR 0020 U4); the sidebar groups team queues by it."
    )
    members: list[UserId]


class StepProvider(ContractModel):
    capability: Capability
    step: Step
    provider: ProviderId
