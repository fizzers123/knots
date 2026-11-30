"""Data of the identity module: role templates and the connector actions it uses.

Role templates are data, not code: add a role here, not in the services. The action
specs mirror the actions of the AD and Entra connectors (``vibesoar_connectors_mock``)
so the API can check risk, four-eyes and blast radius before it queues a run. The worker
validates the params again against the connector's own spec when it executes them.
"""

from dataclasses import dataclass

from pydantic import Field

from vibesoar_contracts.actions import ActionDefinition
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.identity import Directory, ResponseActionKind, RoleTemplate
from vibesoar_contracts.ids import GroupId, TicketId, UserId, Uuid

ROLE_TEMPLATES: tuple[RoleTemplate, ...] = (
    RoleTemplate(
        id="finance-accountant",
        name="Finance Accountant",
        description="Accounting staff in Finance Zurich",
        group_ids=[
            "gg-zh-office-users",
            "gg-zh-finance",
            "gg-fs-zh01-finance-rw",
            "sg-m365-finance-apps",
        ],
    ),
    RoleTemplate(
        id="client-advisor",
        name="Client Advisor",
        description="Client advisory Zurich",
        group_ids=["gg-zh-office-users", "gg-zh-client-advisory"],
    ),
    RoleTemplate(
        id="soc-analyst",
        name="SOC Analyst",
        description="Security operations",
        group_ids=["gg-zh-office-users", "gg-zh-soc"],
    ),
)
TEMPLATES_BY_ID: dict[str, RoleTemplate] = {t.id: t for t in ROLE_TEMPLATES}


class IdentityParams(ContractModel):
    """Params of one connector action, the same JSON as the connectors expect.

    ``targets()`` counts against the blast radius.
    """

    def targets(self) -> list[str]:
        return []


class DirectoryGroupMemberParams(IdentityParams):
    user_id: UserId
    group_id: GroupId
    request_ticket_id: TicketId

    def targets(self) -> list[str]:
        return [f"user:{self.user_id}", f"group:{self.group_id}"]


class CloudGroupMemberParams(IdentityParams):
    user_id: UserId
    group_id: Uuid
    reason: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        return [f"user:{self.user_id}"]


class ResetPasswordParams(IdentityParams):
    user_id: UserId
    must_change_at_next_logon: bool = True
    reason: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        return [f"user:{self.user_id}"]


class DisableAccountParams(IdentityParams):
    user_id: UserId
    reason: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        return [f"user:{self.user_id}"]


class UsersParams(IdentityParams):
    user_ids: list[UserId] = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        return [f"user:{u}" for u in self.user_ids]


@dataclass(frozen=True)
class IdentityAction:
    id: str
    connector_id: str
    title: str
    risk_class: RiskClass
    params_model: type[IdentityParams]
    blast_radius_limit: int | None = None
    supports_dry_run: bool = True

    def definition(self) -> ActionDefinition:
        return ActionDefinition(
            id=self.id,
            capability=Capability.IDENTITY,
            title=self.title,
            risk_class=self.risk_class,
            params_schema=self.params_model.model_json_schema(by_alias=True),
            supports_dry_run=self.supports_dry_run,
            blast_radius_limit=self.blast_radius_limit,
            connector_id=self.connector_id,
        )


AD_ADD = IdentityAction(
    "directory.add_group_member",
    "active-directory",
    "Add group member",
    RiskClass.MEDIUM,
    DirectoryGroupMemberParams,
)
AD_REMOVE = IdentityAction(
    "directory.remove_group_member",
    "active-directory",
    "Remove group member",
    RiskClass.MEDIUM,
    DirectoryGroupMemberParams,
)
AD_RESET_PASSWORD = IdentityAction(
    "directory.reset_password",
    "active-directory",
    "Reset password",
    RiskClass.HIGH,
    ResetPasswordParams,
)
AD_DISABLE = IdentityAction(
    "directory.disable_account",
    "active-directory",
    "Disable account",
    RiskClass.HIGH,
    DisableAccountParams,
)
ENTRA_ADD = IdentityAction(
    "entra.add_group_member",
    "entra-id",
    "Add cloud group member",
    RiskClass.MEDIUM,
    CloudGroupMemberParams,
)
ENTRA_REMOVE = IdentityAction(
    "entra.remove_group_member",
    "entra-id",
    "Remove cloud group member",
    RiskClass.MEDIUM,
    CloudGroupMemberParams,
)
ENTRA_REVOKE_SESSIONS = IdentityAction(
    "entra.revoke_sessions",
    "entra-id",
    "Revoke sign-in sessions",
    RiskClass.HIGH,
    UsersParams,
    blast_radius_limit=10,
)
ENTRA_REQUIRE_MFA = IdentityAction(
    "entra.require_mfa_reregistration",
    "entra-id",
    "Require MFA re-registration",
    RiskClass.HIGH,
    UsersParams,
    blast_radius_limit=10,
)

ACTIONS: dict[str, IdentityAction] = {
    a.id: a
    for a in (
        AD_ADD,
        AD_REMOVE,
        AD_RESET_PASSWORD,
        AD_DISABLE,
        ENTRA_ADD,
        ENTRA_REMOVE,
        ENTRA_REVOKE_SESSIONS,
        ENTRA_REQUIRE_MFA,
    )
}

RESPONSE_ACTIONS: dict[ResponseActionKind, IdentityAction] = {
    ResponseActionKind.RESET_PASSWORD: AD_RESET_PASSWORD,
    ResponseActionKind.REVOKE_SESSIONS: ENTRA_REVOKE_SESSIONS,
    ResponseActionKind.REQUIRE_MFA_REREGISTRATION: ENTRA_REQUIRE_MFA,
}


def membership_action(directory: Directory, *, add: bool) -> IdentityAction:
    if directory is Directory.ENTRA_ID:
        return ENTRA_ADD if add else ENTRA_REMOVE
    return AD_ADD if add else AD_REMOVE
