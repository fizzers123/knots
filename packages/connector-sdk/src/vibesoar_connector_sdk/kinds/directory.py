"""On-premises directory kinds (today Active Directory): reset a password, disable an
account, add and remove a group member; a user, the user's groups, a group's members.
Params models moved verbatim from ``vibesoar_connectors_mock.active_directory``.
"""

from pydantic import Field

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.base import (
    ActionKind,
    QueryKind,
    QueryParams,
    ResultItem,
    user_entity,
)
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.ids import GroupId, TicketId, UserId


class ResetPasswordParams(ActionParams):
    user_id: UserId
    must_change_at_next_logon: bool = True
    reason: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        return [user_entity(self.user_id)]


class DisableAccountParams(ActionParams):
    user_id: UserId
    reason: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        return [user_entity(self.user_id)]


class GroupMemberParams(ActionParams):
    user_id: UserId
    group_id: GroupId
    request_ticket_id: TicketId
    """The ticket that justifies the change, recorded as provenance."""

    def targets(self) -> list[str]:
        return [user_entity(self.user_id), f"group:{self.group_id}"]


class UserQuery(QueryParams):
    user_id: UserId


class GroupQuery(QueryParams):
    group_id: GroupId


class DirectoryUser(ResultItem):
    """``user``: enrichment (identity section)."""

    enabled: bool | None = None
    display_name: str | None = None
    department: str | None = None


class Membership(ResultItem):
    """``user_groups``: enrichment (identity section, permission provenance)."""

    group_id: str
    group_name: str | None = None
    granted_by_request_id: str | None = None


RESET_PASSWORD = ActionKind(
    id="directory.reset_password",
    capability=Capability.IDENTITY,
    title="Reset password",
    params_model=ResetPasswordParams,
    risk_floor=RiskClass.HIGH,
)
DISABLE_ACCOUNT = ActionKind(
    id="directory.disable_account",
    capability=Capability.IDENTITY,
    title="Disable account",
    params_model=DisableAccountParams,
    risk_floor=RiskClass.HIGH,
)
ADD_GROUP_MEMBER = ActionKind(
    id="directory.add_group_member",
    capability=Capability.IDENTITY,
    title="Add group member",
    params_model=GroupMemberParams,
    risk_floor=RiskClass.MEDIUM,
)
REMOVE_GROUP_MEMBER = ActionKind(
    id="directory.remove_group_member",
    capability=Capability.IDENTITY,
    title="Remove group member",
    params_model=GroupMemberParams,
    risk_floor=RiskClass.MEDIUM,
)

USER = QueryKind(
    namespace="directory", name="user", params_model=UserQuery, result_model=DirectoryUser
)
USER_GROUPS = QueryKind(
    namespace="directory", name="user_groups", params_model=UserQuery, result_model=Membership
)
GROUP_MEMBERS = QueryKind(namespace="directory", name="group_members", params_model=GroupQuery)

ACTIONS = (RESET_PASSWORD, DISABLE_ACCOUNT, ADD_GROUP_MEMBER, REMOVE_GROUP_MEMBER)
QUERIES = (USER, USER_GROUPS, GROUP_MEMBERS)
