"""Cloud identity kinds (today Microsoft Entra ID): revoke sessions, require MFA
re-registration, confirm a user compromised, add and remove a cloud group member; a user,
the risky-user record and sign-ins. Params models moved verbatim from
``vibesoar_connectors_mock.entra_id``.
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
from vibesoar_contracts.ids import UserId


class UsersParams(ActionParams):
    user_ids: list[UserId] = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        return [user_entity(login) for login in self.user_ids]


class CloudGroupMemberParams(ActionParams):
    user_id: UserId
    group_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    reason: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        return [user_entity(self.user_id)]


class UserQuery(QueryParams):
    user_id: UserId


class SignInQuery(QueryParams):
    user_id: UserId
    limit: int = Field(default=50, ge=1, le=500)


class CloudUser(ResultItem):
    """``user``: enrichment (identity section)."""

    user_principal_name: str | None = None
    risk_level: str | None = None
    risk_state: str | None = None


class RiskyUser(ResultItem):
    """``risky_user``: enrichment (identity section) and UEBA (the Entra risk overlay)."""

    risk_level: str | None = None
    risk_state: str | None = None
    risk_detail: str | None = None


class SignIn(ResultItem):
    """``sign_ins``: enrichment (identity section) and UEBA (sign-in observations)."""

    id: str
    created_date_time: str | None = None
    ip_address: str | None = None
    risk_level_during_sign_in: str | None = None


REVOKE_SESSIONS = ActionKind(
    id="entra.revoke_sessions",
    capability=Capability.IDENTITY,
    title="Revoke sign-in sessions",
    params_model=UsersParams,
    risk_floor=RiskClass.HIGH,
    blast_radius_ceiling=10,
)
REQUIRE_MFA_REREGISTRATION = ActionKind(
    id="entra.require_mfa_reregistration",
    capability=Capability.IDENTITY,
    title="Require MFA re-registration",
    params_model=UsersParams,
    risk_floor=RiskClass.HIGH,
    blast_radius_ceiling=10,
)
CONFIRM_COMPROMISED = ActionKind(
    id="entra.confirm_compromised",
    capability=Capability.UEBA,
    title="Confirm user compromised",
    params_model=UsersParams,
    risk_floor=RiskClass.HIGH,
    blast_radius_ceiling=10,
)
ADD_GROUP_MEMBER = ActionKind(
    id="entra.add_group_member",
    capability=Capability.IDENTITY,
    title="Add cloud group member",
    params_model=CloudGroupMemberParams,
    risk_floor=RiskClass.MEDIUM,
)
REMOVE_GROUP_MEMBER = ActionKind(
    id="entra.remove_group_member",
    capability=Capability.IDENTITY,
    title="Remove cloud group member",
    params_model=CloudGroupMemberParams,
    risk_floor=RiskClass.MEDIUM,
)

USER = QueryKind(namespace="entra", name="user", params_model=UserQuery, result_model=CloudUser)
RISKY_USER = QueryKind(
    namespace="entra", name="risky_user", params_model=UserQuery, result_model=RiskyUser
)
SIGN_INS = QueryKind(
    namespace="entra", name="sign_ins", params_model=SignInQuery, result_model=SignIn
)

ACTIONS = (
    REVOKE_SESSIONS,
    REQUIRE_MFA_REREGISTRATION,
    CONFIRM_COMPROMISED,
    ADD_GROUP_MEMBER,
    REMOVE_GROUP_MEMBER,
)
QUERIES = (USER, RISKY_USER, SIGN_INS)
