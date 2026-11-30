"""Virtual desktop kinds (today Citrix Virtual Apps and Desktops): log off user sessions;
the sessions. Params models moved verbatim from ``vibesoar_connectors_mock.citrix``.
"""

from pydantic import Field

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.base import ActionKind, QueryKind, QueryParams, user_entity
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.ids import UserId


class LogoffParams(ActionParams):
    user_ids: list[UserId] = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        return [user_entity(login) for login in self.user_ids]


class SessionQuery(QueryParams):
    user_id: UserId | None = None


LOGOFF_SESSION = ActionKind(
    id="citrix.logoff_session",
    capability=Capability.IDENTITY,
    title="Log off user sessions",
    params_model=LogoffParams,
    risk_floor=RiskClass.MEDIUM,
    blast_radius_ceiling=10,
)

SESSIONS = QueryKind(namespace="citrix", name="sessions", params_model=SessionQuery)

ACTIONS = (LOGOFF_SESSION,)
QUERIES = (SESSIONS,)
