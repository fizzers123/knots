"""Citrix Virtual Apps and Desktops: user sessions on the Zurich VDAs and log-off."""

from vibesoar_connector_sdk import InventoryItem, SecretsProvider
from vibesoar_connector_sdk.kinds import citrix
from vibesoar_connector_sdk.kinds.citrix import (
    LogoffParams,
    SessionQuery,
)
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import (
    ActionOutcome,
    Clock,
    MockConnector,
    Payload,
    inventory_item,
    iso,
    utcnow,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability

APP = "application:core-banking-workspace"


def _session(key: str, login: str, client: str, client_ip: str, start: str) -> Payload:
    return {
        "sessionKey": key,
        "userName": f"{demo.NETBIOS}\\{login}",
        "machineName": f"{demo.NETBIOS}\\{demo.VDA_NAME}",
        "deliveryGroup": "DG-ZH-Office",
        "clientName": client,
        "clientAddress": client_ip,
        "applicationsInUse": ["Core Banking Workspace", "Microsoft Outlook"],
        "startTime": start,
        "protocol": "HDX",
    }


class CitrixMock(MockConnector):
    connector_id = "citrix"
    product = "Citrix Virtual Apps and Desktops"
    capabilities = (Capability.IDENTITY,)

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.sessions: dict[str, Payload] = {
            "jmeier": _session(
                "e1c4a7f2-5b8d-4e3a-9f60-2d7c1b4e8a95",
                "jmeier",
                demo.LAPTOP_NAME,
                demo.LAPTOP_IP,
                "2026-10-27T07:02:11Z",
            ),
            "msteiner": _session(
                "f2d5b8a3-6c9e-4f4b-8a71-3e8d2c5f9b06",
                "msteiner",
                demo.LAPTOP_2_NAME,
                demo.LAPTOP_2_IP,
                "2026-10-27T06:48:40Z",
            ),
        }
        self.state: dict[str, str] = dict.fromkeys(self.sessions, "Active")
        self.ended: dict[str, str] = {}

        self._add_action(
            self._kind_spec(citrix.LOGOFF_SESSION),
            LogoffParams,
            self._logoff,
        )
        self._add_query("sessions", SessionQuery, self._q_sessions)

    def _render(self, login: str) -> Payload:
        session = dict(self.sessions[login])
        session["sessionState"] = self.state[login]
        session["endTime"] = self.ended.get(login)
        return session

    def _inventory(self) -> list[InventoryItem]:
        users: list[JsonValue] = [login for login, s in self.state.items() if s == "Active"]
        return [
            inventory_item(
                demo.VDA,
                demo.VDA_NAME,
                {"ipAddress": demo.VDA_IP, "deliveryGroup": "DG-ZH-Office", "activeUsers": users},
            ),
            inventory_item(APP, "Core Banking Workspace", {"publishedOn": [demo.VDA_NAME]}),
        ]

    def _state(self) -> Payload:
        return {"state": dict(self.state), "ended": dict(self.ended)}

    def _logoff(self, params: LogoffParams, dry_run: bool) -> ActionOutcome:
        for login in params.user_ids:
            if login not in demo.USERS:
                raise self._not_found(f"user {login}")
        todo = [u for u in params.user_ids if self.state.get(u) == "Active"]
        if dry_run:
            return ActionOutcome(f"would log off {len(todo)} session(s)", {"users": list(todo)})
        at = iso(self._now())
        for login in todo:
            self.state[login] = "LoggedOff"
            self.ended[login] = at
        keys: list[JsonValue] = [str(self.sessions[u]["sessionKey"]) for u in todo]
        return ActionOutcome(f"{len(todo)} session(s) logged off", {"sessionKeys": keys})

    def _q_sessions(self, params: SessionQuery) -> list[Payload]:
        return [
            self._render(login)
            for login in self.sessions
            if params.user_id is None or login == params.user_id
        ]
