"""CyberArk Privileged Access Manager: vaulted accounts, exclusive check-out, recorded PSM sessions.

Credentials never leave the mock: a check-out answers with a reference and the PSM
connection details, never with a password.
"""

from datetime import timedelta

from vibesoar_connector_sdk import (
    InventoryItem,
    PermanentConnectorError,
    SecretsProvider,
)
from vibesoar_connector_sdk.kinds import pam
from vibesoar_connector_sdk.kinds.pam import (
    AccountQuery,
    CheckinParams,
    SessionQuery,
    TerminateSessionParams,
)
from vibesoar_connector_sdk.kinds.pam import StartSessionParams as StartSessionParams
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import (
    ActionOutcome,
    Clock,
    MockConnector,
    Payload,
    inventory_item,
    iso,
    json_list,
    utcnow,
)
from vibesoar_contracts.enums import Capability

PSM_ADDRESS = f"psm-zh-01.{demo.AD_DOMAIN}"

ACCOUNTS: dict[str, Payload] = {
    "27_3": {
        "id": "27_3",
        "name": "Operating System-WinDesktopLocal-laptop-zh-0412-vs-ladm",
        "safeName": "ZH-Endpoint-LocalAdmin",
        "platformId": "WinDesktopLocal",
        "address": demo.LAPTOP_FQDN,
        "userName": "vs-ladm",
        "targetDeviceId": demo.LAPTOP,
        "exclusive": True,
        "connectionComponents": ["PSM-RDP"],
    },
    "31_7": {
        "id": "31_7",
        "name": "Operating System-WinDomain-fs-zh01-adm-avogel",
        "safeName": "ZH-Server-Admins",
        "platformId": "WinDomain",
        "address": demo.FILE_SERVER_FQDN,
        "userName": "adm-avogel",
        "targetDeviceId": demo.FILE_SERVER,
        "exclusive": True,
        "connectionComponents": ["PSM-RDP"],
    },
    "31_9": {
        "id": "31_9",
        "name": "Operating System-UnixSSH-fw-zh-01-admin",
        "safeName": "ZH-Network-Admins",
        "platformId": "UnixSSH",
        "address": f"fw-zh-01-mgmt.{demo.AD_DOMAIN}",
        "userName": "fgt-admin",
        "targetDeviceId": "device:fw-zh-01",
        "exclusive": False,
        "connectionComponents": ["PSM-SSH"],
    },
}

SAFE_MEMBERS: dict[str, set[str]] = {
    "ZH-Endpoint-LocalAdmin": {"avogel", "rkeller"},
    "ZH-Server-Admins": {"avogel"},
    "ZH-Network-Admins": {"msteiner"},
}


class CheckoutParams(pam.CheckoutParams):
    def targets(self) -> list[str]:
        """The kind's params, with the account's device as the target: only the vault knows it."""
        device = ACCOUNTS.get(self.account_id, {}).get("targetDeviceId")
        return [device] if isinstance(device, str) else []


class CyberArkMock(MockConnector):
    connector_id = "cyberark"
    product = "CyberArk Privileged Access Manager"
    capabilities = (Capability.IDENTITY,)

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.checked_out: dict[str, Payload] = {}
        self.sessions: dict[str, Payload] = {}

        self._add_action(
            self._kind_spec(pam.CHECKOUT_ACCOUNT, CheckoutParams),
            CheckoutParams,
            self._checkout,
        )
        self._add_action(
            self._kind_spec(pam.CHECKIN_ACCOUNT),
            CheckinParams,
            self._checkin,
        )
        self._add_action(
            self._kind_spec(pam.START_RECORDED_SESSION),
            StartSessionParams,
            self._start_session,
        )
        self._add_action(
            self._kind_spec(pam.TERMINATE_SESSION),
            TerminateSessionParams,
            self._terminate,
        )
        self._add_query("accounts", AccountQuery, self._q_accounts)
        self._add_query("sessions", SessionQuery, self._q_sessions)

    def _render(self, account_id: str) -> Payload:
        account = dict(ACCOUNTS[account_id])
        checkout = self.checked_out.get(account_id)
        account["lockedBy"] = checkout["requestedBy"] if checkout else None
        return account

    def _inventory(self) -> list[InventoryItem]:
        return [
            inventory_item(
                f"application:cyberark-safe-{safe.lower()}",
                safe,
                {
                    "accounts": [a["id"] for a in ACCOUNTS.values() if a["safeName"] == safe],
                    "members": json_list(members),
                },
            )
            for safe, members in SAFE_MEMBERS.items()
        ]

    def _state(self) -> Payload:
        return {"checkedOut": dict(self.checked_out), "sessions": dict(self.sessions)}

    def _account(self, account_id: str, requested_by: str) -> Payload:
        account = ACCOUNTS.get(account_id)
        if account is None:
            raise self._not_found(f"account {account_id}")
        if requested_by not in SAFE_MEMBERS[str(account["safeName"])]:
            msg = f"HTTP 403 Forbidden: {requested_by} is not a member of {account['safeName']}"
            raise PermanentConnectorError(msg)
        return account

    def _checkout(self, params: CheckoutParams, dry_run: bool) -> ActionOutcome:
        account = self._account(params.account_id, params.requested_by)
        holder = self.checked_out.get(params.account_id)
        if (
            holder is not None
            and account["exclusive"]
            and holder["requestedBy"] != (params.requested_by)
        ):
            msg = f"HTTP 409 Conflict: account {params.account_id} is checked out by another user"
            raise PermanentConnectorError(msg)
        if dry_run:
            return ActionOutcome(f"would check out {account['userName']}@{account['address']}")
        start = self._now()
        checkout: Payload = {
            "checkoutId": f"co-{len(self.checked_out) + 1:04d}-{params.account_id}",
            "accountId": params.account_id,
            "userName": account["userName"],
            "address": account["address"],
            "requestedBy": params.requested_by,
            "ticketingSystemName": "KNOTS",
            "ticketId": params.ticket_id,
            "reason": params.reason,
            "checkedOutAt": iso(start),
            "expiresAt": iso(start + timedelta(minutes=params.duration_minutes)),
            "credentialDelivery": "psm-only",
        }
        self.checked_out[params.account_id] = checkout
        return ActionOutcome(
            f"{account['userName']} checked out to {params.requested_by}; "
            "password stays in the vault, use the PSM session",
            checkout,
        )

    def _checkin(self, params: CheckinParams, dry_run: bool) -> ActionOutcome:
        self._account(params.account_id, params.requested_by)
        if params.account_id not in self.checked_out:
            return ActionOutcome(f"account {params.account_id} is not checked out")
        if dry_run:
            return ActionOutcome(f"would check in {params.account_id}; password will rotate")
        del self.checked_out[params.account_id]
        return ActionOutcome(f"{params.account_id} checked in; password rotation queued")

    def _start_session(self, params: StartSessionParams, dry_run: bool) -> ActionOutcome:
        account = self._account(params.account_id, params.requested_by)
        if account["targetDeviceId"] != params.target_device_id:
            msg = f"HTTP 400 Bad Request: account {params.account_id} is not for that target"
            raise PermanentConnectorError(msg)
        components = account["connectionComponents"]
        if not isinstance(components, list) or params.connection_component not in components:
            msg = f"HTTP 400 Bad Request: {params.connection_component} not allowed"
            raise PermanentConnectorError(msg)
        if dry_run:
            return ActionOutcome(
                f"would open a recorded {params.connection_component} session to "
                f"{account['address']}"
            )
        start = self._now()
        session_id = f"psm-{len(self.sessions) + 1:04d}"
        session: Payload = {
            "sessionId": session_id,
            "accountId": params.account_id,
            "user": params.requested_by,
            "fromIP": demo.PROXY_IP,
            "remoteMachine": account["address"],
            "connectionComponentId": params.connection_component,
            "psmAddress": PSM_ADDRESS,
            "ticketId": params.ticket_id,
            "reason": params.reason,
            "start": iso(start),
            "end": None,
            "recordingRef": f"psm-rec-{start:%Y%m%d}-{session_id}",
            "isLive": True,
        }
        self.sessions[session_id] = session
        self.emit(
            self._next_event_id("psm"),
            "session.started",
            start,
            [params.target_device_id, demo.user_id(params.requested_by)],
            session,
        )
        return ActionOutcome(f"recorded session {session_id} started via {PSM_ADDRESS}", session)

    def _terminate(self, params: TerminateSessionParams, dry_run: bool) -> ActionOutcome:
        session = self.sessions.get(params.session_id)
        if session is None:
            raise self._not_found(f"session {params.session_id}")
        if not session["isLive"]:
            return ActionOutcome(f"session {params.session_id} already ended")
        if dry_run:
            return ActionOutcome(f"would terminate session {params.session_id}")
        session["isLive"] = False
        session["end"] = iso(self._now())
        return ActionOutcome(f"session {params.session_id} terminated", {"end": session["end"]})

    def _q_accounts(self, params: AccountQuery) -> list[Payload]:
        return [
            self._render(account_id)
            for account_id, account in ACCOUNTS.items()
            if params.target_device_id is None
            or account["targetDeviceId"] == (params.target_device_id)
        ]

    def _q_sessions(self, params: SessionQuery) -> list[Payload]:
        return [s for s in self.sessions.values() if s["isLive"] or not params.active_only]
