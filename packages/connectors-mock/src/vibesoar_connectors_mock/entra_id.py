"""Microsoft Entra ID with Identity Protection: users, sign-ins, risk, session revocation."""

from datetime import datetime

from vibesoar_connector_sdk import InventoryItem, SecretsProvider
from vibesoar_connector_sdk.kinds import entra
from vibesoar_connector_sdk.kinds.entra import (
    CloudGroupMemberParams,
    SignInQuery,
    UserQuery,
    UsersParams,
)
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

CLOUD_GROUPS: dict[str, str] = {
    "3a6f1c2e-9b4d-4e7a-8c15-2d9e7f0b6a41": "SG-M365-Finance-Apps",
    "5c8e2a7f-1d3b-4f6c-9a20-7e4b1c9d5f83": "SG-Conditional-Access-Risky-Users",
}


def _object_id(index: int) -> str:
    return f"0d{index:02d}c3f1-6a2e-4b7d-9e15-3c8a{index:08d}"


class EntraIdMock(MockConnector):
    connector_id = "entra-id"
    product = "Microsoft Entra ID"
    capabilities = (Capability.IDENTITY, Capability.UEBA)
    users: dict[str, tuple[str, str, str]]
    """login -> (display name, department, title): the demo people plus ``add_user``."""
    mfa_reregistration_required: dict[str, str]
    """login: when the existing authentication methods were revoked."""

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.users = dict(demo.USERS)
        self.object_ids = {login: _object_id(i) for i, login in enumerate(self.users, start=1)}
        self.risk_level: dict[str, str] = dict.fromkeys(self.users, "none")
        self.risk_state: dict[str, str] = dict.fromkeys(self.users, "none")
        self.sessions_valid_from: dict[str, str | None] = dict.fromkeys(self.users, None)
        self.mfa_reregistration_required = {}
        self.enabled: dict[str, bool] = dict.fromkeys(self.users, True)
        self.group_members: dict[str, set[str]] = {
            "3a6f1c2e-9b4d-4e7a-8c15-2d9e7f0b6a41": {"rhuber"},
            "5c8e2a7f-1d3b-4f6c-9a20-7e4b1c9d5f83": set(),
        }
        self.sign_ins: list[Payload] = []

        self._add_action(
            self._kind_spec(entra.REVOKE_SESSIONS),
            UsersParams,
            self._revoke,
        )
        self._add_action(
            self._kind_spec(entra.REQUIRE_MFA_REREGISTRATION),
            UsersParams,
            self._require_mfa,
        )
        self._add_action(
            self._kind_spec(entra.CONFIRM_COMPROMISED),
            UsersParams,
            self._confirm,
        )
        self._add_action(
            self._kind_spec(entra.ADD_GROUP_MEMBER),
            CloudGroupMemberParams,
            self._add_member,
        )
        self._add_action(
            self._kind_spec(entra.REMOVE_GROUP_MEMBER),
            CloudGroupMemberParams,
            self._remove_member,
        )
        self._add_query("user", UserQuery, self._q_user)
        self._add_query("risky_user", UserQuery, self._q_risky)
        self._add_query("sign_ins", SignInQuery, self._q_sign_ins)

    def _user(self, login: str) -> Payload:
        return {
            "id": self.object_ids[login],
            "userPrincipalName": demo.upn(login),
            "displayName": self.users[login][0],
            "department": self.users[login][1],
            "accountEnabled": self.enabled[login],
            "onPremisesSyncEnabled": True,
            "onPremisesSamAccountName": login,
            "signInSessionsValidFromDateTime": self.sessions_valid_from[login],
            "riskLevel": self.risk_level[login],
            "riskState": self.risk_state[login],
            "memberOf": json_list(
                CLOUD_GROUPS[g] for g, m in self.group_members.items() if login in m
            ),
        }

    def _inventory(self) -> list[InventoryItem]:
        items = [
            inventory_item(
                demo.user_id(login),
                self.users[login][0],
                {**self._user(login), "aliases": [demo.upn(login), self.object_ids[login]]},
            )
            for login in self.users
        ]
        items.extend(
            inventory_item(f"group:{group_id}", name, {"source": "cloud", "id": group_id})
            for group_id, name in CLOUD_GROUPS.items()
        )
        return items

    def _state(self) -> Payload:
        return {
            "riskLevel": dict(self.risk_level),
            "riskState": dict(self.risk_state),
            "sessionsValidFrom": dict(self.sessions_valid_from),
            "mfaReregistrationRequired": dict(self.mfa_reregistration_required),
            "groups": {g: json_list(m) for g, m in self.group_members.items()},
        }

    def _require(self, logins: list[str]) -> None:
        for login in logins:
            if login not in self.users:
                raise self._not_found(f"user {login}")

    def _revoke(self, params: UsersParams, dry_run: bool) -> ActionOutcome:
        self._require(params.user_ids)
        if dry_run:
            return ActionOutcome(f"would revoke sessions of {len(params.user_ids)} user(s)")
        at = iso(self._now())
        for login in params.user_ids:
            self.sessions_valid_from[login] = at
        return ActionOutcome(
            f"sessions of {len(params.user_ids)} user(s) revoked; refresh tokens invalidated",
            {"signInSessionsValidFromDateTime": at, "value": True},
        )

    def _require_mfa(self, params: UsersParams, dry_run: bool) -> ActionOutcome:
        """Delete the registered authentication methods; the next sign-in re-registers."""
        self._require(params.user_ids)
        if dry_run:
            return ActionOutcome(
                f"would require MFA re-registration for {len(params.user_ids)} user(s)"
            )
        at = iso(self._now())
        for login in params.user_ids:
            self.mfa_reregistration_required[login] = at
        return ActionOutcome(
            f"MFA re-registration required for {len(params.user_ids)} user(s)",
            {"methodsRevokedAt": at, "value": True},
        )

    def _confirm(self, params: UsersParams, dry_run: bool) -> ActionOutcome:
        self._require(params.user_ids)
        if dry_run:
            return ActionOutcome(f"would mark {len(params.user_ids)} user(s) compromised")
        for login in params.user_ids:
            self.risk_level[login] = "high"
            self.risk_state[login] = "confirmedCompromised"
        return ActionOutcome(f"{len(params.user_ids)} user(s) confirmed compromised")

    def _group_change(
        self, params: CloudGroupMemberParams, dry_run: bool, *, add: bool
    ) -> ActionOutcome:
        self._require([params.user_id])
        members = self.group_members.get(params.group_id)
        if members is None:
            raise self._not_found(f"group {params.group_id}")
        name = CLOUD_GROUPS[params.group_id]
        if (params.user_id in members) == add:
            state = "already" if add else "not"
            return ActionOutcome(f"{params.user_id} is {state} in {name}")
        verb = "add" if add else "remove"
        if dry_run:
            return ActionOutcome(f"would {verb} {params.user_id} {'to' if add else 'from'} {name}")
        if add:
            members.add(params.user_id)
        else:
            members.discard(params.user_id)
        return ActionOutcome(f"{params.user_id} {verb}d", {"groupId": params.group_id})

    def _add_member(self, params: CloudGroupMemberParams, dry_run: bool) -> ActionOutcome:
        return self._group_change(params, dry_run, add=True)

    def _remove_member(self, params: CloudGroupMemberParams, dry_run: bool) -> ActionOutcome:
        return self._group_change(params, dry_run, add=False)

    def _q_user(self, params: UserQuery) -> list[Payload]:
        self._require([params.user_id])
        return [self._user(params.user_id)]

    def _q_risky(self, params: UserQuery) -> list[Payload]:
        self._require([params.user_id])
        user = self._user(params.user_id)
        return [
            {
                "id": user["id"],
                "userPrincipalName": user["userPrincipalName"],
                "riskLevel": user["riskLevel"],
                "riskState": user["riskState"],
                "riskDetail": "none" if user["riskLevel"] == "none" else "leakedCredentials",
            }
        ]

    def _q_sign_ins(self, params: SignInQuery) -> list[Payload]:
        self._require([params.user_id])
        upn = demo.upn(params.user_id)
        return [s for s in self.sign_ins if s["userPrincipalName"] == upn][-params.limit :]

    def add_user(self, login: str, display_name: str, department: str, title: str) -> bool:
        """Add a cloud user synced from AD (a story's person or account). ``False`` if the
        login is already known."""
        if login in self.users:
            return False
        self.users[login] = (display_name, department, title)
        self.object_ids[login] = _object_id(len(self.object_ids) + 1)
        self.risk_level[login] = "none"
        self.risk_state[login] = "none"
        self.sessions_valid_from[login] = None
        self.enabled[login] = True
        return True

    def record_sign_in(
        self,
        event_id: str,
        login: str,
        at: datetime,
        ip: str,
        *,
        success: bool,
        risk: str,
        location: str,
    ) -> None:
        self._require([login])
        record: Payload = {
            "id": event_id,
            "createdDateTime": iso(at),
            "userPrincipalName": demo.upn(login),
            "userId": self.object_ids[login],
            "appDisplayName": "Office 365 Exchange Online",
            "ipAddress": ip,
            "location": {"city": location},
            "status": {"errorCode": 0 if success else 50126},
            "conditionalAccessStatus": "success" if success else "failure",
            "riskLevelDuringSignIn": risk,
            "riskEventTypes": [] if risk == "none" else ["leakedCredentials", "unfamiliarFeatures"],
        }
        self.sign_ins.append(record)
        if risk != "none":
            self.risk_level[login] = risk
            self.risk_state[login] = "atRisk"
        kind = "sign_in" if risk == "none" else "risk_detection"
        self.emit(event_id, kind, at, [demo.user_id(login), f"ip:{ip}"], record)
