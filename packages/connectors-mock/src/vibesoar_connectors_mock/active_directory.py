"""Microsoft Active Directory (corp.privatbank.example): users, groups, shares, provenance."""

from datetime import UTC, datetime

from vibesoar_connector_sdk import InventoryItem, SecretsProvider
from vibesoar_connector_sdk.kinds import directory
from vibesoar_connector_sdk.kinds.directory import (
    DisableAccountParams,
    GroupMemberParams,
    GroupQuery,
    ResetPasswordParams,
    UserQuery,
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

_GROUPS: dict[str, tuple[str, str]] = {
    "gg-zh-office-users": ("GG-ZH-Office-Users", "All Zurich office users"),
    "gg-zh-client-advisory": ("GG-ZH-Client-Advisory", "Client advisors Zurich"),
    "gg-zh-finance": ("GG-ZH-Finance", "Finance department Zurich"),
    "gg-zh-soc": ("GG-ZH-SOC", "Security operations"),
    "gg-fs-zh01-finance-rw": ("GG-FS-ZH01-Finance-RW", "Write access to \\\\FS-ZH01\\Finance$"),
    "gg-zh-network-security": ("GG-ZH-Network-Security", "Firewall engineering"),
}
"""group id -> (name, description)."""

_MEMBERSHIPS: list[tuple[str, str, str | None]] = [
    ("jmeier", "gg-zh-office-users", "ACC-REQ-27760"),
    ("jmeier", "gg-zh-finance", "ACC-REQ-29815"),
    ("jmeier", "gg-fs-zh01-finance-rw", "ACC-REQ-30551"),
    ("rhuber", "gg-zh-office-users", "ACC-JNR-11408"),
    ("rhuber", "gg-zh-finance", "ACC-JNR-11408"),
    ("rhuber", "gg-fs-zh01-finance-rw", "ACC-REQ-19044"),
    ("rkeller", "gg-zh-office-users", "ACC-JNR-23310"),
    ("rkeller", "gg-zh-soc", "ACC-JNR-23310"),
    ("avogel", "gg-zh-office-users", "ACC-JNR-17725"),
    ("avogel", "gg-zh-soc", "ACC-MVR-21102"),
    ("msteiner", "gg-zh-office-users", "ACC-JNR-09931"),
    ("msteiner", "gg-zh-network-security", "ACC-JNR-09931"),
]
"""(login, group, granting request)."""

_SID_BASE = "S-1-5-21-1004336348-1177238915-682003330"
PWD_LAST_SET = iso(datetime(2026, 9, 2, 6, 15, tzinfo=UTC))


class ActiveDirectoryMock(MockConnector):
    connector_id = "active-directory"
    product = "Microsoft Active Directory"
    capabilities = (Capability.IDENTITY,)
    users: dict[str, tuple[str, str, str]]
    """login -> (display name, department, title): the demo people plus ``add_user``."""
    groups: dict[str, tuple[str, str]]
    """group id -> (name, description): the baseline plus ``add_group``."""
    shares: list[Payload]
    """Shares added by ``add_share`` (the Finance share is part of the baseline)."""

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.users = dict(demo.USERS)
        self.offices: dict[str, str] = dict.fromkeys(self.users, "Zurich")
        self.groups = dict(_GROUPS)
        self.shares = []
        self.enabled: dict[str, bool] = dict.fromkeys(self.users, True)
        self.pwd_last_set: dict[str, str] = dict.fromkeys(self.users, PWD_LAST_SET)
        self.must_change: dict[str, bool] = dict.fromkeys(self.users, False)
        self.members: dict[tuple[str, str], str | None] = {
            (login, group): request for login, group, request in _MEMBERSHIPS
        }

        self._add_action(
            self._kind_spec(directory.RESET_PASSWORD),
            ResetPasswordParams,
            self._reset_password,
        )
        self._add_action(
            self._kind_spec(directory.DISABLE_ACCOUNT),
            DisableAccountParams,
            self._disable,
        )
        self._add_action(
            self._kind_spec(directory.ADD_GROUP_MEMBER),
            GroupMemberParams,
            self._add_member,
        )
        self._add_action(
            self._kind_spec(directory.REMOVE_GROUP_MEMBER),
            GroupMemberParams,
            self._remove_member,
        )
        self._add_query("user", UserQuery, self._q_user)
        self._add_query("user_groups", UserQuery, self._q_user_groups)
        self._add_query("group_members", GroupQuery, self._q_group_members)

    def _user(self, login: str) -> Payload:
        name, department, title = self.users[login]
        index = list(self.users).index(login)
        member_of: list[JsonValue] = [
            f"CN={self.groups[g][0]},OU=Groups,OU=ZH,DC=corp,DC=privatbank,DC=example"
            for (user, g) in self.members
            if user == login
        ]
        return {
            "sAMAccountName": login,
            "userPrincipalName": demo.upn(login),
            "displayName": name,
            "distinguishedName": f"CN={name},OU=Users,OU=ZH,DC=corp,DC=privatbank,DC=example",
            "objectSid": f"{_SID_BASE}-{4100 + index}",
            "department": department,
            "title": title,
            "company": demo.ORGANISATION,
            "office": self.offices[login],
            "enabled": self.enabled[login],
            "pwdLastSet": self.pwd_last_set[login],
            "mustChangePasswordAtNextLogon": self.must_change[login],
            "memberOf": member_of,
        }

    def _group(self, group: str) -> Payload:
        name, description = self.groups[group]
        return {
            "sAMAccountName": name,
            "distinguishedName": f"CN={name},OU=Groups,OU=ZH,DC=corp,DC=privatbank,DC=example",
            "description": description,
            "groupScope": "Global",
            "groupCategory": "Security",
        }

    def _membership(self, login: str, group: str) -> Payload:
        return {
            "userId": login,
            "groupId": group,
            "groupName": self.groups[group][0],
            "grantedByRequestId": self.members[(login, group)],
        }

    def _inventory(self) -> list[InventoryItem]:
        items = [
            inventory_item(
                demo.user_id(login),
                self.users[login][0],
                {**self._user(login), "aliases": [demo.upn(login), f"{demo.NETBIOS}\\{login}"]},
            )
            for login in self.users
        ]
        items.extend(
            inventory_item(f"group:{group}", self.groups[group][0], self._group(group))
            for group in self.groups
        )
        items.append(
            inventory_item(
                demo.SHARE_FINANCE,
                "\\\\FS-ZH01\\Finance$",
                {
                    "server": demo.FILE_SERVER_NAME,
                    "path": "D:\\Shares\\Finance",
                    "acl": [{"group": "GG-FS-ZH01-Finance-RW", "rights": "Modify"}],
                    "dataOwnerId": "rhuber",
                    "requestTicketId": "ACC-REQ-19044",
                },
            )
        )
        items.extend(
            inventory_item(str(share["entityId"]), str(share["name"]), share["attributes"])
            for share in self.shares
            if isinstance(share["attributes"], dict)
        )
        return items

    def _state(self) -> Payload:
        return {
            "enabled": dict(self.enabled),
            "pwdLastSet": dict(self.pwd_last_set),
            "mustChange": dict(self.must_change),
            "members": [f"{u}>{g}>{r}" for (u, g), r in sorted(self.members.items())],
        }

    def _require_user(self, login: str) -> None:
        if login not in self.users:
            raise self._not_found(f"user {login}")

    def _require_group(self, group: str) -> None:
        if group not in self.groups:
            raise self._not_found(f"group {group}")

    def _reset_password(self, params: ResetPasswordParams, dry_run: bool) -> ActionOutcome:
        """The new password is generated and delivered out of band; it is never returned."""
        self._require_user(params.user_id)
        if dry_run:
            return ActionOutcome(f"would reset the password of {params.user_id}")
        at = iso(self._now())
        self.pwd_last_set[params.user_id] = at
        self.must_change[params.user_id] = params.must_change_at_next_logon
        return ActionOutcome(
            f"password of {params.user_id} reset; one-time password sent to the manager",
            {
                "sAMAccountName": params.user_id,
                "pwdLastSet": at,
                "mustChangePasswordAtNextLogon": params.must_change_at_next_logon,
            },
        )

    def _disable(self, params: DisableAccountParams, dry_run: bool) -> ActionOutcome:
        self._require_user(params.user_id)
        if dry_run:
            return ActionOutcome(f"would disable {params.user_id}")
        self.enabled[params.user_id] = False
        return ActionOutcome(f"{params.user_id} disabled", {"enabled": False})

    def _add_member(self, params: GroupMemberParams, dry_run: bool) -> ActionOutcome:
        self._require_user(params.user_id)
        self._require_group(params.group_id)
        key = (params.user_id, params.group_id)
        if key in self.members:
            return ActionOutcome(f"{params.user_id} is already in {params.group_id}")
        if dry_run:
            return ActionOutcome(f"would add {params.user_id} to {params.group_id}")
        self.members[key] = params.request_ticket_id
        return ActionOutcome(
            f"{params.user_id} added to {params.group_id}",
            self._membership(params.user_id, params.group_id),
        )

    def _remove_member(self, params: GroupMemberParams, dry_run: bool) -> ActionOutcome:
        self._require_user(params.user_id)
        self._require_group(params.group_id)
        key = (params.user_id, params.group_id)
        if key not in self.members:
            return ActionOutcome(f"{params.user_id} is not in {params.group_id}")
        if dry_run:
            return ActionOutcome(f"would remove {params.user_id} from {params.group_id}")
        del self.members[key]
        return ActionOutcome(
            f"{params.user_id} removed from {params.group_id}",
            {
                "userId": params.user_id,
                "groupId": params.group_id,
                "removedByRequestId": params.request_ticket_id,
            },
        )

    def add_user(
        self, login: str, display_name: str, department: str, title: str, *, office: str = "Zurich"
    ) -> bool:
        """Add a directory account (a story's person or account). ``False`` if known."""
        if login in self.users:
            return False
        self.users[login] = (display_name, department, title)
        self.offices[login] = office
        self.enabled[login] = True
        self.pwd_last_set[login] = PWD_LAST_SET
        self.must_change[login] = False
        return True

    def add_group(self, group_id: str, name: str, description: str) -> bool:
        """Add a security group. ``False`` if the id is already known."""
        if group_id in self.groups:
            return False
        self.groups[group_id] = (name, description)
        return True

    def add_membership(self, login: str, group_id: str, request_ticket_id: str | None) -> bool:
        """Record a membership with the request that granted it (``None``: orphaned, no
        request). ``False`` if the membership already exists."""
        self._require_user(login)
        self._require_group(group_id)
        if (login, group_id) in self.members:
            return False
        self.members[(login, group_id)] = request_ticket_id
        return True

    def add_share(
        self,
        share_id: str,
        name: str,
        *,
        server: str,
        path: str,
        acl: list[tuple[str, str]],
        data_owner_id: str,
        request_ticket_id: str | None,
    ) -> bool:
        """Add a file share with its ACL (group name, rights). ``False`` if known."""
        if share_id == demo.SHARE_FINANCE or any(s["entityId"] == share_id for s in self.shares):
            return False
        aces: list[JsonValue] = [{"group": group, "rights": rights} for group, rights in acl]
        self.shares.append(
            {
                "entityId": share_id,
                "name": name,
                "attributes": {
                    "server": server,
                    "path": path,
                    "acl": aces,
                    "dataOwnerId": data_owner_id,
                    "requestTicketId": request_ticket_id,
                },
            }
        )
        return True

    def _q_user(self, params: UserQuery) -> list[Payload]:
        self._require_user(params.user_id)
        return [self._user(params.user_id)]

    def _q_user_groups(self, params: UserQuery) -> list[Payload]:
        self._require_user(params.user_id)
        return [self._membership(u, g) for (u, g) in self.members if u == params.user_id]

    def _q_group_members(self, params: GroupQuery) -> list[Payload]:
        self._require_group(params.group_id)
        return [self._membership(u, g) for (u, g) in self.members if g == params.group_id]
