"""How to reach a target: JIT role, method, PAM provider and account.

The server decides this from what the EDR and the vault report, never from the request:

- A device the EDR reports as **isolated** is reached through EDR live response, after the
  analyst's Entra PIM role is activated **scoped to that one device**. Workstations get
  ``edr_live_response`` (PIM ``security-operator``, on the policy's auto-approval
  allowlist); servers and unknown platforms get ``server_live_response`` (its own PIM role
  ``security-administrator``), which always needs an approver. If the PIM cannot scope an
  activation, the plan says so (``scoped=False``) and the session is never auto-approved.
- Any other device is reached through a recorded CyberArk PSM session (RDP or SSH) with a
  vaulted account. The account's platform decides the role: local workstation admin
  (``workstation_admin``), local server accounts (``server_admin``), domain accounts
  (``domain_admin``, tier 0: two approvers), network devices (``network_admin``). Only
  ``workstation_admin`` is on the allowlist.

A request may name a role, but only one the target offers; anything else is refused.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from vibesoar_api.access.pam import PIM, VAULT, PamGateway
from vibesoar_contracts.enums import AccessMethod


class JitRole(StrEnum):
    EDR_LIVE_RESPONSE = "edr_live_response"
    SERVER_LIVE_RESPONSE = "server_live_response"
    WORKSTATION_ADMIN = "workstation_admin"
    SERVER_ADMIN = "server_admin"
    DOMAIN_ADMIN = "domain_admin"
    NETWORK_ADMIN = "network_admin"


EDR_PIM_ROLE: Final = "security-operator"
"""The Entra PIM role that allows Defender live response on workstations."""
SERVER_EDR_PIM_ROLE: Final = "security-administrator"
"""The PIM role for live response on servers; never auto-approved."""
PIM_ROLES: Final[dict[str, str]] = {
    JitRole.EDR_LIVE_RESPONSE: EDR_PIM_ROLE,
    JitRole.SERVER_LIVE_RESPONSE: SERVER_EDR_PIM_ROLE,
}
TIER0_ROLES: Final = frozenset({JitRole.DOMAIN_ADMIN})
"""Roles that need two different approvers."""
WORKSTATION_PLATFORMS: Final = frozenset({"Windows10", "Windows11", "macOS"})
"""EDR platforms that count as workstations. Anything else counts as a server."""
PLATFORM_ROLES: Final[dict[str, JitRole]] = {
    "WinDesktopLocal": JitRole.WORKSTATION_ADMIN,
    "WinServerLocal": JitRole.SERVER_ADMIN,
    "WinDomain": JitRole.DOMAIN_ADMIN,
    "UnixSSH": JitRole.NETWORK_ADMIN,
}
COMPONENT_METHODS: Final[dict[str, AccessMethod]] = {
    "PSM-RDP": AccessMethod.RDP_VIA_PAM,
    "PSM-SSH": AccessMethod.SSH_VIA_PAM,
}


class TargetError(Exception):
    """The target cannot be reached as requested. ``code`` is safe to return."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class AccessPlan:
    role: JitRole
    method: AccessMethod
    pam_provider: str
    account: str
    """Shown in the session: the vaulted account name or the analyst's own login."""
    pim_role: str | None = None
    vault_account_id: str | None = None
    component: str | None = None
    machine_id: str | None = None
    scope: str | None = None
    """The PIM scope (exactly the target device); ``None`` for vault sessions."""
    scoped: bool = True
    """False when the PIM would activate tenant-wide: never auto-approved."""


async def plan_access(
    gateway: PamGateway, device_id: str, requested_role: str | None, user_id: str
) -> AccessPlan:
    """Raises ``TargetError`` (``role_not_available``, ``no_access_path``) or ``PamError``.

    A local admin on something the EDR does not know as a workstation is treated like a
    server account: never auto-approvable.
    """
    device = await gateway.edr_device(device_id)
    if device is not None and device.isolated:
        role = (
            JitRole.EDR_LIVE_RESPONSE
            if device.os_platform in WORKSTATION_PLATFORMS
            else JitRole.SERVER_LIVE_RESPONSE
        )
        if requested_role is not None and requested_role != role:
            raise TargetError("role_not_available")
        scoped = await gateway.pim_scope_supported()
        return AccessPlan(
            role=role,
            method=AccessMethod.EDR_LIVE_RESPONSE,
            pam_provider=PIM,
            account=user_id,
            pim_role=PIM_ROLES[role],
            machine_id=device.machine_id,
            scope=device.scope if scoped else None,
            scoped=scoped,
        )

    personal = f"adm-{user_id}".casefold()
    candidates: list[tuple[JitRole, AccessMethod, str, str, str]] = []
    for account in await gateway.vault_accounts(device_id):
        name = account.user_name.casefold()
        someone_elses_personal_admin = name.startswith("adm-") and name != personal
        if someone_elses_personal_admin:
            continue
        platform_role = PLATFORM_ROLES.get(account.platform_id)
        if platform_role is None:
            continue
        role = platform_role
        known_workstation = device is not None and device.os_platform in WORKSTATION_PLATFORMS
        if role is JitRole.WORKSTATION_ADMIN and not known_workstation:
            role = JitRole.SERVER_ADMIN
        component = next((c for c in account.components if c in COMPONENT_METHODS), None)
        if component is None:
            continue
        candidates.append(
            (role, COMPONENT_METHODS[component], component, account.account_id, account.user_name)
        )
    if requested_role is not None:
        candidates = [c for c in candidates if c[0] == requested_role]
        if not candidates:
            raise TargetError("role_not_available")
    if not candidates:
        raise TargetError("no_access_path")
    candidates.sort(key=lambda c: (c[4].casefold() != personal, c[3]))
    role, method, component, account_id, user_name = candidates[0]
    return AccessPlan(
        role=role,
        method=method,
        pam_provider=VAULT,
        account=user_name,
        vault_account_id=account_id,
        component=component,
    )
