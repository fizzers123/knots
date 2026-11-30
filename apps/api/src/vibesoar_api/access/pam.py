"""The PAM, PIM and EDR calls of a JIT session, through the connector SDK runners.

Every call goes through ``ConnectorRunner`` (timeouts, circuit breaker, re-validation,
redaction). On top of that this module treats connector output as untrusted input:

- Query items and action results are parsed with Pydantic models that keep only the
  fields JIT needs. Everything else, in particular anything a PAM might hand back about
  the credential, is dropped before it can reach the database, the outbox, a log line or
  an API response.
- A check-out must keep the credential in the vault (``credentialDelivery: psm-only``).
  A result that carries a credential-like key at any depth is refused, the account is
  checked in again (which makes the PAM rotate the password) and the session fails.
- Errors carry a step and an error class name only, never a connector message.
- Activations are scoped to the target device (``directoryScopeId: /devices/<id>``) when
  the PIM supports a scope; ``pim_scope_supported()`` tells the planner, which never
  auto-approves an unscoped activation (review H1).
- Deprovisioning uses a fresh idempotency key per attempt and is verified afterwards by
  reading the PIM and vault state back (review H2). An activation that is only
  ``PendingProvisioning`` counts as not done.
"""

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vibesoar_connector_sdk import (
    ConnectorError,
    ConnectorRegistry,
    InvalidParamsError,
    PermanentConnectorError,
    SdkError,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.ids import TicketId, UserId

EDR: Final = "defender-endpoint"
PIM: Final = "entra-pim"
VAULT: Final = "cyberark"

RECORDING_REF: Final = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$"
_CREDENTIAL_KEY = re.compile(
    r"passw|passphrase|secret|token|credential(?!delivery)|private.?key|api.?key|^pwd$",
    re.IGNORECASE,
)

RegistryProvider = Callable[[], Awaitable[ConnectorRegistry]]


class PamError(Exception):
    """A PAM, PIM or EDR step failed. ``error_type`` is a class name or a fixed code."""

    def __init__(self, step: str, error_type: str) -> None:
        super().__init__(f"{step}: {error_type}")
        self.step = step
        self.error_type = error_type


class PamUnavailableError(PamError):
    """Not configured, down, timed out or circuit open. Nothing was decided by the PAM."""


class PamRefusedError(PamError):
    """The product refused the request, or answered with something JIT does not accept."""


class _Untrusted(BaseModel):
    """Connector output: unknown fields are ignored, never kept."""

    model_config = ConfigDict(extra="ignore", frozen=True, populate_by_name=True)


class _EdrDevice(_Untrusted):
    id: str = Field(pattern=r"^[A-Za-z0-9-]{1,64}$")
    os_platform: str = Field(alias="osPlatform", min_length=1, max_length=64)
    isolation_state: str = Field(alias="isolationState", max_length=32)


class _VaultAccount(_Untrusted):
    id: str = Field(pattern=r"^[0-9]{1,4}_[0-9]{1,4}$")
    user_name: str = Field(alias="userName", pattern=r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
    platform_id: str = Field(alias="platformId", min_length=1, max_length=64)
    target_device_id: str = Field(alias="targetDeviceId", max_length=256)
    connection_components: list[str] = Field(alias="connectionComponents", max_length=10)
    locked_by: str | None = Field(default=None, alias="lockedBy", max_length=64)


class _PimActivation(_Untrusted):
    status: Literal["Provisioned", "Granted"]
    directory_scope_id: str | None = Field(default=None, alias="directoryScopeId", max_length=256)


class _PimAssignment(_Untrusted):
    role_definition_id: str = Field(alias="roleDefinitionId", max_length=64)
    directory_scope_id: str | None = Field(default=None, alias="directoryScopeId", max_length=256)


class _PimEligible(_Untrusted):
    role: str = Field(max_length=64)
    role_definition_id: str = Field(alias="roleDefinitionId", max_length=64)


class _Checkout(_Untrusted):
    credential_delivery: Literal["psm-only"] = Field(alias="credentialDelivery")


class _RecordedSession(_Untrusted):
    session_id: str = Field(alias="sessionId", pattern=r"^[A-Za-z0-9-]{1,64}$")
    recording_ref: str = Field(alias="recordingRef", pattern=RECORDING_REF)
    is_live: bool = Field(default=True, alias="isLive")
    account_id: str | None = Field(default=None, alias="accountId", max_length=64)
    user: str | None = Field(default=None, max_length=64)


class _LiveSession(_Untrusted):
    session_id: str = Field(alias="sessionId", pattern=r"^[A-Za-z0-9-]{1,64}$")
    recording_ref: str | None = Field(default=None, alias="recordingRef", max_length=256)
    is_live: bool = Field(default=True, alias="isLive")
    account_id: str | None = Field(default=None, alias="accountId", max_length=64)
    user: str | None = Field(default=None, max_length=64)


@dataclass(frozen=True)
class EdrDevice:
    machine_id: str
    os_platform: str
    isolated: bool

    @property
    def scope(self) -> str:
        """The PIM scope of exactly this device."""
        return f"/devices/{self.machine_id}"


@dataclass(frozen=True)
class VaultAccount:
    account_id: str
    user_name: str
    platform_id: str
    components: tuple[str, ...]
    locked_by: str | None


def credential_keys(value: JsonValue, path: str = "") -> list[str]:
    """Paths of keys that look like they hold a credential, at any depth."""
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            here = f"{path}.{key}" if path else key
            if _CREDENTIAL_KEY.search(key):
                found.append(here)
            found.extend(credential_keys(item, here))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(credential_keys(item, f"{path}[{index}]"))
    return found


class PamGateway:
    """JIT's view of the PAM (CyberArk), PIM (Entra) and EDR (Defender) connectors."""

    def __init__(self, registry: RegistryProvider) -> None:
        self.registry = registry

    async def _query(
        self, connector_id: str, kind: str, params: Mapping[str, JsonValue], step: str
    ) -> list[dict[str, JsonValue]]:
        try:
            runner = (await self.registry()).runner(connector_id)
        except SdkError:
            raise PamUnavailableError(step, "not_configured") from None
        try:
            result = await runner.query(kind, params)
        except PermanentConnectorError as error:
            raise PamRefusedError(step, type(error).__name__) from None
        except ConnectorError as error:
            raise PamUnavailableError(step, type(error).__name__) from None
        return list(result.items)

    async def _execute(
        self, action_id: str, raw: Mapping[str, JsonValue], key: str, step: str
    ) -> dict[str, JsonValue]:
        try:
            spec, runner = (await self.registry()).runner_for_action(action_id)
        except SdkError:
            raise PamUnavailableError(step, "not_configured") from None
        try:
            params = spec.parse_params(raw)
        except InvalidParamsError:
            raise PamRefusedError(step, "invalid_params") from None
        try:
            result = await runner.execute(spec, params, dry_run=False, idempotency_key=key)
        except PermanentConnectorError as error:
            raise PamRefusedError(step, type(error).__name__) from None
        except ConnectorError as error:
            raise PamUnavailableError(step, type(error).__name__) from None
        return dict(result.data)

    async def edr_device(self, device_id: str) -> EdrDevice | None:
        """The EDR's view of the device; ``None`` when the EDR does not know it."""
        try:
            items = await self._query(EDR, "device", {"deviceId": device_id}, "edr_lookup")
        except PamRefusedError:
            return None
        if not items:
            return None
        try:
            device = _EdrDevice.model_validate(items[0])
        except ValidationError:
            raise PamRefusedError("edr_lookup", "invalid_response") from None
        return EdrDevice(
            machine_id=device.id,
            os_platform=device.os_platform,
            isolated=device.isolation_state == "Isolated",
        )

    async def vault_accounts(self, device_id: str) -> list[VaultAccount]:
        """Vaulted accounts for the device. Accounts for other targets are ignored."""
        items = await self._query(
            VAULT, "accounts", {"targetDeviceId": device_id}, "account_lookup"
        )
        accounts: list[VaultAccount] = []
        for item in items:
            try:
                account = _VaultAccount.model_validate(item)
            except ValidationError:
                continue
            if account.target_device_id != device_id:
                continue
            accounts.append(
                VaultAccount(
                    account_id=account.id,
                    user_name=account.user_name,
                    platform_id=account.platform_id,
                    components=tuple(account.connection_components),
                    locked_by=account.locked_by,
                )
            )
        return sorted(accounts, key=lambda a: a.account_id)

    async def _accepts(self, action_id: str, field: str) -> bool:
        try:
            spec, _ = (await self.registry()).runner_for_action(action_id)
        except SdkError:
            return False
        return field in spec.params_model.model_fields

    async def pim_scope_supported(self) -> bool:
        """Can the PIM scope an activation to one device? Otherwise it is tenant-wide."""
        return await self._accepts("pim.activate_role", "directory_scope_id")

    async def activate_role(
        self,
        *,
        user_id: UserId,
        pim_role: str,
        ticket_id: TicketId,
        justification: str,
        minutes: int,
        scope: str | None,
        key: str,
    ) -> None:
        """Activate ``pim_role``. With ``scope`` the PIM must confirm exactly that scope."""
        raw: dict[str, JsonValue] = {
            "userId": user_id,
            "role": pim_role,
            "ticketId": ticket_id,
            "justification": justification,
            "durationMinutes": minutes,
        }
        if scope is not None:
            if not await self.pim_scope_supported():
                raise PamRefusedError("role_activation", "scope_not_supported")
            raw["directoryScopeId"] = scope
        data = await self._execute("pim.activate_role", raw, key, "role_activation")
        try:
            activation = _PimActivation.model_validate(data)
        except ValidationError:
            raise PamRefusedError("role_activation", "not_provisioned") from None
        if scope is not None and activation.directory_scope_id != scope:
            raise PamRefusedError("role_activation", "scope_not_applied")

    async def deactivate_role(
        self, *, user_id: UserId, pim_role: str, scope: str | None, key: str
    ) -> None:
        raw: dict[str, JsonValue] = {"userId": user_id, "role": pim_role}
        if scope is not None and await self._accepts("pim.deactivate_role", "directory_scope_id"):
            raw["directoryScopeId"] = scope
        await self._execute("pim.deactivate_role", raw, key, "role_deactivation")

    async def role_active(self, *, user_id: UserId, pim_role: str, scope: str | None) -> bool:
        """Read back whether the role is still assigned (any status counts as assigned)."""
        eligible = await self._query(PIM, "eligible_roles", {"userId": user_id}, "role_check")
        definitions = set()
        for item in eligible:
            try:
                parsed = _PimEligible.model_validate(item)
            except ValidationError:
                continue
            if parsed.role == pim_role:
                definitions.add(parsed.role_definition_id)
        if not definitions:
            raise PamRefusedError("role_check", "role_unknown")
        active = await self._query(PIM, "active_assignments", {"userId": user_id}, "role_check")
        for item in active:
            try:
                assignment = _PimAssignment.model_validate(item)
            except ValidationError:
                raise PamRefusedError("role_check", "invalid_response") from None
            if assignment.role_definition_id not in definitions:
                continue
            if scope is None or assignment.directory_scope_id in (None, "/", scope):
                return True
        return False

    async def checkout(
        self,
        *,
        account_id: str,
        user_id: UserId,
        ticket_id: TicketId,
        reason: str,
        minutes: int,
        key: str,
    ) -> None:
        """Exclusive check-out. The credential must stay in the vault (PSM only).

        An answer that exposes a credential is discarded, and a check-in makes the vault
        rotate the password.
        """
        data = await self._execute(
            "pam.checkout_account",
            {
                "accountId": account_id,
                "requestedBy": user_id,
                "ticketId": ticket_id,
                "reason": reason,
                "durationMinutes": minutes,
            },
            key,
            "account_checkout",
        )
        exposed = bool(credential_keys(data))
        try:
            _Checkout.model_validate(data)
        except ValidationError:
            exposed = True
        if exposed:
            await self.checkin(account_id=account_id, user_id=user_id, key=f"{key}:rotate")
            raise PamRefusedError("account_checkout", "credential_exposed")

    async def checkin(self, *, account_id: str, user_id: UserId, key: str) -> None:
        await self._execute(
            "pam.checkin_account",
            {"accountId": account_id, "requestedBy": user_id},
            key,
            "account_checkin",
        )

    async def start_recorded_session(
        self,
        *,
        account_id: str,
        device_id: str,
        component: str,
        user_id: UserId,
        ticket_id: TicketId,
        reason: str,
        key: str,
    ) -> str:
        """Open a recorded PSM session and return its recording reference.

        No recording, no session: an answer without one is refused as ``no_recording``.
        """
        data = await self._execute(
            "pam.start_recorded_session",
            {
                "accountId": account_id,
                "targetDeviceId": device_id,
                "connectionComponent": component,
                "requestedBy": user_id,
                "ticketId": ticket_id,
                "reason": reason,
            },
            key,
            "session_start",
        )
        if credential_keys(data):
            raise PamRefusedError("session_start", "credential_exposed")
        try:
            session = _RecordedSession.model_validate(data)
        except ValidationError:
            raise PamRefusedError("session_start", "no_recording") from None
        return session.recording_ref

    async def live_sessions(
        self, *, recording_ref: str | None, account_ids: set[str], user_id: UserId
    ) -> list[str]:
        """Live PSM sessions of this JIT session: by recording reference, or by account
        and requester (a session opened again or under another reference counts too)."""
        items = await self._query(VAULT, "sessions", {"activeOnly": True}, "session_lookup")
        found: list[str] = []
        for item in items:
            try:
                live = _LiveSession.model_validate(item)
            except ValidationError:
                raise PamRefusedError("session_lookup", "invalid_response") from None
            if not live.is_live:
                continue
            by_ref = recording_ref is not None and live.recording_ref == recording_ref
            by_account = live.account_id in account_ids and live.user == user_id
            if by_ref or by_account:
                found.append(live.session_id)
        return found

    async def terminate_session(self, *, session_id: str, reason: str, key: str) -> None:
        await self._execute(
            "pam.terminate_session",
            {"sessionId": session_id, "reason": reason},
            key,
            "session_termination",
        )
