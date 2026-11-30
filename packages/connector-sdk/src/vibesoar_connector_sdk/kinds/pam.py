"""Privileged access kinds (today CyberArk PAM and its PSM): check out and check in an
account, start and terminate a recorded session; accounts and sessions. **Tier 0** (K3,
CG19): only a code connector implements them, the JIT path of ADR 0005. Params models
moved verbatim from ``vibesoar_connectors_mock.cyberark``.

``CheckoutParams.targets()`` is the one exception to "verbatim": which device an account
belongs to only the vault knows, so the kind counts no target and the code connector
refines ``targets()`` in a subclass with the same schema (``ActionKind.spec(...,
params_model=...)``), as the CyberArk mock does with its accounts.
"""

from typing import Literal

from pydantic import Field

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.base import ActionKind, QueryKind, QueryParams, ResultItem
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.ids import EntityId, TicketId, UserId

ACCOUNT_ID = r"^[0-9]{1,4}_[0-9]{1,4}$"


class CheckoutParams(ActionParams):
    account_id: str = Field(pattern=ACCOUNT_ID)
    requested_by: UserId
    ticket_id: TicketId
    reason: str = Field(min_length=1, max_length=500)
    duration_minutes: int = Field(default=60, ge=5, le=480)


class CheckinParams(ActionParams):
    account_id: str = Field(pattern=ACCOUNT_ID)
    requested_by: UserId


class StartSessionParams(ActionParams):
    account_id: str = Field(pattern=ACCOUNT_ID)
    target_device_id: EntityId
    connection_component: Literal["PSM-RDP", "PSM-SSH"]
    requested_by: UserId
    ticket_id: TicketId
    reason: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        return [self.target_device_id]


class TerminateSessionParams(ActionParams):
    session_id: str = Field(pattern=r"^psm-[0-9]{4}$")
    reason: str = Field(min_length=1, max_length=500)


class AccountQuery(QueryParams):
    target_device_id: EntityId | None = None


class SessionQuery(QueryParams):
    active_only: bool = True


class VaultAccount(ResultItem):
    """``accounts``: JIT (the account lookup)."""

    id: str
    user_name: str
    platform_id: str
    target_device_id: str
    connection_components: list[str] = Field(default_factory=list)
    locked_by: str | None = None


class LiveSession(ResultItem):
    """``sessions``: JIT (the session lookup)."""

    session_id: str
    recording_ref: str | None = None
    is_live: bool = True
    account_id: str | None = None
    user: str | None = None


CHECKOUT_ACCOUNT = ActionKind(
    id="pam.checkout_account",
    capability=Capability.IDENTITY,
    title="Check out privileged account",
    params_model=CheckoutParams,
    risk_floor=RiskClass.HIGH,
    tier0=True,
)
CHECKIN_ACCOUNT = ActionKind(
    id="pam.checkin_account",
    capability=Capability.IDENTITY,
    title="Check in account",
    params_model=CheckinParams,
    risk_floor=RiskClass.LOW,
    tier0=True,
)
START_RECORDED_SESSION = ActionKind(
    id="pam.start_recorded_session",
    capability=Capability.IDENTITY,
    title="Start recorded PSM session",
    params_model=StartSessionParams,
    risk_floor=RiskClass.HIGH,
    blast_radius_ceiling=1,
    tier0=True,
)
TERMINATE_SESSION = ActionKind(
    id="pam.terminate_session",
    capability=Capability.IDENTITY,
    title="Terminate PSM session",
    params_model=TerminateSessionParams,
    risk_floor=RiskClass.LOW,
    tier0=True,
)

ACCOUNTS = QueryKind(
    namespace="pam",
    name="accounts",
    params_model=AccountQuery,
    result_model=VaultAccount,
    tier0=True,
)
SESSIONS = QueryKind(
    namespace="pam",
    name="sessions",
    params_model=SessionQuery,
    result_model=LiveSession,
    tier0=True,
)

ACTIONS = (CHECKOUT_ACCOUNT, CHECKIN_ACCOUNT, START_RECORDED_SESSION, TERMINATE_SESSION)
QUERIES = (ACCOUNTS, SESSIONS)
