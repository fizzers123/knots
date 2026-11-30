"""Pydantic models for what connectors send UEBA (NFR-11: validated at the boundary).

Product payloads (AD, Entra ID, Defender) carry many more fields than UEBA needs; the
models read the few it uses and ignore the rest. The generic query kinds that UEBA
defines for products without a mock (file activity, HR, external scores) are strict.
"""

from datetime import date
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.ids import UserId
from vibesoar_worker.ueba.models import HrSignalKind

FILE_ACTIVITY_QUERY = "file_activity"
"""Query kind a file activity source answers: params ``{"since": "YYYY-MM-DD"}``."""
HR_SIGNALS_QUERY = "hr_signals"
"""Query kind an HR source answers: params ``{}``."""
UEBA_SCORE_QUERY = "ueba_score"
"""Query kind an external UEBA product answers: params ``{"userId": "<login>"}``."""
RISKY_USER_QUERY = "risky_user"
"""Entra ID Identity Protection, used as an external score when it is the UEBA provider."""


class ProductPayload(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, populate_by_name=True)


class AdUser(ProductPayload):
    sam_account_name: UserId = Field(alias="sAMAccountName")
    display_name: str = Field(alias="displayName", min_length=1, max_length=300)
    user_principal_name: str | None = Field(default=None, alias="userPrincipalName")
    department: str | None = Field(default=None, max_length=200)
    office: str | None = Field(default=None, max_length=200)


class _Location(ProductPayload):
    city: str | None = Field(default=None, max_length=200)


class _Status(ProductPayload):
    error_code: int = Field(alias="errorCode")


class EntraSignIn(ProductPayload):
    created_date_time: AwareDatetime = Field(alias="createdDateTime")
    user_principal_name: str = Field(alias="userPrincipalName", max_length=320)
    location: _Location = Field(default_factory=_Location)
    status: _Status


class EntraUser(ProductPayload):
    """A user of the Entra ID inventory: the accounts that can have cloud sign-ins."""

    user_principal_name: str = Field(alias="userPrincipalName", min_length=1, max_length=320)


class EntraRiskyUser(ProductPayload):
    risk_level: Literal["none", "low", "medium", "high", "hidden", "unknownFutureValue"] = Field(
        alias="riskLevel"
    )
    risk_state: str = Field(alias="riskState", max_length=100)
    risk_detail: str | None = Field(default=None, alias="riskDetail", max_length=100)


class _LoggedOnUser(ProductPayload):
    account_name: str = Field(alias="accountName", max_length=100)


class DefenderMachine(ProductPayload):
    id: str = Field(min_length=1, max_length=100)
    computer_dns_name: str = Field(alias="computerDnsName", max_length=253)
    logged_on_users: list[_LoggedOnUser] = Field(default_factory=list, alias="loggedOnUsers")


class DefenderAlert(ProductPayload):
    id: str = Field(min_length=1, max_length=200)
    machine_id: str = Field(alias="machineId", max_length=100)
    alert_creation_time: AwareDatetime = Field(alias="alertCreationTime")
    category: str | None = Field(default=None, max_length=100)
    threat_family_name: str | None = Field(default=None, alias="threatFamilyName", max_length=100)
    classification: str | None = Field(default=None, max_length=100)


class FileActivityItem(ContractModel):
    user_id: UserId
    day: date
    files_read: int = Field(ge=0, le=10_000_000)


class HrSignalItem(ContractModel):
    user_id: UserId
    kind: HrSignalKind
    effective_from: date
    effective_to: date | None = None


class ExternalFactor(ContractModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    label: str = Field(min_length=1, max_length=120)
    observed: str | None = Field(default=None, max_length=300)
    points: int = Field(ge=0, le=100)
    max_points: int | None = Field(default=None, ge=0, le=100)
    restricted: bool = False
    """The product marks HR or other need-to-know factors; they go into ``uebaHr``."""


class ExternalScore(ContractModel):
    user_id: UserId
    score: int = Field(ge=0, le=100)
    computed_at: AwareDatetime
    peer_group: str | None = Field(default=None, max_length=200)
    factors: list[ExternalFactor] = Field(default_factory=list, max_length=50)
