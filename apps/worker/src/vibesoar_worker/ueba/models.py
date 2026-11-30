"""What UEBA stores on a user entity, and the normalised inputs the scoring reads.

Two attribute keys on the user entity:

- ``ueba`` (``UebaScore``): the public score with its factor breakdown. Restricted
  factors appear only as a placeholder with ``status: restricted`` and no values.
- ``uebaHr`` (``RestrictedUeba``): an envelope ``{"restricted": true,
  "classification": "confidential", "needToKnow": "hr", ...}`` with the restricted factors
  and the score including them. Only readers with HR need-to-know may see it (NFR-07); see
  ``vibesoar_worker.ueba.restricted``. HR data is employee data, not client-identifying
  data, so the envelope is ``confidential``, never ``cid`` (the user's decision on ADR 0017
  C14, 2026-11-04): what protects it is the need-to-know topic ``hr``, held only through a
  grant or a team the active access rules name, within the role ceiling and clearance.
"""

from datetime import date
from enum import StrEnum
from typing import Literal

from pydantic import AwareDatetime, Field

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.ids import ConnectorId, UserId
from vibesoar_worker.ueba import weights
from vibesoar_worker.ueba.weights import FactorId

UEBA_ATTRIBUTE = "ueba"
RESTRICTED_ATTRIBUTE = "uebaHr"
EXTERNAL_ATTRIBUTE = "uebaExternal"
"""An external UEBA product's alert risk per product, ``uebaExternal.<product>`` (FT-022,
``external.py``): next to the ``ueba`` score, never blended with it."""
BUILTIN_SOURCE = "ueba"
"""Source id the built-in scorer writes under (entities.sources)."""
HR_NEED_TO_KNOW: Literal["hr"] = "hr"


class Mode(StrEnum):
    BUILTIN = "builtin"
    """KNOTS scores the user from connector data."""
    OVERLAY = "overlay"
    """An external UEBA product scores; KNOTS imports the result."""
    ALERT_RISK = "alert_risk"
    """Only an external product's alert risk is imported (``external.py``, FT-022): the
    product scores alerts, not users, and KNOTS Simple UEBA does not run."""


class FactorStatus(StrEnum):
    OBSERVED = "observed"
    UNAVAILABLE = "unavailable"
    """The data source is not connected or failed. Counts 0 points; the score is incomplete."""
    RESTRICTED = "restricted"
    """Withheld from the public breakdown (HR need-to-know)."""


class Band(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Verdict(StrEnum):
    LIKELY_VICTIM = "likely_victim"
    """Only the own device was hit; the behaviour itself is normal."""
    LOW_RISK = "low_risk"
    """Low score, and not only because of the own device."""
    REVIEW = "review"
    """Medium or high score: a person should look at the factors."""


def band_for(score: int) -> Band:
    if score >= weights.HIGH_FROM:
        return Band.HIGH
    if score >= weights.MEDIUM_FROM:
        return Band.MEDIUM
    return Band.LOW


class Factor(ContractModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    label: str = Field(min_length=1, max_length=120)
    status: FactorStatus
    observed: str | None = Field(default=None, max_length=300)
    """What was seen, in plain English. ``None`` when restricted."""
    evidence: dict[str, int] | None = None
    """The counts behind ``observed``, for example ``{"offHoursDays": 0, "peerMedian": 0}``."""
    points: int | None = Field(default=None, ge=0, le=100)
    """``None`` when restricted."""
    max_points: int = Field(ge=0, le=100)


class PeerGroup(ContractModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,99}$")
    label: str = Field(min_length=1, max_length=200)
    size: int = Field(ge=1)


class UebaDecision(ContractModel):
    """Which KNOTS decision the built-in score is (SIMPLE S6, ADR 0016): decided by the
    decision flow ``flowId`` v``version`` at ``commitSha``, or by the KNOTS default
    (``status: fallback`` with ``fallbackReason``). Ids and statuses only."""

    id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    status: Literal["decided", "fallback"]
    flow_id: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    version: int | None = Field(default=None, ge=1)
    commit_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    fallback_reason: str | None = Field(default=None, pattern=r"^[a-z_]{1,40}$")


class UebaScore(ContractModel):
    """The public ``ueba`` attribute."""

    mode: Mode
    source: ConnectorId
    score: int = Field(ge=0, le=100)
    max_score: int = weights.MAX_SCORE
    band: Band
    verdict: Verdict | None = None
    peer_group: PeerGroup | None = None
    factors: list[Factor]
    restricted_factors: list[str] = Field(default_factory=list)
    """Factors left out of ``score``; readers with HR need-to-know find them in ``uebaHr``."""
    complete: bool
    """False when a data source was unavailable, so a factor could not be judged."""
    window_days: int = weights.WINDOW_DAYS
    weights_version: str
    """``ueba-lite-1`` for the KNOTS default, ``<flow> v<n>`` for a decision flow."""
    decision: UebaDecision | None = None
    """Built in: the decision this score is (flow version or KNOTS default). ``None`` in
    overlay mode and for a score computed outside a decision (tests, tools)."""
    computed_at: AwareDatetime


class RestrictedUeba(ContractModel):
    """The ``uebaHr`` attribute: an envelope only HR need-to-know may read."""

    restricted: Literal[True] = True
    classification: Classification = Classification.CONFIDENTIAL
    """Employee data, not client-identifying data (ADR 0017 C14); need-to-know decides."""
    need_to_know: Literal["hr"] = HR_NEED_TO_KNOW
    factors: list[Factor]
    score_with_restricted: int = Field(ge=0, le=100)
    band_with_restricted: Band
    verdict_with_restricted: Verdict | None = None
    context_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    """Built in: the hash of the decision context the score was requested with, so the
    next run requests a new score only on new activity. Here, not in the public
    attribute, because the context holds the HR signals."""
    computed_at: AwareDatetime


class ScoredUser(ContractModel):
    """One user's result before it is stored."""

    user_id: UserId
    public: UebaScore
    restricted: RestrictedUeba


class DirectoryUser(ContractModel):
    user_id: UserId
    display_name: str
    upn: str | None = None
    department: str | None = None
    office: str | None = None


class SignIn(ContractModel):
    user_id: UserId
    at: AwareDatetime
    city: str | None = None
    success: bool


class DailyFileActivity(ContractModel):
    user_id: UserId
    day: date
    files_read: int = Field(ge=0)


class HrSignalKind(StrEnum):
    NOTICE_PERIOD = "notice_period"
    ROLE_CHANGE = "role_change"


class HrSignal(ContractModel):
    user_id: UserId
    kind: HrSignalKind
    effective_from: date
    effective_to: date | None = None


class MalwareAlert(ContractModel):
    user_id: UserId
    """The logged-on user of the device the alert is on."""
    alert_id: str
    device_name: str
    threat: str | None = None
    at: AwareDatetime


class Observations(ContractModel):
    """Everything the built-in scorer needs, collected from the connectors.

    A ``None`` list means the source was not connected or failed, which is different from
    an empty list (connected, nothing seen).
    """

    collected_at: AwareDatetime
    users: list[DirectoryUser]
    sign_ins: list[SignIn] | None
    file_activity: list[DailyFileActivity] | None
    hr_signals: list[HrSignal] | None
    malware_alerts: list[MalwareAlert] | None
    sign_in_accounts: list[UserId] | None = None
    """Directory users the sign-in source holds an account for. A user outside it (an
    on-premises account that is not synced to Entra ID, such as a privileged admin
    account) has no cloud sign-ins to judge: their sign-in factors are ``unavailable``,
    and the source is not degraded by it. ``None``: every directory user."""
    degraded: list[str] = Field(default_factory=list)
    """Connector ids that failed during collection."""


FACTOR_ORDER: tuple[FactorId, ...] = (
    FactorId.OFF_HOURS_ACTIVITY,
    FactorId.BULK_DOWNLOADS,
    FactorId.UNUSUAL_SIGN_IN_LOCATION,
    FactorId.HR_SIGNALS,
    FactorId.MALWARE_ON_OWN_DEVICE,
)
