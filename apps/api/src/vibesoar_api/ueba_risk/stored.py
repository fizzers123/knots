"""What the UEBA worker stored on a user entity, read at the API boundary (Pydantic).

The worker (``vibesoar_worker.ueba.models``) writes two keys: the public ``ueba``
(``UebaScore``) and the restricted envelope ``uebaHr`` (``RestrictedUeba``); with an
alert-risk product among the UEBA ``detect`` providers (FT-022) a third, ``uebaExternal``,
with one ``ExternalAlertRisk`` per product (``vibesoar_worker.ueba.external``). The API does
not depend on the worker package, so these models mirror the fields it reads; unknown
fields are ignored and a value that does not parse is no score (fail closed). Only the
public attribute and an envelope that ``vibesoar_policy.need_to_know`` already let through
are ever parsed here.
"""

from typing import Final, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, ValidationError
from pydantic.alias_generators import to_camel

from vibesoar_contracts.decisions import ScoreRecord

UEBA_ATTRIBUTE: Final = "ueba"
RESTRICTED_ATTRIBUTE: Final = "uebaHr"
EXTERNAL_ATTRIBUTE: Final = "uebaExternal"
RESTRICTED_FACTORS: Final = frozenset({"hr_signals"})
"""``vibesoar_worker.ueba.weights.RESTRICTED_FACTORS``: restricted whatever a flow says
(a test checks both stay equal)."""
MEDIUM_FROM: Final = 30
HIGH_FROM: Final = 60
"""``vibesoar_worker.ueba.weights`` bands (a test checks both stay equal)."""
MAX_SCORE: Final = 100

Band = Literal["low", "medium", "high"]
Verdict = Literal["likely_victim", "low_risk", "review"]


class _Stored(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, validate_by_name=True, extra="ignore")


class StoredFactor(_Stored):
    id: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    label: str = Field(min_length=1, max_length=120)
    status: Literal["observed", "unavailable", "restricted"]
    observed: str | None = Field(default=None, max_length=300)
    evidence: dict[str, int] | None = None
    points: int | None = Field(default=None, ge=0, le=100)
    max_points: int = Field(ge=0, le=100)


class StoredPeerGroup(_Stored):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,99}$")
    label: str = Field(min_length=1, max_length=200)
    size: int = Field(ge=1)


class StoredDecision(_Stored):
    status: Literal["decided", "fallback"]
    flow_id: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_-]{1,63}$")
    version: int | None = Field(default=None, ge=1)
    fallback_reason: str | None = Field(default=None, pattern=r"^[a-z_]{1,40}$")


class StoredScore(_Stored):
    """The public ``ueba`` attribute."""

    mode: Literal["builtin", "overlay"]
    source: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,63}$")
    score: int = Field(ge=0, le=100)
    max_score: int = Field(default=MAX_SCORE, ge=1, le=100)
    band: Band
    verdict: Verdict | None = None
    peer_group: StoredPeerGroup | None = None
    factors: list[StoredFactor] = Field(max_length=20)
    restricted_factors: list[str] = Field(default_factory=list, max_length=20)
    complete: bool
    window_days: int = Field(default=30, ge=1, le=366)
    weights_version: str = Field(min_length=1, max_length=100)
    decision: StoredDecision | None = None
    computed_at: AwareDatetime


class StoredRestricted(_Stored):
    """The ``uebaHr`` envelope, as a holder of its topic reads it."""

    restricted: Literal[True]
    need_to_know: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,63}$")
    factors: list[StoredFactor] = Field(max_length=20)
    score_with_restricted: int = Field(ge=0, le=100)
    band_with_restricted: Band
    verdict_with_restricted: Verdict | None = None


class StoredAlert(_Stored):
    """One alert behind a product's alert risk (``ExternalAlert``)."""

    alert_id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=300)
    risk_score: int = Field(ge=0)
    priority: str | None = Field(default=None, pattern=r"^[A-Z_]{1,32}$")
    created_at: AwareDatetime
    rules: int = Field(ge=0)
    techniques: int = Field(ge=0)
    rule_names: list[str] = Field(default_factory=list, max_length=3)


class StoredAlertRisk(_Stored):
    """``uebaExternal.<product>``: the product's alert risk of the user (FT-022)."""

    mode: Literal["alert_risk"]
    source: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,63}$")
    score: int = Field(ge=0)
    priority: str | None = Field(default=None, pattern=r"^[A-Z_]{1,32}$")
    alert_count: int = Field(ge=1)
    alerts: list[StoredAlert] = Field(min_length=1, max_length=20)
    window_days: int = Field(default=30, ge=1, le=366)
    rule_version: str = Field(min_length=1, max_length=100)
    complete: bool = True
    computed_at: AwareDatetime


def stored_alert_risk(value: JsonValue, product: str) -> StoredAlertRisk | None:
    """``product``'s entry of ``uebaExternal``, or ``None`` (absent, or does not parse:
    fail closed). Only the named product's entry is ever parsed."""
    entry = value.get(product) if isinstance(value, dict) else None
    if entry is None:
        return None
    try:
        found = StoredAlertRisk.model_validate(entry)
    except ValidationError:
        return None
    return found if found.source == product else None


def stored_score(value: JsonValue) -> StoredScore | None:
    try:
        return StoredScore.model_validate(value)
    except ValidationError:
        return None


def stored_restricted(value: JsonValue) -> StoredRestricted | None:
    """The envelope, or ``None`` when it is masked or does not parse."""
    if isinstance(value, dict) and value.get("masked") is True:
        return None
    try:
        return StoredRestricted.model_validate(value)
    except ValidationError:
        return None


def band_of(score: int) -> Band:
    if score >= HIGH_FROM:
        return "high"
    if score >= MEDIUM_FROM:
        return "medium"
    return "low"


def is_restricted(name: str, need_to_know: str | None) -> bool:
    """The factor rule of ``vibesoar_worker.ueba.explain``: a need-to-know factor, or one
    restricted by name whatever the flow said."""
    return need_to_know is not None or name in RESTRICTED_FACTORS


def points_of(value: float) -> int:
    """``vibesoar_worker.ueba.explain._points``: a factor's stored points."""
    return min(100, max(0, round(value)))


def public_score(record: ScoreRecord) -> int:
    """``vibesoar_worker.ueba.rules.score_of`` over the public factors, as the worker
    stores ``ueba.score`` for this record."""
    public = [f for f in record.factors if not is_restricted(f.name, f.need_to_know)]
    return min(MAX_SCORE, round(sum(f.points for f in public)))
