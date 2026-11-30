"""UEBA: the risk of one user, explained, to the people allowed to see it (FT-020).

``getUserRisk`` answers the risk page of a user: the score of each source (the built-in
KNOTS Simple UEBA today, ``provider: builtin``; an external UEBA product later, FT-021,
named by its connector id), each with its history, the factors with their weights and
the evidence behind each, and the work items and entities linked to the user. A score
always names its source; two sources are never blended into one number.

**Restricted factors** (HR need-to-know, NFR-07): a reader without the topic sees that a
restricted factor exists (its id, label and weight) but never its value: ``points``,
``observed`` and ``evidence`` are ``null``, the scores including it are ``null``, and the
history leaves its points out. A holder of the topic sees them, and that read is one
sensitive-read audit record.

The numbers are what the UEBA worker computed (``vibesoar_worker.ueba``): the current
score is the stored ``attributes.ueba`` and ``uebaHr``, the history the finished
decisions of ``ueba_user_risk``. Nothing here scores.

``openUserRiskCase`` opens an incident about the user with the public factors as its
context (restricted values are never copied into a work item).
"""

from enum import StrEnum
from typing import Annotated, Final

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Classification, EdgeKind, EntityKind, Priority, TicketType
from vibesoar_contracts.ids import (
    ConnectorId,
    EntityId,
    FieldName,
    ProviderId,
    Slug,
    TicketId,
    UserId,
)
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked

MAX_FACTORS: Final = 20
MAX_HISTORY: Final = 100
"""Points of a score's history: the newest finished decisions, oldest first."""
MAX_SCORES: Final = 5
MAX_TICKETS: Final = 50
MAX_ENTITIES: Final = 100
MAX_REASON: Final = 2000

FactorKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,63}$")]
"""A factor id of the scoring source, for example ``bulk_downloads``."""


class RiskBand(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RiskVerdict(StrEnum):
    LIKELY_VICTIM = "likely_victim"
    """Only the own device was hit; the behaviour itself is normal."""
    LOW_RISK = "low_risk"
    REVIEW = "review"
    """Medium or high: a person should look at the factors."""


class RiskFactorStatus(StrEnum):
    OBSERVED = "observed"
    UNAVAILABLE = "unavailable"
    """The factor's data source was not connected: 0 points, the score is incomplete."""
    RESTRICTED = "restricted"
    """Masked for this reader (need-to-know): the factor exists, its value is not shown."""


class RiskEvidenceKind(StrEnum):
    """What kind of events stand behind a factor."""

    SIGN_INS = "sign_ins"
    DATA_ACCESS = "data_access"
    PRIVILEGE_USE = "privilege_use"
    ENDPOINT = "endpoint"
    HR = "hr"
    OTHER = "other"


class RiskScoreMode(StrEnum):
    BUILTIN = "builtin"
    """KNOTS scored the user from connector data (KNOTS Simple UEBA)."""
    OVERLAY = "overlay"
    """An external UEBA product scored; KNOTS imported its score."""
    ALERT_RISK = "alert_risk"
    """An external UEBA product's **alert risk** (FT-022): the product scores alerts, not
    users (Exabeam's public API has no per-user score), so the score is the highest risk
    score of the product's alerts about the user in the window, as the product scored
    them, and each factor is one of those alerts. Shown next to KNOTS Simple UEBA's score,
    never blended with it."""


class RiskScoredByKind(StrEnum):
    FLOW = "flow"
    """The decision flow in PROD (``flowId`` v``version``)."""
    DEFAULT = "default"
    """The KNOTS default (``fallbackReason`` says why, if known)."""
    PRODUCT = "product"
    """An external product (``connectorId``)."""


class RiskScoredBy(ContractModel):
    """Who produced one score: ids and statuses only."""

    kind: RiskScoredByKind
    flow_id: Slug | None = None
    version: int | None = Field(default=None, ge=1)
    fallback_reason: str | None = Field(default=None, pattern=r"^[a-z_]{1,40}$")
    connector_id: ConnectorId | None = None

    @model_validator(mode="after")
    def _consistent(self) -> "RiskScoredBy":
        flow = self.flow_id is not None and self.version is not None
        if (self.flow_id is None) != (self.version is None):
            msg = "flowId and version are set together"
            raise ValueError(msg)
        if (self.kind is RiskScoredByKind.FLOW) != flow:
            msg = "a flow names its flowId and version, nothing else does"
            raise ValueError(msg)
        if (self.kind is RiskScoredByKind.PRODUCT) != (self.connector_id is not None):
            msg = "a product names its connectorId, nothing else does"
            raise ValueError(msg)
        if self.fallback_reason is not None and self.kind is not RiskScoredByKind.DEFAULT:
            msg = "only the KNOTS default has a fallbackReason"
            raise ValueError(msg)
        return self


class RiskPeerGroup(ContractModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,99}$")
    label: str = Field(min_length=1, max_length=200)
    size: int = Field(ge=1)


class RiskFactor(ContractModel):
    """One factor of a score: its weight (``maxPoints``), what it added (``points``),
    what was observed and the counts behind it (``evidence``, for example
    ``{"offHoursDays": 4, "peerMedian": 0}``: the user against the peer group)."""

    id: FactorKey
    label: str = Field(min_length=1, max_length=120)
    status: RiskFactorStatus
    evidence_kind: RiskEvidenceKind
    need_to_know: Slug | None = Field(
        default=None, description="The topic of a restricted factor (``hr``), else null."
    )
    points: int | None = Field(default=None, ge=0, le=100)
    max_points: int = Field(ge=0, le=100)
    observed: str | None = Field(default=None, max_length=300)
    evidence: dict[FieldName, int] | None = Field(default=None, max_length=20)

    @model_validator(mode="after")
    def _masked(self) -> "RiskFactor":
        if self.status is RiskFactorStatus.RESTRICTED:
            if self.need_to_know is None:
                msg = "a restricted factor names its need-to-know topic"
                raise ValueError(msg)
            if self.points is not None or self.observed is not None or self.evidence:
                msg = "a restricted factor shows no value"
                raise ValueError(msg)
        elif self.points is None:
            msg = "an observed or unavailable factor has its points"
            raise ValueError(msg)
        return self


class RiskRestricted(ContractModel):
    """The need-to-know part of a score: which factors are restricted, and, for a holder
    of the topic only, the score including them."""

    need_to_know: Slug
    masked: bool
    factor_ids: list[FactorKey] = Field(default_factory=list, max_length=MAX_FACTORS)
    score_with_restricted: int | None = Field(default=None, ge=0, le=100)
    band_with_restricted: RiskBand | None = None
    verdict_with_restricted: RiskVerdict | None = None

    @model_validator(mode="after")
    def _masked(self) -> "RiskRestricted":
        shown = (
            self.score_with_restricted,
            self.band_with_restricted,
            self.verdict_with_restricted,
        )
        if self.masked and any(v is not None for v in shown):
            msg = "a masked part shows no score"
            raise ValueError(msg)
        return self


class RiskScorePoint(ContractModel):
    """One finished score in a source's history."""

    at: AwareDatetime
    score: int = Field(ge=0, le=100, description="Without restricted factors.")
    band: RiskBand
    score_with_restricted: int | None = Field(
        default=None, ge=0, le=100, description="Only for a holder of the topic."
    )
    factor_points: dict[FactorKey, int] = Field(
        default_factory=dict,
        max_length=MAX_FACTORS,
        description="Points per factor; restricted factors only for a holder of the topic.",
    )
    scored_by: RiskScoredBy


class RiskScore(ContractModel):
    """The score of one source, with its factors and history."""

    provider: ProviderId = Field(
        description="The step provider that scored: ``builtin`` or a connector id."
    )
    mode: RiskScoreMode
    score: int = Field(ge=0, le=100, description="Without restricted factors.")
    max_score: int = Field(default=100, ge=1, le=100)
    band: RiskBand
    verdict: RiskVerdict | None = None
    complete: bool
    """False when a data source was unavailable, so a factor could not be judged."""
    window_days: int = Field(ge=1, le=366)
    weights_version: str = Field(min_length=1, max_length=100)
    computed_at: AwareDatetime
    scored_by: RiskScoredBy
    peer_group: RiskPeerGroup | None = None
    factors: list[RiskFactor] = Field(max_length=MAX_FACTORS)
    restricted: RiskRestricted | None = None
    history: list[RiskScorePoint] = Field(default_factory=list, max_length=MAX_HISTORY)


class RiskLink(StrEnum):
    SIGNAL = "signal"
    """A signal of the work item names the user."""
    ACTIVITY = "activity"
    """An action on the work item touched the user."""


class RiskTicketMaskedField(StrEnum):
    """What a linked work item masks without need to know (NFR-07, AN-083): the fields of
    :class:`RiskTicket` that the ticket's ``maskedFields`` may name. A masked priority is
    withheld (``null``), since the marker is no priority (:mod:`vibesoar_contracts.masked`)."""

    TITLE = "title"
    PRIORITY = "priority"


class RiskTicket(ContractModel):
    """A work item linked to the user, as the caller sees it (CID masked)."""

    id: TicketId
    type: TicketType
    title: str = Field(min_length=1, max_length=300)
    state: Slug
    priority: Priority | None = None
    classification: Classification
    created_at: AwareDatetime
    via: list[RiskLink] = Field(min_length=1, max_length=2)
    masked_fields: list[RiskTicketMaskedField] = Field(
        default_factory=list,
        max_length=len(RiskTicketMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> "RiskTicket":
        unique_masked(self.masked_fields)
        if self.masked_fields and self.classification is not Classification.CID:
            msg = "only a 'cid' work item has masked fields"
            raise ValueError(msg)
        if RiskTicketMaskedField.PRIORITY in self.masked_fields and self.priority is not None:
            msg = "a masked priority is withheld"
            raise ValueError(msg)
        return self


class RiskEntity(ContractModel):
    """An entity one edge away from the user."""

    id: EntityId
    kind: EntityKind
    display_name: str = Field(min_length=1, max_length=300)
    edge_kind: EdgeKind
    outgoing: bool
    """True when the edge goes from the user to the entity."""


class UserRisk(ContractModel):
    user_id: UserId
    entity_id: EntityId
    display_name: str = Field(min_length=1, max_length=300)
    scores: list[RiskScore] = Field(default_factory=list, max_length=MAX_SCORES)
    """One per source; empty when the user was never scored."""
    tickets: list[RiskTicket] = Field(default_factory=list, max_length=MAX_TICKETS)
    entities: list[RiskEntity] = Field(default_factory=list, max_length=MAX_ENTITIES)


class UserRiskCaseCreate(ContractModel):
    """Open an incident about the user, with the public factors as its context."""

    reason: str = Field(
        min_length=1,
        max_length=MAX_REASON,
        description="Why a case is opened, in the analyst's words; kept in the incident.",
    )
    priority: Priority | None = Field(
        default=None, description="Default from the band: high, medium or low."
    )
