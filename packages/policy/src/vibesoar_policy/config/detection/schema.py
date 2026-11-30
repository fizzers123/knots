"""The schema of the ``detection`` documents, strict and camelCase (as ``config.schema``).

- ``guardrails.yaml``: the limits of the SOC's suppressions (ADR 0025 S3): which
  severities and outcomes, how long, how wide per role, who approves when, how many;
- ``standing.yaml``: the standing suppressions, KN-013's table with the same keys and
  values (``rules``: source, kind, severity, category, entity prefix and title prefix);
- ``cti.yaml`` (AN-032): the TLP mapping, the outgoing TLP and the CTI rule.

Unknown keys are refused. What a value may mean beyond its shape (a width for an
auditor, ``high`` in a list, a ceiling) is the guardrails' (DET1 to DET5), so the refusal
names a reason code.
"""

from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from vibesoar_contracts.cti import Tlp
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.ids import ConnectorId, Slug
from vibesoar_contracts.inventory import ServiceCriticality
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import SuppressionOutcome, SuppressionWidth
from vibesoar_policy.config.detection.vocabulary import (
    CTI_HIGH_FROM_CONFIDENCE,
    MAX_ROLE_ENTITIES,
    MAX_STANDING_RULES,
)
from vibesoar_policy.config.schema import DocumentModel

PositiveInt = Annotated[int, Field(ge=1, le=1_000_000)]
EntityPrefix = Annotated[str, StringConstraints(pattern=r"^[a-z_]+:[^\s/]{0,250}$")]
"""As KN-013's ``Suppression.entity_prefixes``."""
TitlePrefix = Annotated[str, StringConstraints(min_length=1, max_length=200)]
RuleReason = Annotated[str, StringConstraints(min_length=1, max_length=300)]


class RenewalDocument(DocumentModel):
    window_days: PositiveInt
    max_renewals: Annotated[int, Field(ge=0, le=12)]


class ExpiryDocument(DocumentModel):
    max_days: PositiveInt
    renewal: RenewalDocument


class WidthDocument(DocumentModel):
    width: SuppressionWidth
    max_entities: Annotated[int, Field(ge=1, le=MAX_ROLE_ENTITIES)]
    max_days: PositiveInt


class SocLeadDocument(DocumentModel):
    """A second step by a SOC lead when any of these holds (SG10 adds to it)."""

    width_at_least: SuppressionWidth | None = None
    days_above: PositiveInt | None = None
    service_tiers: list[ServiceCriticality] = Field(default_factory=list, max_length=4)
    preview_above_per_day: PositiveInt | None = None


class ApprovalsDocument(DocumentModel):
    peer: list[Role] = Field(min_length=1, max_length=8)
    soc_lead: SocLeadDocument


class LimitsDocument(DocumentModel):
    max_active: PositiveInt
    max_active_per_source: PositiveInt
    request_lapse_hours: PositiveInt
    volume_review_per_day: PositiveInt


class ReviewDocument(DocumentModel):
    lookback_days: PositiveInt


class OutcomesDocument(DocumentModel):
    suppress: list[SignalSeverity] = Field(default_factory=list, max_length=5)
    downgrade: list[SignalSeverity] = Field(default_factory=list, max_length=5)


class SuppressionsDocument(DocumentModel):
    severities: list[SignalSeverity] = Field(min_length=1, max_length=5)
    outcomes: OutcomesDocument
    expiry: ExpiryDocument
    widths: dict[Role, WidthDocument] = Field(max_length=16)
    """The widest scope each role may request; a missing role cannot create."""
    approvals: ApprovalsDocument
    limits: LimitsDocument
    review: ReviewDocument


class GuardrailsDocument(DocumentModel):
    schema_version: int
    suppressions: SuppressionsDocument


class StandingRuleDocument(DocumentModel):
    """One standing rule, KN-013's keys: every non-empty criterion must match."""

    id: Slug
    reason: RuleReason
    outcome: Literal["suppressed", "false_positive"] = "suppressed"
    sources: list[ConnectorId] = Field(default_factory=list, max_length=50)
    kinds: list[SignalKind] = Field(default_factory=list, max_length=4)
    severities: list[SignalSeverity] = Field(default_factory=list, max_length=5)
    categories: list[Slug] = Field(default_factory=list, max_length=50)
    entity_prefixes: list[EntityPrefix] = Field(default_factory=list, max_length=50)
    title_prefixes: list[TitlePrefix] = Field(default_factory=list, max_length=50)


class StandingDocument(DocumentModel):
    schema_version: int
    rules: list[StandingRuleDocument] = Field(default_factory=list, max_length=MAX_STANDING_RULES)


class CtiTlpDocument(DocumentModel):
    mapping: dict[Tlp, Classification] = Field(default_factory=dict, max_length=5)
    """TLP to KNOTS classification, only raising (DET5); empty: the floors in code."""
    outgoing: Tlp = Tlp.AMBER
    """The TLP of what KNOTS publishes (a sighting, AN-034)."""


class CtiRuleDocument(DocumentModel):
    enabled: bool = False
    high_from_confidence: Annotated[int, Field(ge=0, le=100)] = CTI_HIGH_FROM_CONFIDENCE


class CtiDocument(DocumentModel):
    schema_version: int
    tlp: CtiTlpDocument = Field(default_factory=CtiTlpDocument)
    rule: CtiRuleDocument = Field(default_factory=CtiRuleDocument)


OUTCOMES: tuple[SuppressionOutcome, ...] = tuple(SuppressionOutcome)
