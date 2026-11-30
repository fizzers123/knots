"""The compiled value of a ``detection`` version: the guardrails and the standing rules.

``CompiledDetection.to_json()`` is what ``config_versions.compiled`` stores and
``compiled_sha256`` hashes, and the form the golden snapshot
(``packages/policy/tests/golden/detection-2026-11.json``) compares byte for byte. Its
``standing`` part has exactly the JSON form of KN-013's ``SuppressionTable`` (``rules``,
camelCase, every list written out), so the golden file is also the record that the move
of ``suppressions.yaml`` into this domain changed no rule (ADR 0025 S7).

The value is immutable: models are frozen and every list is a tuple.
"""

import hashlib
import json
from collections.abc import Mapping
from typing import Literal

from pydantic import Field

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.cti import Tlp
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.ids import ConnectorId, Slug
from vibesoar_contracts.inventory import ServiceCriticality
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import WIDTH_ORDER, SuppressionOutcome, SuppressionWidth
from vibesoar_policy.config.detection.vocabulary import CTI_HIGH_FROM_CONFIDENCE, SCHEMA_VERSION


class RoleWidth(ContractModel):
    width: SuppressionWidth
    max_entities: int = Field(ge=1)
    max_days: int = Field(ge=1)

    def allows(self, width: SuppressionWidth) -> bool:
        return WIDTH_ORDER.index(width) <= WIDTH_ORDER.index(self.width)


class SocLeadStep(ContractModel):
    width_at_least: SuppressionWidth | None
    days_above: int | None
    service_tiers: tuple[ServiceCriticality, ...]
    preview_above_per_day: int | None


class SuppressionGuardrails(ContractModel):
    """``guardrails.yaml`` as one value (ADR 0025 S3, content part)."""

    severities: tuple[SignalSeverity, ...]
    outcomes: dict[SuppressionOutcome, tuple[SignalSeverity, ...]]
    max_days: int
    renewal_window_days: int
    max_renewals: int
    widths: dict[Role, RoleWidth]
    peer_roles: tuple[Role, ...]
    soc_lead: SocLeadStep
    max_active: int
    max_active_per_source: int
    request_lapse_hours: int
    volume_review_per_day: int
    lookback_days: int

    def width_for(self, role: Role) -> RoleWidth | None:
        return self.widths.get(role)

    def allows_severity(self, outcome: SuppressionOutcome, severity: SignalSeverity) -> bool:
        return severity in self.severities and severity in self.outcomes.get(outcome, ())


class StandingRule(ContractModel):
    """One standing rule, with KN-013's fields and defaults (``Suppression``)."""

    id: Slug
    reason: str
    outcome: Literal["suppressed", "false_positive"] = "suppressed"
    sources: tuple[ConnectorId, ...] = ()
    kinds: tuple[SignalKind, ...] = ()
    severities: tuple[SignalSeverity, ...] = ()
    categories: tuple[Slug, ...] = ()
    entity_prefixes: tuple[str, ...] = ()
    title_prefixes: tuple[str, ...] = ()


class StandingTable(ContractModel):
    """KN-013's table: the first matching rule wins."""

    rules: tuple[StandingRule, ...] = ()


class CtiSettings(ContractModel):
    """``cti.yaml`` as one value (AN-032, ADR 0030 CT3 and CT4)."""

    tlp_mapping: dict[Tlp, Classification] = Field(default_factory=dict)
    outgoing_tlp: Tlp = Tlp.AMBER
    rule_enabled: bool = False
    high_from_confidence: int = Field(default=CTI_HIGH_FROM_CONFIDENCE, ge=0, le=100)


NO_CTI: CtiSettings = CtiSettings()
"""A version without ``cti.yaml`` (version 1): the rule off, the floors in code, AMBER out."""


class CompiledDetection(ContractModel):
    schema_version: Literal[1] = SCHEMA_VERSION
    guardrails: SuppressionGuardrails
    standing: StandingTable
    cti: CtiSettings | None = Field(default=None, exclude_if=lambda value: value is None)
    """``cti.yaml``; ``None`` without one, and then not in the canonical form, so version 1
    keeps its hash and its golden snapshot."""

    @property
    def cti_settings(self) -> CtiSettings:
        """What applies: the document's, or :data:`NO_CTI`."""
        return self.cti if self.cti is not None else NO_CTI

    def __repr__(self) -> str:
        """A count only: the rules' reasons never reach a log line."""
        return f"CompiledDetection(standing={len(self.standing.rules)})"

    __str__ = __repr__

    def to_json(self) -> str:
        """Canonical: keys sorted, two-space indent, ASCII only, one trailing newline."""
        return canonical(json.loads(self.model_dump_json()))

    def standing_json(self) -> str:
        """The standing table alone, in KN-013's ``SuppressionTable`` JSON form."""
        return canonical(json.loads(self.standing.model_dump_json()))

    def sha256(self) -> str:
        return hashlib.sha256(self.to_json().encode()).hexdigest()


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def frozen_outcomes(
    values: Mapping[SuppressionOutcome, list[SignalSeverity]],
) -> dict[SuppressionOutcome, tuple[SignalSeverity, ...]]:
    return {outcome: tuple(values.get(outcome, [])) for outcome in SuppressionOutcome}
