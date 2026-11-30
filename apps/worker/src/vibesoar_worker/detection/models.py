"""The normalised alert and the outcome of ingesting one.

``packages/contracts`` has no alert model yet, so ``Alert`` lives here with the same base
(camelCase JSON, unknown fields rejected, immutable). It is meant to move into the
contracts unchanged.
"""

from enum import StrEnum
from typing import Annotated

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.decisions import DecisionRef, FallbackReason
from vibesoar_contracts.enums import Capability, Priority
from vibesoar_contracts.ids import ConnectorId, EntityId, ProviderId, Slug, TicketId, Uuid

BUILTIN = "builtin"
"""Provider id of the built-in Sigma-style rule runner (``StepProvider.provider``)."""

Technique = Annotated[str, StringConstraints(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]
"""A MITRE ATT&CK technique, for example ``T1555.003``."""


class AlertSeverity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[AlertSeverity, int] = {s: i for i, s in enumerate(AlertSeverity)}

PRIORITY_FOR_SEVERITY: dict[AlertSeverity, Priority] = {
    AlertSeverity.INFORMATIONAL: Priority.LOW,
    AlertSeverity.LOW: Priority.LOW,
    AlertSeverity.MEDIUM: Priority.MEDIUM,
    AlertSeverity.HIGH: Priority.HIGH,
    AlertSeverity.CRITICAL: Priority.CRITICAL,
}


class Alert(ContractModel):
    """One alert from a detection provider, whatever product raised it."""

    provider: ProviderId = Field(description="Connector id, or ``builtin`` for the rule runner.")
    external_id: str = Field(
        min_length=1, max_length=200, pattern=r"^[^\s]+$", description="Unique per provider."
    )
    via: ConnectorId = Field(description="The connector the alert or its event came from.")
    capability: Capability = Capability.DETECTION
    title: str = Field(min_length=1, max_length=300)
    severity: AlertSeverity
    occurred_at: AwareDatetime
    entity_ids: list[EntityId] = Field(default_factory=list, max_length=100)
    primary_entity_id: EntityId | None = None
    category: Slug | None = None
    techniques: list[Technique] = Field(default_factory=list, max_length=50)
    rule_id: Slug | None = None
    decision_id: Uuid | None = Field(
        default=None, description="KNOTS Simple Detection: the decision that raised it."
    )
    decided_by: DecisionRef | None = Field(
        default=None, description="The flow version that decided (else the KNOTS default)."
    )
    fallback_reason: FallbackReason | None = Field(
        default=None, description="Why the KNOTS default decided instead of a flow."
    )

    @model_validator(mode="after")
    def _primary_is_listed(self) -> "Alert":
        if self.primary_entity_id is not None and self.primary_entity_id not in self.entity_ids:
            msg = "primary_entity_id must be one of entity_ids"
            raise ValueError(msg)
        return self

    @property
    def key(self) -> str:
        """Deduplication key: the same provider never reports the same id twice."""
        return f"{self.provider}:{self.external_id}"

    @property
    def priority(self) -> Priority:
        return PRIORITY_FOR_SEVERITY[self.severity]


class IngestAction(StrEnum):
    CREATED = "created"
    ATTACHED = "attached"
    DUPLICATE = "duplicate"
    SUPPRESSED = "suppressed"
    """A SOC suppression hid the alert (FT-030): stored as a ``suppressed`` signal, no ticket."""


class IngestOutcome(ContractModel):
    alert_key: str
    action: IngestAction
    ticket_id: TicketId | None = Field(
        default=None, description="None only when a SOC suppression hid the alert."
    )
    group_id: str | None = Field(default=None, description="Set when a ticket was created.")
    correlated_on: list[EntityId] = Field(default_factory=list)
    suppression_id: str | None = Field(
        default=None, description="The SOC suppression that matched (hid, lowered or joined)."
    )


class PollReport(ContractModel):
    provider: ProviderId
    outcomes: list[IngestOutcome] = Field(default_factory=list)
    rejected: int = Field(default=0, ge=0, description="Alerts that failed validation.")
    degraded: list[ConnectorId] = Field(
        default_factory=list, description="Connectors that could not be read this round."
    )

    def count(self, action: IngestAction) -> int:
        return sum(1 for outcome in self.outcomes if outcome.action is action)
