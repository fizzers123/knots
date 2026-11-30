"""Signals and source statistics (KNOTS).

A signal is one item from a source (an alert, an event, a reported mail) before it
becomes or joins a work item. Every incoming item is stored and counted; duplicates and
suppressions are recorded with a disposition, never dropped silently.
"""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Classification, ConnectorState
from vibesoar_contracts.ids import ConnectorId, EntityId, SuppressionId, TicketId, Uuid

MAX_ENTITY_REFS = 100
MAX_BUCKETS = 31 * 24


class SignalKind(StrEnum):
    ALERT = "alert"
    """A detection from a security product."""
    EVENT = "event"
    """A log event worth keeping next to a case, without being an alert itself."""
    REPORTED_MAIL = "reported_mail"
    """A mail an employee sent to the "Report phishing" mailbox."""
    PORTAL_REPORT = "portal_report"
    """A security report raised in the staff portal."""


class SignalSeverity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SignalDisposition(StrEnum):
    NEW = "new"
    """Not yet correlated."""
    CORRELATED = "correlated"
    """Became or joined the work item in ``ticketId``."""
    SUPPRESSED = "suppressed"
    """A duplicate or matched a suppression; counted, not dropped."""
    FALSE_POSITIVE = "false_positive"


class StatsBucket(StrEnum):
    HOUR = "hour"
    """24 hourly buckets ending now."""
    DAY = "day"
    """30 daily buckets ending today."""


class Signal(ContractModel):
    id: Uuid
    source_id: ConnectorId
    external_id: str = Field(
        min_length=1, max_length=200, description="The item's ID in the source product."
    )
    kind: SignalKind
    severity: SignalSeverity
    title: str = Field(min_length=1, max_length=300)
    observed_at: AwareDatetime = Field(description="When the source saw it.")
    received_at: AwareDatetime = Field(description="When KNOTS stored it.")
    entity_refs: list[EntityId] = Field(default_factory=list, max_length=MAX_ENTITY_REFS)
    ticket_id: TicketId | None = None
    disposition: SignalDisposition
    classification: Classification = Field(
        default=Classification.INTERNAL,
        description="Read access follows the linked ticket, capped by this classification.",
    )
    testing: bool = Field(
        default=False,
        description="A canary or scenario signal (LIVE L9): set by the intake only when every "
        "entity it names is in the canary namespace. Never counted in business figures and "
        "only ever correlated with work items tagged ``testing``.",
    )
    suppression_id: SuppressionId | None = Field(
        default=None,
        description="The SOC suppression that matched it (FT-030, ADR 0025 S4): a "
        "``suppressed`` signal it hid, or a ``correlated`` one it lowered or that joined an "
        "open case. Absent for the standing rules, duplicates and everything else.",
    )

    @model_validator(mode="after")
    def _disposition_matches_ticket(self) -> "Signal":
        if self.disposition is SignalDisposition.CORRELATED and self.ticket_id is None:
            msg = "a correlated signal names its ticket"
            raise ValueError(msg)
        if self.disposition is SignalDisposition.NEW and self.ticket_id is not None:
            msg = "a new signal is not linked to a ticket yet"
            raise ValueError(msg)
        if self.suppression_id is not None and self.disposition not in (
            SignalDisposition.SUPPRESSED,
            SignalDisposition.CORRELATED,
        ):
            msg = "a signal names a suppression only when it was suppressed or correlated"
            raise ValueError(msg)
        return self


class SignalQuery(ContractModel):
    source_id: list[ConnectorId] = Field(default_factory=list, max_length=20)
    kind: list[SignalKind] = Field(default_factory=list, max_length=10)
    severity: list[SignalSeverity] = Field(default_factory=list, max_length=10)
    disposition: list[SignalDisposition] = Field(default_factory=list, max_length=10)
    ticket_id: TicketId | None = None
    suppression_id: SuppressionId | None = Field(
        default=None, description="Only the signals this suppression matched (ADR 0025 S4)."
    )
    received_from: AwareDatetime | None = None
    received_to: AwareDatetime | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)

    @model_validator(mode="after")
    def _range(self) -> "SignalQuery":
        if (
            self.received_from is not None
            and self.received_to is not None
            and self.received_from > self.received_to
        ):
            msg = "received_from is after received_to"
            raise ValueError(msg)
        return self


class SourceStatsQuery(ContractModel):
    bucket: StatsBucket = StatsBucket.HOUR
    source_id: ConnectorId | None = None


class SignalCountBucket(ContractModel):
    """Counts of one source in one hour or day. Counts only, no business data."""

    start: AwareDatetime
    received: int = Field(ge=0)
    correlated: int = Field(ge=0)
    suppressed: int = Field(ge=0)
    false_positive: int = Field(ge=0)
    errors: int = Field(ge=0, description="Items rejected at the boundary (malformed).")
    duplicates: int = Field(
        ge=0,
        description="Items with an external id already stored: counted, never stored twice. "
        "Included in received and suppressed.",
    )


class SourceStats(ContractModel):
    source_id: ConnectorId
    product: str = Field(min_length=1, max_length=100)
    state: ConnectorState
    last_received_at: AwareDatetime | None
    received: int = Field(ge=0)
    correlated: int = Field(ge=0)
    suppressed: int = Field(ge=0)
    false_positive: int = Field(ge=0)
    errors: int = Field(ge=0)
    duplicates: int = Field(
        ge=0, description="Duplicates in the window; included in received and suppressed."
    )
    error_rate: float = Field(ge=0, le=1, description="errors / (received + errors).")
    lag_seconds: int | None = Field(
        default=None, ge=0, description="Median of received_at minus observed_at."
    )
    buckets: list[SignalCountBucket] = Field(default_factory=list, max_length=MAX_BUCKETS)


class SourceStatsReport(ContractModel):
    bucket: StatsBucket
    from_: AwareDatetime = Field(alias="from")
    to: AwareDatetime
    generated_at: AwareDatetime
    sources: list[SourceStats]

    @model_validator(mode="after")
    def _range(self) -> "SourceStatsReport":
        if self.from_ >= self.to:
            msg = "from must be before to"
            raise ValueError(msg)
        return self
