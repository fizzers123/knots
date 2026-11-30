"""Queues, search and connector status."""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import (
    Capability,
    ConnectorState,
    QueueKind,
    SearchResultKind,
    Topic,
)
from vibesoar_contracts.ids import ConnectorId, GroupId, Slug
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked


class QueueSlaCounts(ContractModel):
    """How many tickets of a queue's default list are at risk or breached (``SlaStatus``).
    Counts only tickets whose SLA the caller sees."""

    at_risk: int = Field(default=0, ge=0)
    breached: int = Field(default=0, ge=0)


class Queue(ContractModel):
    id: Slug
    name: str = Field(min_length=1, max_length=200)
    kind: QueueKind
    capability: Capability | None = None
    group_id: GroupId | None = None
    topic: Topic | None = Field(
        default=None,
        description=(
            "The team's topic (``AssignmentGroup.topic``, ADR 0020 U4): set on every team "
            "queue (kind ``group``), ``null`` on personal queues."
        ),
    )
    count: int = Field(ge=0)
    sla_counts: QueueSlaCounts = Field(default_factory=QueueSlaCounts)

    @model_validator(mode="after")
    def _within_count(self) -> "Queue":
        if self.sla_counts.at_risk + self.sla_counts.breached > self.count:
            msg = "slaCounts exceed count"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _topic_on_team_queues(self) -> "Queue":
        if (self.kind is QueueKind.GROUP) != (self.topic is not None):
            msg = "topic is set on team queues and only there"
            raise ValueError(msg)
        return self


class SearchQuery(ContractModel):
    q: str = Field(min_length=2, max_length=200)
    limit: int = Field(default=20, ge=1, le=100)
    include_testing: bool = Field(
        default=False, description="Also find work items tagged ``testing`` (LIVE L12)."
    )


class SearchResultMaskedField(StrEnum):
    """What a ticket hit masks without need to know (NFR-07, AN-083): its title, as the
    ticket's ``maskedFields`` names it. The subtitle (type and state) is never masked, and
    an entity hit masks nothing (:mod:`vibesoar_contracts.masked`)."""

    TITLE = "title"


class SearchResult(ContractModel):
    kind: SearchResultKind
    id: str = Field(min_length=1, max_length=256)
    title: str = Field(max_length=300)
    subtitle: str | None = Field(default=None, max_length=300)
    masked_fields: list[SearchResultMaskedField] = Field(
        default_factory=list,
        max_length=len(SearchResultMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> "SearchResult":
        unique_masked(self.masked_fields)
        if self.masked_fields and self.kind is not SearchResultKind.TICKET:
            msg = "only a ticket hit has masked fields"
            raise ValueError(msg)
        return self


class ConnectorStatus(ContractModel):
    id: ConnectorId
    product: str = Field(min_length=1, max_length=100)
    capabilities: list[Capability]
    state: ConnectorState
    checked_at: AwareDatetime
    message: str | None = Field(default=None, max_length=500)
