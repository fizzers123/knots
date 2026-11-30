"""Action catalog and action runs."""

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import (
    ActionRunStatus,
    Capability,
    ConnectorImplementation,
    EntityKind,
    RiskClass,
)
from vibesoar_contracts.ids import (
    ActionId,
    ConnectorId,
    EntityId,
    TicketId,
    UserId,
    Uuid,
    entity_kind_of,
)


class ActionDefinition(ContractModel):
    id: ActionId
    capability: Capability
    title: str = Field(min_length=1, max_length=200)
    risk_class: RiskClass
    params_schema: dict[str, JsonValue] = Field(description="JSON Schema of the parameters.")
    supports_dry_run: bool
    blast_radius_limit: int | None = Field(
        default=None, ge=1, description="Max targets per run without extra approval (NFR-16)."
    )
    connector_id: ConnectorId | None = None


class ActionRunCreate(ContractModel):
    action_id: ActionId
    params: dict[str, JsonValue] = Field(default_factory=dict)
    dry_run: bool = False
    idempotency_key: str = Field(min_length=8, max_length=128)


class ActionTarget(ContractModel):
    """A run target with a human label, resolved on the server within what the caller
    may see of the entity graph. Labels are absent when the entity is unknown or hidden."""

    entity_id: EntityId
    kind: EntityKind
    label: str | None = Field(
        default=None, max_length=300, description="The entity's display name."
    )
    owner_name: str | None = Field(
        default=None,
        max_length=200,
        description="For a mail, the mailbox owner (recipient); for a device, the person "
        "who owns it.",
    )

    @model_validator(mode="after")
    def _kind(self) -> "ActionTarget":
        if entity_kind_of(self.entity_id) != self.kind:
            msg = f"kind {self.kind} does not match {self.entity_id}"
            raise ValueError(msg)
        return self


class ActionRun(ContractModel):
    id: Uuid
    action_id: ActionId
    ticket_id: TicketId
    params: dict[str, JsonValue]
    dry_run: bool = False
    targets: list[EntityId] = Field(default_factory=list)
    target_details: list[ActionTarget] = Field(
        default_factory=list,
        description="``targets`` in the same order with human labels (dry-run preview).",
    )
    status: ActionRunStatus
    requested_by: UserId
    approved_by: UserId | None = None
    idempotency_key: str = Field(min_length=8, max_length=128)
    result: dict[str, JsonValue] | None = None
    created_at: AwareDatetime
    finished_at: AwareDatetime | None = None
    planned_connector_version: int | None = Field(
        default=None,
        ge=1,
        description="The connector definition version the run was requested and approved "
        "under (ADR 0018, CG16); absent for a code connector.",
    )
    connector_version: int | None = Field(
        default=None,
        ge=1,
        description="The connector definition version that executed the run; absent for a "
        "code connector and before execution.",
    )
    implementation: ConnectorImplementation | None = Field(
        default=None,
        description="How the executing version implements the action; absent: code.",
    )
    planned_connector_chain: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        description="The connector_versions chain of plannedConnectorVersion (NB-050b): the "
        "connector id for a connector definition, <capability>--act-<source>-<action> for "
        "an Act notebook; absent for a code connector and for runs before NB-050b.",
    )
    connector_chain: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        description="The connector_versions chain of connectorVersion (NB-050b); absent for a "
        "code connector, before execution and for runs before NB-050b.",
    )

    @model_validator(mode="after")
    def _details_match(self) -> "ActionRun":
        if self.target_details and [t.entity_id for t in self.target_details] != self.targets:
            msg = "targetDetails must list the targets in order"
            raise ValueError(msg)
        if self.connector_version is not None and self.implementation is None:
            msg = "a run executed by a connector definition names its implementation"
            raise ValueError(msg)
        if self.planned_connector_chain is not None and self.planned_connector_version is None:
            msg = "a planned chain names its planned version"
            raise ValueError(msg)
        if self.connector_chain is not None and self.connector_version is None:
            msg = "an executing chain names its executing version"
            raise ValueError(msg)
        return self
