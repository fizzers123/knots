"""Data a connector returns. Everything is re-validated when it crosses the connector boundary."""

from pydantic import AwareDatetime, ConfigDict, Field

from vibesoar_connector_sdk.catalog import ActionSpec
from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import Capability, ConnectorState, EntityKind
from vibesoar_contracts.ids import ConnectorId, EntityId


class SdkModel(ContractModel):
    """Like ``ContractModel``, but instances are validated again whenever they are passed on.

    A connector that hands back a model it mutated or built with ``model_construct`` is
    still checked by the runner.
    """

    model_config = ConfigDict(revalidate_instances="always")


class ConnectorDescription(SdkModel):
    """What ``Connector.describe()`` returns."""

    id: ConnectorId
    product: str = Field(min_length=1, max_length=100)
    capabilities: list[Capability] = Field(min_length=1)
    actions: list[ActionSpec] = Field(default_factory=list)
    query_kinds: list[str] = Field(default_factory=list)


class HealthReport(SdkModel):
    """What ``Connector.health()`` returns. ``circuit_open`` is set by the SDK only."""

    state: ConnectorState
    message: str | None = Field(default=None, max_length=500)


class ConnectorEvent(SdkModel):
    """One alert or event from ``fetch_events(since)``, normalised by detection (VS-020)."""

    id: str = Field(min_length=1, max_length=256, description="Unique per connector.")
    kind: str = Field(min_length=1, max_length=100)
    occurred_at: AwareDatetime
    entity_ids: list[EntityId] = Field(default_factory=list)
    payload: dict[str, JsonValue] = Field(default_factory=dict)


class InventoryItem(SdkModel):
    """One entity from ``fetch_inventory()``, resolved into the entity graph (VS-015)."""

    entity_id: EntityId
    kind: EntityKind
    display_name: str = Field(min_length=1, max_length=300)
    attributes: dict[str, JsonValue] = Field(default_factory=dict)


class QueryResult(SdkModel):
    """What ``query(kind, params)`` returns."""

    kind: str = Field(min_length=1, max_length=100)
    items: list[dict[str, JsonValue]] = Field(default_factory=list)
    truncated: bool = False


class ExecutionResult(SdkModel):
    """What ``execute(...)`` returns on success. Failures are raised as ``ConnectorError``."""

    dry_run: bool
    targets: list[EntityId] = Field(default_factory=list)
    message: str | None = Field(default=None, max_length=1000)
    data: dict[str, JsonValue] = Field(default_factory=dict)
