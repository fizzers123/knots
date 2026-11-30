"""Admin → Topology (GP-011): the live star, from the running system.

KNOTS in the centre, one node per configured connector or signal source, the totals that
show the scale and a live strip of the latest connector calls and flow runs. **Counts,
states, ids and catalog entries only**: no titles, names, addresses, work item ids or
record values (NFR-04, NFR-07). Read by ``platform_admin``, ``soc_lead`` and ``auditor``
(``flow.read`` and ``canary.read``).
"""

from enum import StrEnum

from pydantic import AwareDatetime, Field

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.content_tests import CanaryHealthStatus
from vibesoar_contracts.enums import (
    Capability,
    ConnectorState,
    EdgeKind,
    EntityKind,
    RiskClass,
    TicketType,
)
from vibesoar_contracts.flows import FlowRunStatus, FlowStage, FlowVersionStatus
from vibesoar_contracts.ids import ActionId, ConnectorId, Slug, Uuid

MAX_NODES = 200
MAX_LIVE_EVENTS = 60


class ConnectorMode(StrEnum):
    """Where the connectors of this installation come from (the connector configuration)."""

    SIMULATED_WORLD = "simulated_world"
    """The demo's mock world over HTTP (``VIBESOAR_DEMO_CONNECTORS=http``)."""
    SIMULATED_IN_PROCESS = "simulated_in_process"
    """The demo's in-process mocks (``VIBESOAR_DEMO_CONNECTORS=mock``)."""
    CONFIGURED = "configured"
    """Connectors wired by the deployment; nothing simulated."""


class TopologyDirection(StrEnum):
    """What KNOTS does through a node: read from it, act on it, or both."""

    READS = "reads"
    ACTS = "acts"
    BOTH = "both"


class TopologyAction(ContractModel):
    """One entry of a connector's action catalog."""

    id: ActionId
    title: str = Field(min_length=1, max_length=200)
    risk_class: RiskClass


class TopologyFlowUse(ContractModel):
    """A flow that reads this node (``flows.source_id``), with its PROD version and canary."""

    flow_id: Slug
    stage: FlowStage
    enabled: bool
    prod_version: int | None = Field(default=None, ge=1)
    prod_status: FlowVersionStatus | None = None
    runs24h: int = Field(alias="runs24h", default=0, ge=0)
    failed_runs24h: int = Field(alias="failedRuns24h", default=0, ge=0)
    canary: CanaryHealthStatus | None = Field(
        default=None, description="None: the flow has no canary."
    )


class TopologyHealth(ContractModel):
    """The API's own health check of a connector (cached for a few seconds) and its
    circuit breaker, as ``GET /connectors`` reports it."""

    state: ConnectorState
    checked_at: AwareDatetime
    message: str | None = Field(default=None, max_length=300)


class TopologyIntake(ContractModel):
    """A signal source as the worker's intake sees it: the last successful poll (the
    intake's cursor, written on every poll) and the health of its signals over the last
    24 hours (the sources dashboard's rule: lag, rejected share, silence). ``state`` is the
    worse of the two."""

    state: ConnectorState
    poll_state: ConnectorState | None = Field(
        default=None, description="None: the intake never polled this source."
    )
    signals_state: ConnectorState
    last_poll_at: AwareDatetime | None = None
    stale_after_seconds: int = Field(ge=1)
    lag_seconds: int | None = Field(
        default=None, ge=0, description="Median lag of the latest hour with signals."
    )
    error_rate: float = Field(default=0, ge=0, le=1, description="Rejected share, 24 h.")


class TopologyNodeStats(ContractModel):
    """What the worker persisted about this node. ``calls24h`` = action runs plus context
    fetches of the last 24 hours (source polls show as ``lastContactAt``)."""

    calls24h: int = Field(alias="calls24h", default=0, ge=0)
    action_runs24h: int = Field(alias="actionRuns24h", default=0, ge=0)
    action_runs_total: int = Field(default=0, ge=0)
    action_failures24h: int = Field(alias="actionFailures24h", default=0, ge=0)
    context_fetches24h: int = Field(alias="contextFetches24h", default=0, ge=0)
    context_errors24h: int = Field(alias="contextErrors24h", default=0, ge=0)
    signals24h: int = Field(alias="signals24h", default=0, ge=0)
    signals7d: int = Field(alias="signals7d", default=0, ge=0)
    signal_errors24h: int = Field(alias="signalErrors24h", default=0, ge=0)
    errors24h: int = Field(
        alias="errors24h",
        default=0,
        ge=0,
        description="Failed action runs, failed context fetches, rejected items.",
    )
    entities: int = Field(default=0, ge=0, description="Entities in the graph from this node.")
    last_contact_at: AwareDatetime | None = None


class TopologyNode(ContractModel):
    """One product KNOTS is connected to: an action or query connector, a signal source,
    or both under the same id."""

    id: ConnectorId
    product: str = Field(min_length=1, max_length=100)
    capability: Capability = Field(description="The group the node is drawn in.")
    capabilities: list[Capability] = Field(min_length=1)
    direction: TopologyDirection
    state: ConnectorState = Field(description="The worse of ``health`` and ``intake``.")
    simulated: bool
    connector: bool = Field(description="Registered with the API's connector registry.")
    source: bool = Field(description="A signal source of the intake.")
    health: TopologyHealth | None = None
    intake: TopologyIntake | None = None
    reads: list[str] = Field(
        default_factory=list,
        max_length=50,
        description="Query kinds, plus ``events`` for a signal source.",
    )
    actions: list[TopologyAction] = Field(default_factory=list, max_length=50)
    flows: list[TopologyFlowUse] = Field(default_factory=list, max_length=50)
    stats: TopologyNodeStats


class EntityKindCount(ContractModel):
    kind: EntityKind
    count: int = Field(ge=0)


class EdgeKindCount(ContractModel):
    kind: EdgeKind
    count: int = Field(ge=0)


class WorkItemTypeCount(ContractModel):
    type: TicketType
    count: int = Field(ge=0)


class AuditChainHead(ContractModel):
    """The newest audit record. ``seq`` is gapless from 1, so it is also the count."""

    records: int = Field(ge=0)
    head_seq: int | None = Field(default=None, ge=1)
    head_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    head_at: AwareDatetime | None = None


class TopologyTotals(ContractModel):
    """The scale, counted in the database. Work items tagged ``testing`` count nowhere."""

    entities: int = Field(ge=0)
    entities_by_kind: list[EntityKindCount] = Field(default_factory=list)
    edges: int = Field(ge=0)
    edges_by_kind: list[EdgeKindCount] = Field(default_factory=list)
    signals24h: int = Field(alias="signals24h", ge=0)
    signals7d: int = Field(alias="signals7d", ge=0)
    work_items: int = Field(ge=0)
    work_items_by_type: list[WorkItemTypeCount] = Field(default_factory=list)
    flow_runs24h: int = Field(alias="flowRuns24h", ge=0)
    flow_runs_total: int = Field(ge=0)
    action_runs24h: int = Field(alias="actionRuns24h", ge=0)
    action_runs_total: int = Field(ge=0)
    automation_runs24h: int = Field(alias="automationRuns24h", ge=0)
    automation_runs_total: int = Field(ge=0)
    canary_runs24h: int = Field(alias="canaryRuns24h", ge=0)
    audit: AuditChainHead
    products: int = Field(ge=0, description="Nodes of the star: the products KNOTS talks to.")
    connectors: int = Field(ge=0, description="One per product: the star's edges.")
    point_to_point: int = Field(
        ge=0, description="products * (products - 1) / 2: the mesh without a core."
    )


class TopologyEventKind(StrEnum):
    FLOW_RUN = "flow_run"
    ACTION_RUN = "action_run"
    CANARY_RUN = "canary_run"
    CONTEXT_FETCH = "context_fetch"
    SOURCE_POLL = "source_poll"


class TopologyEventOutcome(StrEnum):
    OK = "ok"
    RUNNING = "running"
    DEGRADED = "degraded"
    FAILED = "failed"


class TopologyEvent(ContractModel):
    """One entry of the live strip: ids, kinds, times, durations and outcomes only. Never
    a work item id, a target, a parameter or a message."""

    kind: TopologyEventKind
    run_id: Uuid | None = Field(default=None, description="Flow, action or canary runs.")
    connector_id: ConnectorId | None = None
    flow_id: Slug | None = None
    version: int | None = Field(default=None, ge=1)
    operation: str | None = Field(
        default=None,
        max_length=64,
        pattern=r"^[a-z][a-z0-9_.-]{0,63}$",
        description="An action id or a context section kind.",
    )
    flow_status: FlowRunStatus | None = None
    at: AwareDatetime
    duration_ms: int | None = Field(default=None, ge=0)
    outcome: TopologyEventOutcome


class Topology(ContractModel):
    generated_at: AwareDatetime
    connector_mode: ConnectorMode
    nodes: list[TopologyNode] = Field(default_factory=list, max_length=MAX_NODES)
    totals: TopologyTotals
    live: list[TopologyEvent] = Field(default_factory=list, max_length=MAX_LIVE_EVENTS)
