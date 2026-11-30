"""Overlay mode (stub): an external SOAR runs the playbook, KNOTS starts and tracks it.

The external SOAR is reached through an ordinary connector that offers the action
``soar.start_playbook`` (its result carries ``externalRunId``) and the query kind
``playbook_run`` (one item with ``status``). Starting goes through the action engine like
any other action; tracking is a read-only query. ``ExternalSoarStub`` is an in-memory
stand-in until a real XSOAR or similar connector exists.
"""

from collections.abc import Mapping
from datetime import datetime

from pydantic import Field, ValidationError

from vibesoar_connector_sdk import (
    ActionParams,
    ActionSpec,
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    PermanentConnectorError,
    QueryResult,
)
from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import Capability, ConnectorState, RiskClass
from vibesoar_contracts.ids import TicketId
from vibesoar_contracts.playbooks import OverlayStatus

START_PLAYBOOK = "soar.start_playbook"
RUN_QUERY = "playbook_run"
STUB_CONNECTOR_ID = "external-soar"


class StartExternalPlaybookParams(ActionParams):
    external_playbook_id: str = Field(min_length=1, max_length=200)
    ticket_id: TicketId
    inputs: dict[str, JsonValue] = Field(default_factory=dict)


class RunQuery(ContractModel):
    external_run_id: str = Field(min_length=1, max_length=200)


class ExternalRunStatus(ContractModel):
    """What the connector's ``playbook_run`` query answers (validated on the way in)."""

    external_run_id: str = Field(min_length=1, max_length=200)
    status: OverlayStatus


def parse_run_status(result: QueryResult) -> ExternalRunStatus:
    if len(result.items) != 1:
        msg = "external SOAR answered no single run"
        raise PermanentConnectorError(msg)
    try:
        item = result.items[0]
        return ExternalRunStatus.model_validate(
            {k: item[k] for k in ("externalRunId", "status") if k in item}
        )
    except ValidationError:
        msg = "external SOAR answered an invalid run status"
        raise PermanentConnectorError(msg) from None


def start_spec(connector_id: str) -> ActionSpec:
    return ActionSpec(
        id=START_PLAYBOOK,
        connector_id=connector_id,
        capability=Capability.ORCHESTRATION,
        title="Start playbook in the external SOAR",
        risk_class=RiskClass.MEDIUM,
        params_model=StartExternalPlaybookParams,
        supports_dry_run=True,
    )


class ExternalSoarStub:
    """In-memory external SOAR. Tests move runs on with ``set_status``."""

    def __init__(self, connector_id: str = STUB_CONNECTOR_ID) -> None:
        self.connector_id = connector_id
        self.runs: dict[str, OverlayStatus] = {}
        self.started: list[StartExternalPlaybookParams] = []
        self._by_key: dict[str, str] = {}

    def set_status(self, external_run_id: str, status: OverlayStatus) -> None:
        if external_run_id not in self.runs:
            raise KeyError(external_run_id)
        self.runs[external_run_id] = status

    async def describe(self) -> ConnectorDescription:
        return ConnectorDescription(
            id=self.connector_id,
            product="External SOAR (stub)",
            capabilities=[Capability.ORCHESTRATION],
            actions=[start_spec(self.connector_id)],
            query_kinds=[RUN_QUERY],
        )

    async def health(self) -> HealthReport:
        return HealthReport(state=ConnectorState.OK)

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        return []

    async def fetch_inventory(self) -> list[InventoryItem]:
        return []

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        if kind != RUN_QUERY:
            msg = f"HTTP 404 unknown query kind {kind}"
            raise PermanentConnectorError(msg)
        try:
            query = RunQuery.model_validate(dict(params))
        except ValidationError:
            msg = "HTTP 400 invalid query"
            raise PermanentConnectorError(msg) from None
        status = self.runs.get(query.external_run_id)
        if status is None:
            msg = "HTTP 404 unknown run"
            raise PermanentConnectorError(msg)
        return QueryResult(
            kind=kind, items=[{"externalRunId": query.external_run_id, "status": status.value}]
        )

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        if action_id != START_PLAYBOOK or not isinstance(params, StartExternalPlaybookParams):
            msg = f"HTTP 404 unknown action {action_id}"
            raise PermanentConnectorError(msg)
        if dry_run:
            return ExecutionResult(
                dry_run=True, message=f"would start {params.external_playbook_id}"
            )
        run_id = self._by_key.get(idempotency_key)
        if run_id is None:
            run_id = f"ext-{len(self.runs) + 1:04d}"
            self._by_key[idempotency_key] = run_id
            self.runs[run_id] = OverlayStatus.STARTED
            self.started.append(params)
        return ExecutionResult(
            dry_run=False, message=f"started {run_id}", data={"externalRunId": run_id}
        )
