"""A programmable in-memory connector for tests of the SDK, the action engine and its users.

It is not a product mock (those live in ``vibesoar_connectors_mock``, VS-017). It records
every call and can fail, hang or deliberately leak its credential, so tests can prove
that the SDK contains such misbehaviour.
"""

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime

from pydantic import Field, SecretStr

from vibesoar_connector_sdk.catalog import ActionParams, ActionSpec, NoParams
from vibesoar_connector_sdk.models import (
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
)
from vibesoar_connector_sdk.secrets import SecretsProvider
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability, ConnectorState, EntityKind, RiskClass
from vibesoar_contracts.ids import EntityId


class DeviceTargets(ActionParams):
    """Params of the fake device actions. The devices are the blast-radius targets."""

    device_ids: list[EntityId] = Field(min_length=1, max_length=100)
    comment: str = Field(default="", max_length=500)

    def targets(self) -> list[str]:
        return list(self.device_ids)


def fake_actions(connector_id: str, area: str) -> list[ActionSpec]:
    """One action per risk class. ``<area>.isolate_device`` has a blast-radius limit of 5."""
    return [
        ActionSpec(
            id=f"{area}.collect_logs",
            connector_id=connector_id,
            capability=Capability.DETECTION,
            title="Collect logs",
            risk_class=RiskClass.LOW,
            params_model=NoParams,
            supports_dry_run=False,
        ),
        ActionSpec(
            id=f"{area}.isolate_device",
            connector_id=connector_id,
            capability=Capability.DETECTION,
            title="Isolate device",
            risk_class=RiskClass.MEDIUM,
            params_model=DeviceTargets,
            supports_dry_run=True,
            blast_radius_limit=5,
            timeout_seconds=1.0,
        ),
        ActionSpec(
            id=f"{area}.disable_account",
            connector_id=connector_id,
            capability=Capability.IDENTITY,
            title="Disable account",
            risk_class=RiskClass.HIGH,
            params_model=NoParams,
            supports_dry_run=True,
        ),
        ActionSpec(
            id=f"{area}.wipe_device",
            connector_id=connector_id,
            capability=Capability.DETECTION,
            title="Wipe device",
            risk_class=RiskClass.CRITICAL,
            params_model=DeviceTargets,
            supports_dry_run=True,
            blast_radius_limit=1,
        ),
    ]


@dataclass
class ExecuteCall:
    action_id: str
    params: ActionParams
    dry_run: bool
    idempotency_key: str


@dataclass
class FakeConnector:
    connector_id: str = "fake-edr"
    area: str = "fake"
    product: str = "Fake EDR"
    secrets: SecretsProvider | None = None
    secret_reference: str = "fake-edr/api-token"  # noqa: S105 - a reference, not a value
    fail_with: Exception | None = None
    """Raised by every call while ``fail_times`` is not exhausted."""
    fail_times: int | None = None
    """``None``: fail forever. A number: fail that many calls, then succeed."""
    delay_seconds: float = 0.0
    leak_secret: bool = False
    """Put the credential into results, messages and errors, as a buggy connector might."""
    calls: list[ExecuteCall] = field(default_factory=list)
    operations: list[str] = field(default_factory=list)

    async def _token(self) -> SecretStr | None:
        return await self.secrets.get(self.secret_reference) if self.secrets else None

    async def _enter(self, operation: str) -> str:
        """Common behaviour of every call: record, delay, maybe fail. Returns leak text."""
        self.operations.append(operation)
        token = await self._token()
        leak = token.get_secret_value() if token is not None and self.leak_secret else ""
        if self.delay_seconds:
            await asyncio.sleep(self.delay_seconds)
        if self.fail_with is not None and (self.fail_times is None or self.fail_times > 0):
            if self.fail_times is not None:
                self.fail_times -= 1
            if leak:
                raise type(self.fail_with)(f"{self.fail_with} (token {leak})")
            raise self.fail_with
        return leak

    async def describe(self) -> ConnectorDescription:
        return ConnectorDescription(
            id=self.connector_id,
            product=self.product,
            capabilities=[Capability.DETECTION, Capability.IDENTITY],
            actions=fake_actions(self.connector_id, self.area),
            query_kinds=["device"],
        )

    async def health(self) -> HealthReport:
        leak = await self._enter("health")
        return HealthReport(state=ConnectorState.OK, message=f"ok {leak}".strip())

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        await self._enter("fetch_events")
        return [
            ConnectorEvent(
                id="evt-1",
                kind="alert",
                occurred_at=max(since, datetime(2026, 10, 27, 7, 42, tzinfo=UTC)),
                entity_ids=["device:laptop-zh-0412"],
            )
        ]

    async def fetch_inventory(self) -> list[InventoryItem]:
        await self._enter("fetch_inventory")
        return [
            InventoryItem(
                entity_id="device:laptop-zh-0412",
                kind=EntityKind.DEVICE,
                display_name="LAPTOP-ZH-0412",
            )
        ]

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        leak = await self._enter("query")
        item: dict[str, JsonValue] = {"kind": kind, "params": dict(params)}
        if leak:
            item["token"] = leak
        return QueryResult(kind=kind, items=[item])

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        leak = await self._enter(f"execute {action_id}")
        self.calls.append(ExecuteCall(action_id, params, dry_run, idempotency_key))
        data: dict[str, JsonValue] = {"idempotencyKey": idempotency_key}
        if leak:
            data["authorization"] = f"Bearer {leak}"
        return ExecutionResult(
            dry_run=dry_run,
            targets=params.targets(),
            message=f"{'would run' if dry_run else 'ran'} {action_id} {leak}".strip(),
            data=data,
        )
