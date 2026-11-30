"""The connector interface. Every integrated product (Defender, FortiGate, ...) implements it."""

from collections.abc import Mapping
from datetime import datetime
from typing import Protocol, runtime_checkable

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.models import (
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
)
from vibesoar_contracts.base import JsonValue


@runtime_checkable
class Connector(Protocol):
    """Async interface of a connector. See the package README for the full contract.

    Implementations get their credentials from a ``SecretsProvider`` (never from code or
    the database) and raise ``ConnectorError`` subclasses on failure. They are always
    called through a ``ConnectorRunner``, which adds timeouts, the circuit breaker,
    output validation and redaction.
    """

    async def describe(self) -> ConnectorDescription:
        """Static facts: id, product, capabilities, the actions offered and query kinds."""
        ...

    async def health(self) -> HealthReport:
        """A cheap liveness check against the product."""
        ...

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        """Alerts and events that occurred at or after ``since`` (time zone aware)."""
        ...

    async def fetch_inventory(self) -> list[InventoryItem]:
        """Entities the product knows (devices, users, rules, ...)."""
        ...

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        """A read-only lookup, for example ``device_timeline`` with ``{"deviceId": ...}``."""
        ...

    async def execute(
        self,
        action_id: str,
        params: ActionParams,
        *,
        dry_run: bool,
        idempotency_key: str,
    ) -> ExecutionResult:
        """Run one action from the connector's catalog.

        ``params`` is an instance of the action's ``params_model``, already validated.
        With ``dry_run`` the connector changes nothing and describes what it would do.
        The connector passes ``idempotency_key`` on to the product where possible, so a
        repeated call after a crash does not act twice.
        """
        ...
