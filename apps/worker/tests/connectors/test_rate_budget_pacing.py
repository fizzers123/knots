"""UEBA's hourly sign-ins inside Graph's sign-in log limit (NB-094).

Microsoft Graph allows five requests per 10 seconds per app and tenant on the sign-in logs
(https://learn.microsoft.com/en-us/graph/throttling-limits), as the shipped
``capabilities/identity/capability.yaml`` declares for ``entra-id``. UEBA asks the sign-ins
of every directory user one after another. Through the process's rate budget (the sealing
port's ``RateBudgets.slot``) the burst is paced: each call waits its turn (one every
2.05 s, with headroom), none is refused, the scoring gets every user's sign-ins and
nothing is degraded. Without the budget the same burst is throttled by the product and
Entra ID's factors degrade.
"""

from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from pydantic import JsonValue

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorDescription,
    ConnectorEvent,
    ConnectorRegistry,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
    RateLimitedError,
)
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.base import MockConnector
from vibesoar_connectors_mock.rate_limits import declared_limits, enforce_declared_limits
from vibesoar_connectors_mock.scenario import run_scenario
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.notebooks import CapabilityManifest
from vibesoar_worker.connectors.budgets import RateBudgets, RateBudgetSkippedError
from vibesoar_worker.ueba import Collector

ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
ENTRA: Final = "entra-id"
NOW: Final = datetime(2026, 10, 27, 8, 1, tzinfo=UTC)
EXTRA_USERS: Final = 7
"""Seven more synced users (fictional): twelve sign-in queries in one burst."""


class Clock:
    def __init__(self) -> None:
        self.at = 0.0
        self.waits: list[float] = []

    def __call__(self) -> float:
        return self.at

    async def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.at += seconds


class PortReads:
    """The product as the sealing port reads it: the slot first (NB-094)."""

    def __init__(self, product: MockConnector, budgets: RateBudgets | None) -> None:
        self._product = product
        self._budgets = budgets
        self.queries = 0

    @property
    def connector_id(self) -> str:
        return self._product.connector_id

    async def _read[T](self, request: str, kind: str | None, read: Callable[[], Awaitable[T]]) -> T:
        if self._budgets is not None:
            try:
                await self._budgets.slot(ENTRA, request, kind)
            except RateBudgetSkippedError:
                raise RateLimitedError(f"{ENTRA}: rate_budget") from None
        return await read()

    async def describe(self) -> ConnectorDescription:
        return await self._product.describe()

    async def health(self) -> HealthReport:
        return await self._product.health()

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        return await self._read(
            "audit_logs_sign_ins", None, lambda: self._product.fetch_events(since)
        )

    async def fetch_inventory(self) -> list[InventoryItem]:
        return await self._read("users", None, self._product.fetch_inventory)

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        self.queries += 1
        return await self._read("query", kind, lambda: self._product.query(kind, params))

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        return await self._product.execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )


async def world(clock: Clock) -> MockSuite:
    suite = build_suite(now=lambda: NOW)
    await run_scenario("sec-inc-48213", suite=suite, start=NOW - timedelta(days=1))
    for number in range(EXTRA_USERS):
        login = f"nb094user{number}"
        suite.active_directory.add_user(login, f"Test User {number}", "Finance ZH", "Analyst")
        suite.entra_id.add_user(login, f"Test User {number}", "Finance ZH", "Analyst")
    limited = enforce_declared_limits(
        [suite.entra_id], role="connector", limits=declared_limits(CAPABILITIES), clock=clock
    )
    assert limited == [ENTRA]
    return suite


def declared_budgets(clock: Clock) -> RateBudgets:
    raw = load_yaml((CAPABILITIES / "identity" / "capability.yaml").read_bytes())
    manifest = CapabilityManifest.model_validate(raw)
    budgets = RateBudgets(clock=clock, sleep=clock.sleep)
    budgets.configure(
        ENTRA, manifest.sources[ENTRA].rate_limits, events_request="audit_logs_sign_ins"
    )
    return budgets


async def collect(budgets: RateBudgets | None, clock: Clock) -> tuple[list[str], bool, int]:
    suite = await world(clock)
    entra = PortReads(suite.entra_id, budgets)
    registry = ConnectorRegistry()
    for connector in (suite.active_directory, entra, suite.defender_endpoint):
        await registry.register(connector)
    observations = await Collector(registry).collect(NOW)
    return observations.degraded, observations.sign_ins is not None, entra.queries


async def test_the_sign_in_burst_is_paced_inside_the_budget_and_nothing_degrades() -> None:
    """The burst is more than the window allows at once: it waits, never past the longest
    wait, for one call every 2.05 s, with headroom."""
    clock = Clock()
    budgets = declared_budgets(clock)
    degraded, scored, queries = await collect(budgets, clock)
    assert queries > 5
    assert degraded == []
    assert scored
    assert clock.waits
    assert max(clock.waits) <= budgets.settings.max_wait_seconds
    assert max(clock.waits) == pytest.approx(2.05)


async def test_without_the_budget_the_burst_is_throttled_and_entra_id_degrades() -> None:
    degraded, scored, queries = await collect(None, Clock())
    assert queries > 5
    assert degraded == [ENTRA]
    assert not scored
