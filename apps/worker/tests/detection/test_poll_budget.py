"""Detection's poll inside Defender for Endpoint's published limit (NB-094).

Microsoft limits List alerts to 100 calls a minute and 1,500 an hour
(https://learn.microsoft.com/en-us/defender-endpoint/api/get-alerts), as the shipped
``capabilities/detection/capability.yaml`` declares. One simulated hour of the demo world:
detection's poll on its 2 s cron, and the other callers of the same request (a read shadow
on every 4th PROD read while a candidate is in TEST, the Silver schedule, two canaries,
enrichment lookups, UEBA). The mock product enforces the declared limits as a real tenant
does (``429`` with ``Retry-After``).

Every read goes through the process's rate budgets the way the sealing port sends it
(:class:`PortReads`: ``RateBudgets.slot`` first, the product's 429 closes the budget); the
port itself, in real kernels, is proven in ``tests/connectors/test_notebook_rate_budget.py``.
Without the budget (main before NB-094) the same callers send more than 1,500 requests in
the hour and the product throttles them; with it they stay inside, no 429 is answered, and
every alert raised in the hour is read by the poll (each poll reads its lookback window).
"""

import contextlib
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from pydantic import JsonValue
from sqlalchemy.ext.asyncio import async_sessionmaker

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorDescription,
    ConnectorError,
    ConnectorEvent,
    ConnectorRegistry,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
    RateLimitedError,
)
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_connectors_mock import build_suite, demo
from vibesoar_connectors_mock.base import MockConnector
from vibesoar_connectors_mock.rate_limits import declared_limits, enforce_declared_limits
from vibesoar_contracts.notebooks import CapabilityManifest
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.connectors.budgets import RateBudgets, RateBudgetSkippedError
from vibesoar_worker.detection import DetectionService, DetectionSettings

ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
MDE: Final = "defender-endpoint"
START: Final = datetime(2026, 11, 11, 8, 0, tzinfo=UTC)
HOUR: Final = 3600
CRON: Final = 2
ALERT_EVERY: Final = 300
"""An alert every five minutes: twelve in the hour."""


class Clock:
    """Monotonic seconds, and the wall clock they stand for."""

    def __init__(self) -> None:
        self.at = 0.0

    def __call__(self) -> float:
        return self.at

    def wall(self) -> datetime:
        return START + timedelta(seconds=self.at)

    async def sleep(self, seconds: float) -> None:
        self.at += seconds


class PortReads:
    """The product as the sealing port reads it: each read takes its slot in the
    process's budgets first, and the product's 429 closes the budget for its
    ``Retry-After``. ``budgets=None``: main before NB-094, every read is sent."""

    def __init__(self, product: MockConnector, budgets: RateBudgets | None) -> None:
        self._product = product
        self._budgets = budgets
        self.sent = 0
        self.throttled = 0

    @property
    def connector_id(self) -> str:
        return self._product.connector_id

    async def _read[T](self, request: str, kind: str | None, read: Callable[[], Awaitable[T]]) -> T:
        slot = None
        if self._budgets is not None:
            try:
                slot = await self._budgets.slot(MDE, request, kind)
            except RateBudgetSkippedError:
                raise RateLimitedError(f"{MDE}: rate_budget") from None
        self.sent += 1
        try:
            return await read()
        except RateLimitedError as error:
            self.throttled += 1
            if slot is not None:
                slot.throttled(error.retry_after_seconds)
            raise

    async def describe(self) -> ConnectorDescription:
        return await self._product.describe()

    async def health(self) -> HealthReport:
        return await self._product.health()

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        return await self._read("alerts", None, lambda: self._product.fetch_events(since))

    async def fetch_inventory(self) -> list[InventoryItem]:
        return await self._read("machines", None, self._product.fetch_inventory)

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        return await self._read("query", kind, lambda: self._product.query(kind, params))

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        return await self._product.execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )


def declared_budgets(clock: Clock) -> RateBudgets:
    """The process's budgets as the shipped manifest declares them (the loaded notebook's
    manifest, ``NotebookRuntime._declare``)."""
    raw = load_yaml((CAPABILITIES / "detection" / "capability.yaml").read_bytes())
    manifest = CapabilityManifest.model_validate(raw)
    budgets = RateBudgets(clock=clock, sleep=clock.sleep)
    budgets.configure(MDE, manifest.sources[MDE].rate_limits, events_request="alerts")
    return budgets


async def simulated_hour(*, declared: bool) -> tuple[PortReads, set[str], set[str], int]:
    """One hour of the demo's callers of List alerts: the product as read, the alerts
    raised, the alerts the poll read, and the source degradations the poll reported."""
    clock = Clock()
    budgets = declared_budgets(clock) if declared else None
    suite = build_suite(now=clock.wall)
    mde = suite.defender_endpoint
    limited = enforce_declared_limits(
        [mde], role="connector", limits=declared_limits(CAPABILITIES), clock=clock
    )
    assert limited == [MDE]
    product = PortReads(mde, budgets)
    registry = ConnectorRegistry()
    await registry.register(product)
    sessions_never_opened_by_a_read = async_sessionmaker()
    detection = DetectionService(
        sessions_never_opened_by_a_read,
        registry,
        settings=DetectionSettings(),
        now=clock.wall,
        bronze=BronzeSettings(enabled=False),
        budgets=budgets if budgets is not None else RateBudgets(clock=clock),
    )
    runner = registry.runner(MDE)
    raised: set[str] = set()
    seen: set[str] = set()
    degraded = 0
    reads = 0

    async def other(call: Callable[[], Awaitable[object]]) -> None:
        """Another caller of the product; a refused read degrades only that caller's read."""
        with contextlib.suppress(ConnectorError):
            await call()

    def window(minutes: int) -> datetime:
        return clock.wall() - timedelta(minutes=minutes)

    for tick in range(0, HOUR, CRON):
        clock.at = max(clock.at, float(tick))
        silver_schedule_and_two_canaries = tick % 900 == 7 * CRON
        enrichment_reads_a_devices_alerts_for_a_ticket = tick % 120 == 3 * CRON
        uebas_hourly_read = tick == 17 * 60
        if tick % ALERT_EVERY == CRON:
            alert_id = f"da-nb094-{tick}"
            mde.raise_alert(
                f"evt-{alert_id}",
                demo.LAPTOP,
                clock.wall(),
                [],
                {
                    "id": alert_id,
                    "title": "Suspicious PowerShell command line",
                    "severity": "Medium",
                    "category": "Execution",
                },
            )
            raised.add(f"{MDE}:{alert_id}")
        before = product.sent
        collected = await detection.read(MDE, clock.wall() - detection.settings.lookback)
        degraded += len(collected.degraded)
        if product.sent > before and not collected.degraded:
            reads += 1
            seen.update(a.key for a in collected.alerts)
            read_shadow_of_a_test_candidate = reads % 4 == 0
            if read_shadow_of_a_test_candidate:
                await other(lambda: runner.fetch_events(window(120)))
        if silver_schedule_and_two_canaries:
            for _ in range(3):
                await other(lambda: runner.fetch_events(window(15)))
        if enrichment_reads_a_devices_alerts_for_a_ticket:
            await other(lambda: runner.query("alerts", {"deviceId": demo.LAPTOP}))
        if uebas_hourly_read:
            await other(lambda: runner.query("alerts", {}))
    return product, raised, seen, degraded


async def test_without_the_budget_the_demos_callers_go_over_microsofts_limit() -> None:
    """Main before NB-094: the poll alone sends 1,800 reads an hour, the shadow 450 more."""
    product, _raised, _seen, degraded = await simulated_hour(declared=False)
    assert product.sent > 1500
    assert product.throttled > 0, "a real tenant answers 429"
    assert degraded > 0, "and the source degrades"


async def test_with_the_budget_the_callers_stay_inside_it_and_no_alert_is_missed() -> None:
    product, raised, seen, degraded = await simulated_hour(declared=True)
    assert product.sent <= 1500
    assert product.throttled == 0
    assert degraded == 0
    assert len(raised) == HOUR // ALERT_EVERY
    assert raised <= seen, "every alert of the hour was read: the lookback catches up"


async def test_the_poll_reads_every_3_2_seconds_under_microsofts_limit() -> None:
    clock = Clock()
    budgets = declared_budgets(clock)
    budget = budgets.events_budget(MDE)
    assert budget is not None
    assert abs(budget.poll_interval(DetectionSettings().poll_budget_share) - 3.2) < 0.001


async def test_a_service_without_budgets_never_gates_its_polls() -> None:
    """The merge checks of 2026-11-12: a budget another test had declared into the
    process's budgets paced a later test's polls on the real clock. A service follows only
    the budgets it is given (the worker's: the process's, ``runtime.build_default_service``)."""
    from vibesoar_worker.connectors import budgets as rate_budgets

    clock = Clock()
    someone_elses_declaration = declared_budgets(Clock())
    rate_budgets.install(someone_elses_declaration)
    try:
        suite = build_suite(now=clock.wall)
        registry = ConnectorRegistry()
        await registry.register(suite.defender_endpoint)
        detection = DetectionService(
            async_sessionmaker(),
            registry,
            settings=DetectionSettings(),
            now=clock.wall,
            bronze=BronzeSettings(enabled=False),
        )
        before = suite.defender_endpoint.operations.count("fetch_events")
        polls_a_gate_would_cut_to_two = 4
        for _ in range(polls_a_gate_would_cut_to_two):
            await detection.read(MDE, clock.wall() - detection.settings.lookback)
        assert (
            suite.defender_endpoint.operations.count("fetch_events") - before
            == polls_a_gate_would_cut_to_two
        )
    finally:
        rate_budgets.install(None)
