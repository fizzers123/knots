"""The sealing port draws from the source's rate budget, in real kernels (NB-094).

Defender for Endpoint's manifest declares List alerts' budget (``rateLimits``): the
intake's events read and the requests notebook's ``alerts`` query take their slot from the
same budget in the lease holder; the product's 429 with ``Retry-After`` closes it for every
caller, a refused read never reaches the product, and detection's poll degrades the source
exactly as for an outage (NFR-12). The seals go to memory: no database is needed.
"""

import hashlib
import json
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import httpx
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker

from vibesoar_connector_sdk import ConnectorError, ConnectorRegistry, DevFileSecretsProvider
from vibesoar_connector_sdk.broker.seal import SealCandidate, SealContext, SealReceipt, SealState
from vibesoar_connectors_mock import FailureMode, demo
from vibesoar_connectors_mock.rate_limits import declared_limits, enforce_declared_limits
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker import connectors
from vibesoar_worker.connectors import budgets as rate_budgets
from vibesoar_worker.connectors.budgets import RateBudgets, RateBudgetSettings
from vibesoar_worker.connectors.notebooks import NotebookConnector, NotebookRuntime, start_host
from vibesoar_worker.detection import DetectionService, DetectionSettings
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.ueba import Collector

from .notebook_support import CONNECTORS, fed_world, needs_sandbox, write_capabilities
from .support import EGRESS, NOW, WORLD_URL

pytestmark = needs_sandbox

MDE: Final = "defender-endpoint"
ENTRA: Final = "entra-id"
LIST_ALERTS: Final = {
    "windows": [{"calls": 100, "seconds": 60}, {"calls": 1500, "seconds": 3600}],
    "requests": ["alerts"],
    "queryKinds": ["alerts"],
    "reference": "https://learn.microsoft.com/en-us/defender-endpoint/api/get-alerts",
}


def declare(root: Path, limit: dict[str, object] | None = None) -> None:
    """Defender for Endpoint's budget in the written manifest (JSON is YAML)."""
    path = root / "detection" / "capability.yaml"
    manifest = json.loads(path.read_text())
    manifest["sources"][MDE]["rateLimits"] = {"list-alerts": limit or LIST_ALERTS}
    path.write_text(json.dumps(manifest, indent=1))


@dataclass
class MemorySink:
    """A ``SealSink`` that keeps nothing but answers every item as stored."""

    sealed: int = 0

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> Sequence[SealReceipt]:
        now = datetime.now(UTC)
        receipts: list[SealReceipt] = []
        for candidate in candidates:
            digest = hashlib.sha256(
                json.dumps(dict(candidate.payload), sort_keys=True).encode()
            ).hexdigest()
            key = candidate.transport_id or f"sha256:{digest}"
            state = SealState.REJECTED if candidate.reject is not None else SealState.STORED
            receipts.append(
                SealReceipt(signal_id(context.source_id, key), now, digest, candidate.size, state)
            )
            self.sealed += 1
        return receipts


def memory_loader(
    secrets_file: Path, world: httpx.AsyncBaseTransport, capabilities: Path
) -> tuple[connectors.ConnectorLoader, NotebookRuntime]:
    """``notebooks-baseline`` on ``capabilities``, kernels and leases in this process,
    seals in memory, and the process's rate budgets, as the process runtime's."""
    holder: list[connectors.ConnectorLoader] = []
    sink = MemorySink()

    async def host(runtime: NotebookRuntime) -> KernelHost:
        return await start_host(runtime, None)

    runtime = NotebookRuntime(
        mode="baseline",
        brokers=lambda compiled: holder[0].notebook_broker(compiled),
        read_brokers=lambda compiled: holder[0].read_broker(compiled),
        budgets=rate_budgets.current(),
        sink=lambda: sink,
        host=host,
        notebooks_dir=capabilities,
    )
    loader = connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=connectors.ConnectorSource.NOTEBOOKS_BASELINE,
        base_url=WORLD_URL,
        baseline_dir=CONNECTORS,
        egress=EGRESS,
        transport=world,
        notebooks_dir=capabilities,
        notebooks=runtime,
    )
    holder.append(loader)
    return loader, runtime


@pytest.fixture
def budgets() -> Iterator[RateBudgets]:
    found = RateBudgets(RateBudgetSettings(max_wait_seconds=3))
    rate_budgets.install(found)
    yield found
    rate_budgets.install(None)


async def test_reads_take_their_slot_and_a_429_closes_the_budget_for_every_caller(
    tmp_path: Path, secrets_file: Path, budgets: RateBudgets
) -> None:
    """The poll's read and enrichment's query take one budget. ``Retry-After`` is honoured
    and the refused query is never sent to the product. Reading an alert source needs no
    database, so the session maker is never opened, and the source degrades as for an
    outage."""
    root = write_capabilities(tmp_path / "capabilities", [MDE])
    declare(root)
    since = NOW - timedelta(hours=2)
    world = fed_world(secrets_file, tmp_path)
    loader, runtime = memory_loader(secrets_file, world.transport, root)
    try:
        connector = loader.suite()[connectors.SUITE_IDS.index(MDE)]
        assert isinstance(connector, NotebookConnector)
        budget = budgets.budget(MDE, "alerts")
        assert budget is not None, "the loaded notebook declared the manifest's budget"
        assert budgets.events_budget(MDE) is budget
        minute = budget.windows[0]

        await connector.fetch_events(since)
        await connector.query("alerts", {"deviceId": demo.LAPTOP})
        assert budget.used(minute) == 2

        mock = world.suite.defender_endpoint
        mock.inject_failure(
            FailureMode.RATE_LIMIT,
            times=1,
            operations=frozenset({"fetch_events"}),
            retry_after_seconds=30,
        )
        with pytest.raises(ConnectorError):
            await connector.fetch_events(since)
        assert 25 < budget.blocked_for() <= 30

        sent = len(mock.operations)
        with pytest.raises(ConnectorError) as refused:
            await connector.query("alerts", {"deviceId": demo.LAPTOP})
        assert "rate_budget" in str(refused.value)
        assert len(mock.operations) == sent

        registry = ConnectorRegistry()
        await registry.register(connector)
        detection = DetectionService(
            async_sessionmaker(),
            registry,
            settings=DetectionSettings(),
            now=lambda: NOW,
            bronze=BronzeSettings(enabled=False),
            budgets=budgets,
        )
        collected = await detection.read(MDE, since)
        assert collected.degraded == [MDE]
        assert collected.alerts == []
        assert len(mock.operations) == sent
    finally:
        await runtime.aclose()


async def test_a_429_is_resent_under_the_budget_so_every_send_is_counted(
    tmp_path: Path, secrets_file: Path, budgets: RateBudgets
) -> None:
    """The slot-9 proof's entra-id burst: the transport waited out a short ``Retry-After``
    and resent on its own, a send the budget never saw, so the product's window stayed
    full and the next paced call was refused again. The Bronze reads' transport now
    raises the 429 at once and the port resends under the budget: what the product
    counts is what the budget counts, and the read still succeeds: the 429 with
    ``Retry-After`` is resent once."""
    root = write_capabilities(tmp_path / "capabilities", [MDE])
    declare(root, {"windows": [{"calls": 3, "seconds": 2}], "requests": ["alerts"]})
    world = fed_world(secrets_file, tmp_path)
    mock = world.suite.defender_endpoint
    limited = enforce_declared_limits(
        [mock], role="connector", limits=declared_limits(root, CONNECTORS)
    )
    assert limited == [MDE]
    loader, runtime = memory_loader(secrets_file, world.transport, root)
    since = NOW - timedelta(hours=2)
    try:
        connector = loader.suite()[connectors.SUITE_IDS.index(MDE)]
        another_app_of_the_tenant = mock
        for _ in range(3):
            await another_app_of_the_tenant.fetch_events(since)
        before = mock.operations.count("fetch_events")
        events = await connector.fetch_events(since)
        assert isinstance(events, list)
        budget = budgets.budget(MDE, "alerts")
        assert budget is not None
        assert mock.operations.count("fetch_events") - before == budget.sent == 2
    finally:
        await runtime.aclose()


async def test_uebas_per_user_sign_ins_draw_from_the_shared_budget_in_real_kernels(
    tmp_path: Path, secrets_file: Path, budgets: RateBudgets
) -> None:
    """UEBA's legacy scoring (and the legacy side of its equivalence run, the same
    ``Collector``) asks every user's sign-ins through Entra ID's requests kernel: each
    query takes its slot in the shared budget, the product refuses none, nothing
    degrades. The declared window is tightened to 5 a second so the burst is short. Seven
    fictional synced users make twelve queries in one burst."""
    root = write_capabilities(tmp_path / "capabilities", [ENTRA])
    path = root / "identity" / "capability.yaml"
    manifest = json.loads(path.read_text())
    manifest["sources"][ENTRA]["rateLimits"] = {
        "sign-in-logs": {
            "windows": [{"calls": 5, "seconds": 1}],
            "requests": ["audit_logs_sign_ins"],
            "queryKinds": ["sign_ins"],
        }
    }
    path.write_text(json.dumps(manifest, indent=1))
    world = fed_world(secrets_file, tmp_path)
    for number in range(7):
        login = f"nb094user{number}"
        world.suite.active_directory.add_user(login, f"Test User {number}", "Finance ZH", "Analyst")
        world.suite.entra_id.add_user(login, f"Test User {number}", "Finance ZH", "Analyst")
    entra = world.suite.entra_id
    enforce_declared_limits([entra], role="connector", limits=declared_limits(root, CONNECTORS))
    loader, runtime = memory_loader(secrets_file, world.transport, root)
    try:
        connector = loader.suite()[connectors.SUITE_IDS.index(ENTRA)]
        assert isinstance(connector, NotebookConnector)
        registry = ConnectorRegistry()
        for one in (world.suite.active_directory, connector, world.suite.defender_endpoint):
            await registry.register(one)

        async def no_gold() -> None:
            return None

        observations = await Collector(registry, gold=no_gold).collect(NOW)
        assert observations.degraded == []
        assert observations.sign_ins is not None
        budget = budgets.budget(ENTRA, "query", "sign_ins")
        assert budget is not None
        queries = entra.operations.count("query")
        assert queries > 5
        assert budget.sent == queries
    finally:
        await runtime.aclose()


async def test_a_429_without_retry_after_is_never_resent_and_closes_the_budget(
    tmp_path: Path, secrets_file: Path, budgets: RateBudgets
) -> None:
    """A 429 without ``Retry-After`` (Graph's Identity Protection sends none): the Bronze
    reads' transport does not resend it on its backoff. The port closes the budget for
    its shortest window plus the headroom, the read degrades (the cursor stays, the next
    allowed read catches up), and what the product counts is what the budget counts. The
    next caller is refused, never sent."""
    root = write_capabilities(tmp_path / "capabilities", [MDE])
    declare(root)
    world = fed_world(secrets_file, tmp_path)
    mock = world.suite.defender_endpoint
    loader, runtime = memory_loader(secrets_file, world.transport, root)
    since = NOW - timedelta(hours=2)
    try:
        connector = loader.suite()[connectors.SUITE_IDS.index(MDE)]
        mock.inject_failure(
            FailureMode.RATE_LIMIT,
            times=1,
            operations=frozenset({"fetch_events"}),
            retry_after_seconds=None,
        )
        before = mock.operations.count("fetch_events")
        with pytest.raises(ConnectorError):
            await connector.fetch_events(since)
        budget = budgets.budget(MDE, "alerts")
        assert budget is not None
        assert mock.operations.count("fetch_events") - before == budget.sent == 1
        assert 60.0 < budget.blocked_for() <= 60.25

        sent = len(mock.operations)
        with pytest.raises(ConnectorError) as refused:
            await connector.fetch_events(since)
        assert "rate_budget" in str(refused.value)
        assert len(mock.operations) == sent
    finally:
        await runtime.aclose()
