"""NB-051: version 2 of `detection/bronze-defender-xdr.ipynb` is the demo's read change of
`scripts/demo_connectors/defender-xdr/` (CN-031, K16) as a notebook.

- **A recorded comparison.** One in-process mock world with a fixed clock; every request is
  recorded at the product. CN-031's version 2, `DeclarativeConnector` on
  `scripts/demo_connectors/defender-xdr/`, reads events, the inventory and health; the
  notebook (version 1's `capabilities/detection/` with this folder's documents over it,
  compiled with NB-011's rules) ticks `events` and `inventory` in NB-014's kernel host,
  every fetch sealed before the kernel sees it (ND3), and health is sent broker-direct
  (ND7). Both recordings are equal **byte for byte** (method, raw path and query in its
  order, every header with its value, the body) and the delivered events and items are
  equal; once as shipped, once with a page size of 7 so Graph's next links are followed.
- **The read shadow against a native PROD** (NB-023, K7): PROD is version 1 of the
  notebook in the kernel host on a world whose Defender XDR is native (`POST
  /_world/prod/native`, what `--changes` switches); version 2 runs as the candidate in its
  own kernel through `NotebookShadows`. Three compared polls report only `same`. On a world
  that is not native the same shadow is not all `same` (the annotation's ids are not
  Graph's), which is why the demo switches PROD first.

The kernels are real (Landlock, seccomp, no network, an empty environment): the tests skip
only where the sandbox cannot run. Synthetic data only."""

import hashlib
import json
import platform
import shutil
import sys
import time
from collections.abc import AsyncIterator, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final
from uuid import uuid4

import httpx
import pytest
from knots.protocol import TickOperation
from knots.sandbox import landlock_abi

from vibesoar_connector_sdk import ConnectorEvent, DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    RequestBroker,
)
from vibesoar_connector_sdk.broker.seal import (
    SealCandidate,
    SealContext,
    Sealer,
    SealReceipt,
    SealState,
)
from vibesoar_connector_sdk.content import read_directory as read_definition
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock import build_suite, ensure_dev_secrets
from vibesoar_connectors_mock.remote.wire import NativeProduct
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.connector_content import ConnectorRole, ConnectorShadowKind
from vibesoar_contracts.layers import BronzeStep
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.replay import proven_names
from vibesoar_worker.connectors.shadow import ReadCounts, ShadowRecorder, ShadowSettings
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.kernels.lease import LocalLeases
from vibesoar_worker.kernels.settings import KernelSettings
from vibesoar_worker.kernels.shadow import CandidateSpec, NotebookShadows, SealingPort
from vibesoar_worker.kernels.spec import KernelSpec, StaticCatalog
from vibesoar_worker.kernels.tick import TickPort, TickRequest, TickStatus
from vibesoar_worker.notebooks.checks import CheckSettings, check_notebook
from vibesoar_worker.notebooks.folder import NotebookUnderTest, compile_folder, read_directory

ROOT: Final = Path(__file__).resolve().parents[3]
CHANGES: Final = ROOT / "scripts" / "demo_capabilities"
SHIPPED: Final = ROOT / "capabilities"
CN031: Final = ROOT / "scripts" / "demo_connectors" / "defender-xdr"
XDR: Final = "defender-xdr"
STEM: Final = "bronze-defender-xdr"
KERNEL: Final = f"intake:{XDR}"
WORLD_URL: Final = "http://mock-world"
NOW: Final = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)
SINCE: Final = NOW - timedelta(days=3)
POLICY: Final = HttpPolicy(timeout_seconds=60.0, max_retries=0)
"""The product runs in this process: no retry, so every request it sees was sent once."""


def _sandbox_available() -> bool:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _sandbox_available(), reason="kernels need Linux x86-64 with Landlock ABI 6"
)


type Recorded = tuple[str, bytes, tuple[tuple[str, str], ...], bytes]
"""Method, raw path with the query in its order, every header with its value, the body."""


@dataclass
class Product(httpx.AsyncBaseTransport):
    """The mock world, with every request it answered, byte for byte."""

    inner: httpx.AsyncBaseTransport
    seen: list[Recorded] = field(default_factory=list)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        headers = tuple((k.decode("latin-1"), v.decode("latin-1")) for k, v in request.headers.raw)
        self.seen.append((request.method, request.url.raw_path, headers, body))
        return await self.inner.handle_async_request(request)

    def take(self) -> list[Recorded]:
        found, self.seen = self.seen, []
        return found


def world(tmp_path: Path, *, native: bool) -> tuple[Product, Path]:
    """A PROD world whose sources published three days (fixed clock), and the dev secrets
    file the brokers read their tokens from."""
    secrets_file = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(secrets_file)
    admin_file = tmp_path / "admin-secrets.json"
    ensure_world_secrets(secrets_file, admin_file)
    suite = build_suite(now=lambda: NOW)
    sources = build_sources(generate=True, scheduled_outages=False, now=lambda: NOW)
    products: frozenset[NativeProduct] = frozenset({"defender-xdr"}) if native else frozenset()
    prod = World("prod", suite, sources, "inventory", "off", native=products)
    app = create_app(
        MockWorldSettings(),
        secrets_provider=DevFileSecretsProvider(secrets_file),
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=Worlds(prod),
    )
    return Product(httpx.ASGITransport(app=app)), secrets_file


def broker_for(
    compiled: CompiledDefinition, secrets_file: Path, product: Product, *, read_only: bool
) -> RequestBroker:
    secrets = DevFileSecretsProvider(secrets_file)
    instance = ConnectorInstance(
        connector_id=compiled.id,
        base_url=WORLD_URL,
        attributes={"tenant": "prod"},
        secret_refs={compiled.auth.slot: f"{compiled.id}/api-token"},
    )
    http = HttpTransport(
        WORLD_URL,
        secrets,
        service="mock-world",
        policy=POLICY,
        transport=product,
        egress=EgressPolicy(["mock-world"]),
    )
    return RequestBroker(
        instance,
        compiled,
        secrets,
        http,
        proven=proven_names(compiled),
        read_only=read_only,
        token_transport=product,
    )


def _page_size(text: str, size: int | None) -> str:
    return text if size is None else text.replace("pageSize: 500", f"pageSize: {size}")


def notebook(tmp_path: Path, *, changed: bool, page_size: int | None = None) -> NotebookUnderTest:
    """``detection/bronze-defender-xdr`` of the folder as shipped (version 1) or with this
    folder's documents over it (version 2), compiled with NB-011's rules."""
    folder = tmp_path / ("v2" if changed else "v1") / "detection"
    shutil.copytree(SHIPPED / "detection", folder, ignore=shutil.ignore_patterns("__pycache__"))
    if changed:
        shutil.copytree(
            CHANGES / "detection",
            folder,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__pycache__"),
        )
    manifest = folder / "capability.yaml"
    manifest.write_text(_page_size(manifest.read_text(encoding="utf-8"), page_size))
    found, refused = compile_folder(read_directory(folder))
    assert not refused, [(r.file, r.path, r.reason) for r in refused]
    (wanted,) = [n for n in found if n.stem == STEM]
    return wanted


def cn031(tmp_path: Path, *, page_size: int | None = None) -> CompiledDefinition:
    """CN-031's version 2 of the connector definition, compiled as the reset commits it."""
    folder = tmp_path / "cn031" / XDR
    shutil.copytree(CN031, folder)
    definition = folder / "connector.yaml"
    definition.write_text(_page_size(definition.read_text(encoding="utf-8"), page_size))
    return read_definition(folder).compile().compiled


def compiled_of(found: NotebookUnderTest) -> CompiledDefinition:
    compiled = found.compiled
    assert compiled is not None
    return compiled


def spec(found: NotebookUnderTest, version: int) -> KernelSpec:
    return KernelSpec(notebook_id=found.notebook_id, version=version, notebook=found.data)


def settings() -> KernelSettings:
    return KernelSettings.model_validate(
        {
            "enabled": True,
            "poll_seconds": 0.2,
            "heartbeat_seconds": 0.5,
            "backoff_seconds": 0.1,
            "backoff_max_seconds": 0.4,
            "tick_timeout_seconds": 30.0,
            "start_timeout_seconds": 30.0,
            "stop_seconds": 2.0,
        }
    )


@dataclass
class MemorySink:
    """A ``SealSink`` in memory: ids, hashes and steps only."""

    steps: list[str] = field(default_factory=list)

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> Sequence[SealReceipt]:
        receipts: list[SealReceipt] = []
        for candidate in candidates:
            digest = shadow_digest(candidate)
            state = SealState.REJECTED if candidate.reject is not None else SealState.STORED
            receipts.append(SealReceipt(uuid4(), datetime.now(UTC), digest, candidate.size, state))
            self.steps.append(context.step.value)
        return receipts


def shadow_digest(candidate: SealCandidate) -> str:
    data = json.dumps(dict(candidate.payload), sort_keys=True).encode()
    return hashlib.sha256(data).hexdigest()


@dataclass
class Rig:
    """The notebook in a kernel host, its fetches through a broker on ``product``."""

    host: KernelHost
    ports: list[SealingPort]

    async def tick(self, request: TickRequest) -> SealingPort:
        outcome = await self.host.tick(KERNEL, request, timeout=60)
        assert outcome.status is TickStatus.DONE, outcome
        return self.ports[-1]


@pytest.fixture
async def hosts() -> AsyncIterator[list[KernelHost]]:
    made: list[KernelHost] = []
    yield made
    for host in made:
        await host.aclose()


async def rig(
    hosts: list[KernelHost], found: NotebookUnderTest, product: Product, secrets_file: Path
) -> Rig:
    compiled = compiled_of(found)
    broker = broker_for(compiled, secrets_file, product, read_only=False)
    sink = MemorySink()
    ports: list[SealingPort] = []

    def port(_spec: KernelSpec, request: TickRequest) -> TickPort:
        made = SealingPort(compiled, broker, Sealer(sink), request, step=BronzeStep.INTAKE)
        ports.append(made)
        return made

    kernel = spec(found, 1)
    host = KernelHost(
        catalog=StaticCatalog([kernel]),
        leases=LocalLeases(),
        settings=settings(),
        ports=port,
        clock=time.monotonic,
    )
    hosts.append(host)
    await host.start()
    return Rig(host, ports)


EVENTS: Final = TickRequest(TickOperation.EVENTS, since=SINCE.isoformat())
INVENTORY: Final = TickRequest(TickOperation.INVENTORY)


@pytest.mark.parametrize("page_size", [None, 7], ids=["as-shipped", "page-size-7"])
async def test_version_2_sends_exactly_the_requests_of_cn031_s_version_2(
    tmp_path: Path, hosts: list[KernelHost], page_size: int | None
) -> None:
    """Byte for byte, every page: Graph's next links are followed, and the ticks deliver
    the same events (ids, kinds, times, entities and payloads). What the product saw
    before the first tick is dropped: nothing is sent before it. Health is sent
    broker-direct, never through a kernel (ND7)."""
    product, secrets_file = world(tmp_path, native=False)
    connector_compiled = cn031(tmp_path, page_size=page_size)
    connector = DeclarativeConnector(
        connector_compiled,
        broker_for(connector_compiled, secrets_file, product, read_only=False),
        role=ConnectorRole.SOURCE,
    )
    events = await connector.fetch_events(SINCE)
    expected_events = product.take()
    items = await connector.fetch_inventory()
    expected_inventory = product.take()
    await connector.health()
    expected_health = product.take()

    found = notebook(tmp_path, changed=True, page_size=page_size)
    running = await rig(hosts, found, product, secrets_file)
    product.take()
    ticked = await running.tick(EVENTS)
    sent_events = product.take()
    listed = await running.tick(INVENTORY)
    sent_inventory = product.take()
    notebook_compiled = compiled_of(found)
    await DeclarativeConnector(
        notebook_compiled,
        broker_for(notebook_compiled, secrets_file, product, read_only=False),
        role=ConnectorRole.SOURCE,
    ).health()
    sent_health = product.take()

    assert len(events) > 50
    pages = len(expected_events)
    assert pages >= (2 if page_size is not None else 1)
    assert sent_events == expected_events
    assert sent_inventory == expected_inventory
    assert sent_health == expected_health
    assert all(method == "GET" for method, _, _, _ in sent_events + sent_inventory)
    assert ticked.events == list(events)
    assert listed.inventory == list(items)
    assert all(e.kind == "alert" and e.entity_ids == [] for e in ticked.events)


def test_the_comparison_reads_the_graph_shape_not_the_annotated_one(tmp_path: Path) -> None:
    """The recorded requests are Graph's own: ``$filter``/``$orderby``/``$top``, never the
    annotated ``since``/``top`` of version 1 (so the comparison is not of version 1). Every
    declared request is CN-031's, and so is the source: its reads, record mappings and
    health."""
    v1 = compiled_of(notebook(tmp_path, changed=False))
    v2 = compiled_of(notebook(tmp_path, changed=True))
    connector = cn031(tmp_path)
    assert set(v2.requests) == set(connector.requests) == set(v1.requests)
    assert v2.requests == connector.requests
    assert v2.source == connector.source
    assert v2.requests["alerts_v2"] != v1.requests["alerts_v2"]
    assert v2.requests["inventory"] == v1.requests["inventory"]


@dataclass
class Shadowed:
    counts: ReadCounts
    compared: int
    steps: list[str]


@pytest.fixture
def installed() -> Iterator[None]:
    yield
    shadow.install(None)


async def run_shadow(
    tmp_path: Path, hosts: list[KernelHost], *, native: bool, ticks: int = 12
) -> Shadowed:
    product, secrets_file = world(tmp_path, native=native)
    prod = notebook(tmp_path, changed=False)
    candidate_nb = notebook(tmp_path, changed=True)
    running = await rig(hosts, prod, product, secrets_file)
    recorder = ShadowRecorder(ShadowSettings(timeout_seconds=60.0))
    shadow.install(recorder)
    sink = MemorySink()
    shadows = NotebookShadows(
        recorder,
        brokers=lambda compiled, _proven: broker_for(
            compiled, secrets_file, product, read_only=True
        ),
        sink=sink,
        settings=settings(),
    )
    candidate = CandidateSpec(uuid4(), uuid4(), spec(candidate_nb, 2), compiled_of(candidate_nb))
    try:
        await shadows.set_candidates([candidate])
        delivered: list[ConnectorEvent] = []
        for _ in range(ticks):
            delivered = (await running.tick(EVENTS)).events
            running.ports.clear()
            shadow.after_tick(XDR, "events", SINCE, NOW, delivered)
            await recorder.drain()
    finally:
        await shadows.aclose()
    reads, plans = recorder.pending()
    assert not plans
    key = (candidate.version_id, candidate.prod_version_id, ConnectorShadowKind.READ)
    assert set(reads) == {key}
    compared = len([e for e in delivered if e.occurred_at < NOW])
    return Shadowed(reads[key], compared, sink.steps)


async def test_the_read_shadow_against_a_native_prod_reports_only_same(
    tmp_path: Path, hosts: list[KernelHost], installed: None
) -> None:
    """At least 3 compared polls, every 4th PROD tick (K7), 100 % the same, and every
    item sealed as shadow, never delivered."""
    done = await run_shadow(tmp_path, hosts, native=True)
    assert done.compared > 50
    assert done.counts.polls == 3
    assert done.counts.same == 3 * done.compared
    assert (done.counts.changed, done.counts.new, done.counts.missing) == (0, 0, 0)
    assert done.counts.errors == 0
    assert done.counts.changed_fields == set()
    assert set(done.steps) == {BronzeStep.SHADOW.value}


async def test_against_a_prod_that_is_not_native_the_shadow_is_not_all_same(
    tmp_path: Path, hosts: list[KernelHost], installed: None
) -> None:
    done = await run_shadow(tmp_path, hosts, native=False, ticks=4)
    assert done.counts.polls == 1
    assert done.counts.errors == 0
    assert done.counts.same < done.compared
    assert done.counts.new + done.counts.missing + done.counts.changed > 0


async def test_the_notebook_checks_pass_with_version_1_s_scenarios_too(tmp_path: Path) -> None:
    """``make notebooks-test``'s checks (NB-016) on version 1's folder with this folder's
    documents over it: the test at 100 %, the replay, the TEST pipeline, the generated
    checks, the new scenario and version 1's two scenarios."""
    report = await check_notebook(notebook(tmp_path, changed=True), CheckSettings())
    assert report.passed, [(c.name, c.lines) for c in report.checks if not c.passed]
    names = {c.name for c in report.checks}
    assert {
        "unit_test",
        "replay",
        "scenario:alert-sent-again-is-read-once",
        "scenario:credential-theft-alert",
        "scenario:cursor-past-the-alert",
    } <= names
    unit = report.check("unit_test")
    assert unit is not None
    assert "coverage 100.00 %" in unit.summary
