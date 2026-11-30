"""NB-036 end to end, on a scratch database: the shipped ``capabilities/ticketing/`` on
the notebook runtime (``notebooks-baseline``, real kernels, real seals) against the mock
world's PROD tenant, ``VIBESOAR_SILVER_RECORDS_ENABLED`` on. One ``fetch_inventory()`` of
``servicenow-cmdb``, as the caller makes it today:

- the caller gets today's items, and the post-tick hook hands their sealed items to the
  Silver runtime without the caller waiting;
- the Silver runtime runs ``silver-servicenow-cmdb.ipynb`` in the flow sandbox and commits:
  ``silver.cmdb_services`` equals what the inventory sync's parser keeps
  (``inventory.models.normalise``, NB-031's projection) and ``silver.inventory`` is the
  read's items;
- with the switch off nothing reaches ``silver_records``.

All data is the mock world's fictional demo.
"""

import shutil
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Final

import httpx
import pytest

from vibesoar_connector_sdk import Connector, DevFileSecretsProvider, InventoryItem
from vibesoar_connector_sdk.broker import EgressPolicy
from vibesoar_connectors_mock import build_suite, ensure_dev_secrets
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.silver import InventoryObservation, ServiceRecord
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker import connectors
from vibesoar_worker.connectors.notebooks import NotebookRuntime, start_host
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.inventory.models import normalise
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.silver_records import runtime as silver

from .conftest import ROOT, SOURCE, T0, Sessions, needs_sandbox, silver_rows

pytestmark = needs_sandbox

WORLD_URL: Final = "http://mock-world"
CONNECTORS: Final = ROOT / "connectors"


def mock_world(secrets_file: Path, admin_file: Path) -> httpx.ASGITransport:
    ensure_world_secrets(secrets_file, admin_file)
    suite = build_suite(now=lambda: T0)
    sources = build_sources(generate=False, scheduled_outages=False, now=lambda: T0)
    app = create_app(
        MockWorldSettings(),
        secrets_provider=DevFileSecretsProvider(secrets_file),
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=Worlds(World("prod", suite, sources, "inventory", "off")),
    )
    return httpx.ASGITransport(app=app)


def capabilities(tmp_path: Path) -> Path:
    """The shipped ticketing folder, as the demo commits it."""
    root = tmp_path / "capabilities"
    shutil.copytree(ROOT / "capabilities" / "ticketing", root / "ticketing")
    return root


@pytest.fixture
async def cmdb(
    tmp_path: Path,
    sessions: Sessions,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> AsyncIterator[Connector]:
    monkeypatch.setenv("VIBESOAR_SILVER_RECORDS_ENABLED", str(request.param).lower())
    secrets_file = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(secrets_file)
    transport = mock_world(secrets_file, tmp_path / "admin.json")
    root = capabilities(tmp_path)
    holder: list[connectors.ConnectorLoader] = []

    async def host(runtime: NotebookRuntime) -> KernelHost:
        return await start_host(runtime, None)

    runtime = NotebookRuntime(
        mode="baseline",
        brokers=lambda compiled: holder[0].notebook_broker(compiled),
        sink=lambda: BronzeSealWriter(
            sessions, item_id=signal_id, settings=BronzeSettings(enabled=True)
        ),
        host=host,
        notebooks_dir=root,
        sessions=sessions,
    )
    loader = connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=connectors.ConnectorSource.NOTEBOOKS_BASELINE,
        base_url=WORLD_URL,
        baseline_dir=CONNECTORS,
        egress=EgressPolicy(["mock-world"]),
        transport=transport,
        notebooks_dir=root,
        notebooks=runtime,
    )
    holder.append(loader)
    silver.install(None)
    try:
        [found] = [c for c in loader.suite() if getattr(c, "connector_id", None) == SOURCE]
        yield found
    finally:
        running = silver.current()
        if running is not None:
            await running.aclose()
        silver.install(None)
        await runtime.aclose()


@pytest.mark.parametrize("cmdb", [True], indirect=True)
async def test_an_inventory_read_becomes_silver_equal_to_todays_parser(
    cmdb: Connector, sessions: Sessions
) -> None:
    items: list[InventoryItem] = await cmdb.fetch_inventory()
    assert len(items) > 100, "the demo's CMDB"
    running = silver.current()
    assert running is not None, "the switch is on: the host built the Silver runtime"
    await running.drain()

    snapshot = normalise([i.attributes for i in items if i.kind.value == "service"], [], [])
    expected = sorted(
        (
            ServiceRecord(
                source_id=SOURCE,
                service_id=s.id,
                entity_id=s.entity_id,
                name=s.name,
                description=s.description,
                criticality=s.criticality,
                data_classification=s.data_classification,
                owner_id=s.owner_id,
                owner_name=s.owner_name,
                business_unit=s.business_unit,
            )
            for s in snapshot.services.values()
        ),
        key=lambda r: r.service_id,
    )
    stored = sorted(
        (
            ServiceRecord.model_validate(r)
            for r, _, _ in await silver_rows(sessions, "cmdb_services")
        ),
        key=lambda r: r.service_id,
    )
    assert stored == expected
    assert expected, "the demo has services"

    inventory = [
        InventoryObservation.model_validate(r)
        for r, _, _ in await silver_rows(sessions, "inventory")
    ]
    assert {(i.entity_id, i.kind, i.display_name) for i in inventory} == {
        (i.entity_id, i.kind, i.display_name) for i in items
    }
    assert {i.source_id for i in inventory} == {SOURCE}


@pytest.mark.parametrize("cmdb", [False], indirect=True)
async def test_with_the_switch_off_nothing_reaches_silver(
    cmdb: Connector, sessions: Sessions
) -> None:
    items = await cmdb.fetch_inventory()
    assert items
    assert silver.current() is None
    assert await silver_rows(sessions, "cmdb_services") == []
