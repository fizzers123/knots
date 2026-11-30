"""NB-025: the connector definition in PROD (``ActiveConnector``) hands every successful
read of the block an intake notebook replaces, and every successful query, to the
notebook candidates of its source; a failing read hands nothing. Synthetic data only."""

from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from pydantic import JsonValue
from sqlalchemy import Engine

from vibesoar_connector_sdk.content import compile_definition
from vibesoar_connectors_mock.examples import EXAMPLE_QUERIES
from vibesoar_contracts.connector_content import ConnectorRole
from vibesoar_worker.connectors import activation, shadow
from vibesoar_worker.connectors.activation import replaced_block

from .activation_support import Repo, World, baseline_files, database, owner_engine, reset
from .support import NOW, Recorder, world_transport_for

SINCE = NOW - timedelta(days=3)
Read = tuple[str, str, bool, int]
Query = tuple[str, str, dict[str, JsonValue], int]


@pytest.fixture(scope="module")
def activation_db() -> Iterator[str]:
    yield from database()


@pytest.fixture(scope="module")
def owner(activation_db: str) -> Iterator[Engine]:
    engine = owner_engine(activation_db)
    yield engine
    engine.dispose()


@pytest.fixture
async def world(owner: Engine, activation_db: str, tmp_path: Path) -> AsyncIterator[World]:
    reset(owner)
    path = tmp_path / "content"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    found = World(owner, activation_db, repo)
    yield found
    for engine in found.engines:
        await engine.dispose()


@pytest.fixture
def mock(secrets_file: Path, tmp_path: Path) -> Recorder:
    return Recorder(world_transport_for(secrets_file, tmp_path, generate=True))


@pytest.fixture(autouse=True)
def no_process_runtime() -> Iterator[None]:
    activation.install(None)
    yield
    activation.install(None)


def test_the_replaced_block_is_the_source_block_or_a_connector_only_products() -> None:
    """Defender for Office's connector block is not replaced: it is detection's own read."""
    office = compile_definition(baseline_files("defender-office")["connector.yaml"]).compiled
    endpoint = compile_definition(baseline_files("defender-endpoint")["connector.yaml"]).compiled
    xdr = compile_definition(baseline_files("defender-xdr")["connector.yaml"]).compiled
    assert office.source is not None
    assert office.connector is not None
    assert replaced_block(office, ConnectorRole.SOURCE)
    assert not replaced_block(office, ConnectorRole.CONNECTOR)
    assert endpoint.source is None
    assert replaced_block(endpoint, ConnectorRole.CONNECTOR)
    assert replaced_block(xdr, ConnectorRole.SOURCE)


async def test_prod_reads_and_queries_reach_the_notebook_hooks(
    world: World, secrets_file: Path, mock: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    world.baseline("defender-xdr")
    world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    reads: list[Read] = []
    queries: list[Query] = []

    def on_read(
        _self: object,
        source_id: str,
        operation: str,
        _since: datetime | None,
        _started: datetime,
        items: Sequence[object],
        *,
        replaced: bool,
    ) -> bool:
        """A broken hook that never reaches the PROD read."""
        reads.append((source_id, operation, replaced, len(items)))
        raise RuntimeError("a broken hook")

    def on_query(
        _self: object,
        source_id: str,
        kind: str,
        params: Mapping[str, JsonValue],
        items: Sequence[Mapping[str, JsonValue]],
    ) -> bool:
        queries.append((source_id, kind, dict(params), len(items)))
        raise RuntimeError("a broken hook")

    monkeypatch.setattr(shadow.ShadowRecorder, "after_connector_read", on_read)
    monkeypatch.setattr(shadow.ShadowRecorder, "after_connector_query", on_query)
    activation.install(runtime)
    try:
        await runtime.ensure_started()
        xdr = runtime.connector("defender-xdr", ConnectorRole.SOURCE)
        endpoint = runtime.connector("defender-endpoint", ConnectorRole.CONNECTOR)
        events = await xdr.fetch_events(SINCE)
        machines = await endpoint.fetch_inventory()
        params = dict(EXAMPLE_QUERIES[("defender-endpoint", "device")])
        answer = await endpoint.query("device", params)
    except RuntimeError:
        pytest.fail("a notebook shadow hook raised into a PROD call")
    finally:
        await runtime.aclose()
    assert reads == [
        ("defender-xdr", "events", True, len(events)),
        ("defender-endpoint", "inventory", True, len(machines)),
    ]
    assert queries == [("defender-endpoint", "device", params, len(answer.items))]
