"""``VIBESOAR_CONNECTOR_SOURCE=notebooks-baseline`` (NB-021): a content product with Bronze
notebooks reads through real sandboxed kernels, every item sealed into Bronze before the
notebook sees it; the requests are byte for byte today's; health stays broker-direct
(ND7); a refused notebook makes its source unavailable, never read by its definition
(CG18)."""

import json
import os
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path

import pytest
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_connector_sdk import Connector
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connectors_mock import demo
from vibesoar_worker import connectors
from vibesoar_worker.connectors.notebooks import (
    NotebookConnector,
    load_baseline_notebooks,
    recording_seal,
)

from .notebook_support import (
    app_rw,
    content_loader,
    fed_world,
    fresh_database,
    needs_sandbox,
    notebook_loader,
    rows,
    write_capabilities,
)
from .support import NOW, Recorder

pytestmark = needs_sandbox

SINCE = NOW - timedelta(hours=1)


def source(loader: connectors.ConnectorLoader, connector_id: str) -> Connector:
    return loader.sources()[connectors.SOURCE_ORDER.index(connector_id)]


def product(loader: connectors.ConnectorLoader, connector_id: str) -> Connector:
    return loader.suite()[connectors.SUITE_IDS.index(connector_id)]


IDS = ["defender-xdr", "defender-endpoint"]


def xdr_alert(alert_id: str, minutes: int) -> dict[str, JsonValue]:
    at = (NOW - timedelta(minutes=minutes)).isoformat()
    return {
        "id": alert_id,
        "title": "Credential stealer activity detected",
        "severity": "high",
        "category": "CredentialAccess",
        "firstActivityDateTime": at,
        "createdDateTime": at,
        "mitreTechniques": ["T1555.003"],
        "evidence": [
            {
                "@odata.type": "#microsoft.graph.security.deviceEvidence",
                "deviceDnsName": demo.LAPTOP_FQDN,
            }
        ],
    }


def feed(world_sources: object, count: int = 6) -> None:
    from vibesoar_connectors_mock.sources import SourceSuite

    assert isinstance(world_sources, SourceSuite)
    source = world_sources.get("defender-xdr")
    for n in range(count):
        payload = xdr_alert(f"da-nb021-{n:03d}", 50 - n * 5)
        source.publish(
            "alert",
            json.loads(json.dumps(payload)),
            at=NOW - timedelta(minutes=50 - n * 5),
            event_id=f"da-nb021-{n:03d}",
        )


@pytest.fixture
async def engine() -> AsyncIterator[AsyncEngine]:
    with fresh_database() as url:
        built = app_rw(url)
        yield built
        await built.dispose()


def test_the_baseline_notebooks_load_and_compile(tmp_path: Path) -> None:
    root = write_capabilities(tmp_path / "capabilities", IDS)
    found = load_baseline_notebooks(root)
    assert found.refused == {}
    assert sorted(found.loaded) == [
        "intake:defender-endpoint",
        "intake:defender-xdr",
        "requests:defender-endpoint",
    ]
    xdr = found.loaded["intake:defender-xdr"]
    assert xdr.notebook_id == "detection/bronze-defender-xdr"
    assert xdr.compiled.id == "defender-xdr"
    assert xdr.spec().kernel_id == "intake:defender-xdr"


async def test_reads_through_kernels_send_todays_requests_and_seal_every_item(
    tmp_path: Path, secrets_file: Path, engine: AsyncEngine
) -> None:
    """An inventory read is answered on demand: request rows, no outcome (ND3, ND8).
    Outcomes are the intake's, so no sealed row carries one."""
    root = write_capabilities(tmp_path / "capabilities", IDS)
    today_world = fed_world(secrets_file, tmp_path)
    notebook_world = fed_world(secrets_file, tmp_path)
    feed(today_world.sources)
    feed(notebook_world.sources)
    today_wire, notebook_wire = Recorder(today_world.transport), Recorder(notebook_world.transport)
    today = content_loader(secrets_file, today_wire)
    loader, runtime = notebook_loader(secrets_file, notebook_wire, root, engine)
    try:
        xdr_today = source(today, "defender-xdr")
        xdr = source(loader, "defender-xdr")
        assert isinstance(xdr, NotebookConnector)
        expected = await xdr_today.fetch_events(SINCE)
        with recording_seal() as recording:
            got = await xdr.fetch_events(SINCE)
        assert [e.model_dump() for e in got] == [e.model_dump() for e in expected]
        assert len(got) == 6
        tick = recording.tick
        assert tick is not None
        assert sorted(tick.refs) == sorted(e.id for e in got)
        assert notebook_wire.seen == today_wire.seen

        mde_today = product(today, "defender-endpoint")
        mde = product(loader, "defender-endpoint")
        assert isinstance(mde, NotebookConnector)
        params: dict[str, JsonValue] = {"deviceId": "device:laptop-zh-0412"}
        answered = await mde.query("device", params)
        assert answered == await mde_today.query("device", params)
        assert (await mde.fetch_events(SINCE)) == (await mde_today.fetch_events(SINCE))
        inventory = await mde.fetch_inventory()
        assert inventory
        assert inventory == await mde_today.fetch_inventory()
        assert await mde.health() == await mde_today.health()
        assert await mde.describe() == await mde_today.describe()

        sealed = await rows(
            engine,
            "SELECT source_id, step, request_name, connector_version, outcome "
            "FROM bronze_events ORDER BY received_at, transport_id",
        )
        steps = {(r["source_id"], r["step"], r["request_name"]) for r in sealed}
        assert ("defender-xdr", "intake", "alerts") in steps or (
            "defender-xdr",
            "intake",
            "alerts_v2",
        ) in steps
        assert ("defender-endpoint", "request", "query") in steps
        assert ("defender-endpoint", "request", "machines") in steps
        assert ("defender-endpoint", "intake", "machines") not in steps
        assert all(r["outcome"] is None for r in sealed)
        assert all(r["connector_version"] == 1 for r in sealed)
    finally:
        await runtime.aclose()


async def test_health_is_broker_direct_while_no_kernel_runs(
    tmp_path: Path, secrets_file: Path, engine: AsyncEngine
) -> None:
    """Health never starts a kernel host."""
    root = write_capabilities(tmp_path / "capabilities", IDS)
    world = fed_world(secrets_file, tmp_path)
    loader, runtime = notebook_loader(secrets_file, world.transport, root, engine)
    xdr = source(loader, "defender-xdr")
    assert isinstance(xdr, NotebookConnector)
    report = await xdr.health()
    assert report is not None
    assert runtime.host is None


async def test_a_refused_notebook_makes_its_source_unavailable_without_fallback(
    tmp_path: Path, secrets_file: Path, engine: AsyncEngine
) -> None:
    """A fetch with a name that is not a literal is refused; the product is never read."""
    fetch_of_a_non_literal_name = "import knots\nknots.fetch(name)\n"
    root = write_capabilities(
        tmp_path / "capabilities",
        IDS,
        code={"bronze-defender-xdr": fetch_of_a_non_literal_name},
    )
    world = fed_world(secrets_file, tmp_path)
    feed(world.sources)
    wire = Recorder(world.transport)
    loader, runtime = notebook_loader(secrets_file, wire, root, engine)
    try:
        assert "intake:defender-xdr" in runtime.refused
        xdr = source(loader, "defender-xdr")
        assert isinstance(xdr, NotebookConnector)
        with pytest.raises(connectors.ConnectorNotLoadedError, match="connector_unavailable"):
            await xdr.fetch_events(SINCE)
        assert [w.path for w in wire.seen if "alerts" in w.path] == []
    finally:
        await runtime.aclose()


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file whatever its mode")
def test_an_unreadable_notebook_refuses_its_own_kernel_only(tmp_path: Path) -> None:
    root = write_capabilities(tmp_path / "capabilities", IDS)
    readable = load_baseline_notebooks(root)
    assert "intake:defender-xdr" in readable.loaded
    others = set(readable.loaded) - {"intake:defender-xdr"}
    assert others, "the folder holds other notebooks"
    (root / "detection" / file_of("bronze-defender-xdr")).chmod(0o200)
    found = load_baseline_notebooks(root)
    assert found.refused["intake:defender-xdr"] == "content_unreadable"
    assert set(found.loaded) == others


async def test_a_product_without_notebooks_keeps_its_definition(
    tmp_path: Path, secrets_file: Path, engine: AsyncEngine
) -> None:
    root = write_capabilities(tmp_path / "capabilities", ["defender-xdr"])
    world = fed_world(secrets_file, tmp_path)
    loader, _runtime = notebook_loader(secrets_file, world.transport, root, engine)
    mde = product(loader, "defender-endpoint")
    assert isinstance(mde, connectors.VersionedConnector)
    assert not isinstance(mde, NotebookConnector)


CURSOR_A_DAY_AHEAD = """import knots
from datetime import datetime, timedelta

items = knots.fetch("alerts_v2", since=knots.cursor())
times = [i["record"]["occurredAt"] for i in items if i["record"] is not None]
newest = datetime.fromisoformat(max(times).replace("Z", "+00:00"))
try:
    knots.advance((newest + timedelta(days=1)).isoformat())
except Exception:
    pass
"""


async def test_a_cursor_beyond_the_sealed_items_is_refused(
    tmp_path: Path, secrets_file: Path, engine: AsyncEngine
) -> None:
    root = write_capabilities(
        tmp_path / "capabilities",
        ["defender-xdr"],
        code={"bronze-defender-xdr": CURSOR_A_DAY_AHEAD},
    )
    world = fed_world(secrets_file, tmp_path)
    feed(world.sources)
    loader, runtime = notebook_loader(secrets_file, world.transport, root, engine)
    try:
        xdr = source(loader, "defender-xdr")
        with pytest.raises(Exception, match="cursor_ahead"):
            await xdr.fetch_events(SINCE)
    finally:
        await runtime.aclose()


async def test_a_tick_another_process_holds_delivers_the_sealed_values(
    tmp_path: Path, secrets_file: Path, engine: AsyncEngine
) -> None:
    """ND6: the kernel runs where its lease is; this process gets the holder's summary
    (ids, hashes, states) and reads the values back from their seals. The caller holds
    nothing, so its tick is a kernel call to the holder, which seals once."""
    root = write_capabilities(tmp_path / "capabilities", ["defender-xdr"])
    today_world, world = fed_world(secrets_file, tmp_path), fed_world(secrets_file, tmp_path)
    feed(today_world.sources)
    feed(world.sources)
    _, holder = notebook_loader(secrets_file, world.transport, root, engine, leases=engine)
    caller_loader, caller = notebook_loader(
        secrets_file, world.transport, root, engine, leases=engine
    )
    try:
        held = await holder.ensure_started()
        assert held is not None
        assert held.held() == ["intake:defender-xdr"]
        mine = await caller.ensure_started()
        assert mine is not None
        assert mine.held() == []
        today = content_loader(secrets_file, today_world.transport)
        expected = await source(today, "defender-xdr").fetch_events(SINCE)
        xdr = source(caller_loader, "defender-xdr")
        assert isinstance(xdr, NotebookConnector)
        with recording_seal() as recording:
            got = await xdr.fetch_events(SINCE)
        assert [e.model_dump() for e in got] == [e.model_dump() for e in expected]
        assert recording.tick is not None
        assert sorted(recording.tick.refs) == sorted(e.id for e in expected)
        sealed = await rows(engine, "SELECT count(*) AS n FROM bronze_events")
        assert sealed[0]["n"] == len(expected)
    finally:
        await caller.aclose()
        await holder.aclose()
