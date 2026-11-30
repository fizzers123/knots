"""The host side of batched emits and own Gold (NB-035) through a real Gold kernel: a tick's
records reach the port in one ``emit_records`` round trip, each accepted or refused on its
own, and ``knots.gold_records`` reads the stored Gold by key. Runs once the kernel host
announces the calls in ``hello`` (``features``; the host side is NB-014's ``kernels``)."""

import asyncio

import pytest

from vibesoar_worker.capability_data.catalog import StaticNotebooks
from vibesoar_worker.capability_data.runtime import GoldTickStatus

from .conftest import (
    PROJECT,
    Sessions,
    gold_notebook,
    gold_records,
    needs_sandbox,
    signal,
    write_silver,
)
from .support import Worlds, until

HOST_BATCHES = "features" in gold_notebook().spec.hello()
pytestmark = [
    needs_sandbox,
    pytest.mark.skipif(
        not HOST_BATCHES, reason="the kernel host does not announce emit_records yet (NB-014)"
    ),
]

FLAGS = (
    PROJECT
    + """
flags = knots.flush()
assert all(flags) or len(flags) == 0, "flags per record"
"""
)
LOOKUP = """import knots

for signal in knots.read("silver.signals"):
    before = knots.gold_record(
        "gold.detection.alerts", {"provider": "sentinel", "externalId": signal["externalId"]}
    )
    title = "again" if before is not None else "first"
    knots.emit(
        "gold.detection.alerts",
        {
            "provider": "sentinel",
            "externalId": signal["externalId"],
            "via": "sentinel",
            "title": title,
            "severity": signal["severity"],
            "occurredAt": signal["observedAt"],
        },
    )
"""


async def test_a_ticks_records_arrive_in_one_batch_each_accepted_on_its_own(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    world = await worlds.start(StaticNotebooks(gold=[gold_notebook(read="changes")]))
    await until(lambda: any(not r.more for r in world.results), 30)
    seen = len(world.results)
    await write_silver(sessions, [signal(n) for n in range(300)] + [signal(300, title="BAD")])
    await until(lambda: any(r.refused for r in world.results[seen:]), 15)
    result = next(r for r in world.results[seen:] if r.refused)
    assert result.status is GoldTickStatus.WRITTEN
    assert result.refused == 1
    assert len(await gold_records(owner)) == 300


async def test_a_gold_notebook_reads_its_own_records_by_key(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    """Every tick after the first finds the record the first one wrote."""
    world = await worlds.start(StaticNotebooks(gold=[gold_notebook(LOOKUP)]))
    await write_silver(sessions, [signal(1)])
    for _ in range(50):
        if (await gold_records(owner)).get("sig-1", {}).get("title") == "again":
            break
        world.runtime.silver_changed(None)
        await asyncio.sleep(0.3)
    assert (await gold_records(owner))["sig-1"]["title"] == "again"
    reports = [
        r.report.by_dataset["alerts"] for r in world.results if r.report and r.report.written
    ]
    assert reports[:2] == [(1, 0, 0), (0, 1, 0)], "inserted as first, updated as again"
