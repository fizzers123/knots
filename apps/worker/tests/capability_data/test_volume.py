"""Gold at bank volume (ND11a, NB-035), end to end on a kernel host: an input that reads
``changes`` bootstraps once in bounded chunks and then takes only the Silver records
committed since its last committed tick, in commit order; a Silver commit that lands
during a tick is taken by the next one, exactly once; a failed tick keeps its watermark; a
new version bootstraps again; a ``window`` input reads only its window and Gold outside it
stays; the port reads the capability's own Gold by key. Real sandboxed kernels, a scratch
database."""

import asyncio
import time
from datetime import datetime, timedelta

import pytest

from vibesoar_contracts.enums import Capability
from vibesoar_layers.datasets import RecordWrite
from vibesoar_worker.capability_data.catalog import StaticNotebooks
from vibesoar_worker.capability_data.notify import SilverChange, notify_silver_changed
from vibesoar_worker.capability_data.port import GoldPort
from vibesoar_worker.capability_data.runtime import GoldState, GoldTickResult, GoldTickStatus
from vibesoar_worker.capability_data.settings import GoldSettings
from vibesoar_worker.kernels.tick import JsonObject, PortRefusedError

from .conftest import (
    PROJECT,
    SILVER_WRITER,
    SOURCE,
    T0,
    Sessions,
    gold_notebook,
    gold_records,
    needs_sandbox,
    signal,
    write_silver,
)
from .support import World, Worlds, until

pytestmark = needs_sandbox

SLOW = "total = 0\nfor n in range(4_000_000):\n    total += n\n"
"""About 0.2 s of busy work, after the tick read and emitted."""


def written(world: World, since: int = 0) -> list[GoldTickResult]:
    return [r for r in world.results[since:] if r.status is GoldTickStatus.WRITTEN]


async def bootstrapped(world: World, since: int = 0) -> None:
    """Until the bootstrap is through: a written tick with nothing more to read."""
    await until(lambda: any(not r.more for r in written(world, since)), 30)


async def stored(owner: Sessions, external_id: str, seconds: float = 15.0) -> None:
    deadline = time.monotonic() + seconds
    while external_id not in await gold_records(owner):
        if time.monotonic() > deadline:
            raise AssertionError("the Gold record never came")
        await asyncio.sleep(0.02)


def settings(chunk: int = 5000) -> GoldSettings:
    return GoldSettings(debounce_ms=200, poll_seconds=0.2, chunk_records=chunk)


def idle(world: World, state: GoldState) -> bool:
    """No tick due, waiting for a retry or running, and the debounce window of the last one
    over: the next Silver change ticks at once, and no tick left over from before (the
    catch-up of the lease, a late notification) is counted as the next one (AN-121)."""
    finished = sum(1 for r in world.results if r.status is not GoldTickStatus.NOT_RUN)
    window_over = (
        state.last_start is None
        or world.clock() >= state.last_start + world.runtime.settings.debounce_seconds
    )
    return (
        not state.dirty
        and not state.wake.is_set()
        and state.retry_at is None
        and state.ticks == finished
        and window_over
    )


async def settled(world: World) -> None:
    """Until the detection Gold kernel is idle."""
    state = detection_state(world)
    await until(lambda: idle(world, state), 30)


def detection_state(world: World) -> GoldState:
    state = world.runtime.state(Capability.DETECTION)
    assert state is not None
    return state


def watch_reads(monkeypatch: pytest.MonkeyPatch) -> asyncio.Event:
    """Set once a Gold tick has read an input, from the moment it is cleared."""
    done = asyncio.Event()
    original = GoldPort.read

    async def read(port: GoldPort, dataset: str, source: str | None) -> list[JsonObject]:
        found = await original(port, dataset, source)
        done.set()
        return found

    monkeypatch.setattr(GoldPort, "read", read)
    return done


async def test_changes_bootstrap_once_in_chunks_then_follow_the_commits(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    await write_silver(sessions, [signal(n) for n in range(10)])
    world = await worlds.start(
        StaticNotebooks(gold=[gold_notebook(read="changes")]), settings=settings(chunk=3)
    )
    await bootstrapped(world)
    chunks = [r for r in written(world) if r.bootstrap]
    assert len(chunks) >= 4, "10 records at 3 a tick"
    assert max(r.records_read for r in chunks) <= 3, "every chunk is bounded"
    assert len(await gold_records(owner)) == 10
    seen = len(world.results)
    await write_silver(sessions, [signal(10)])
    await stored(owner, "sig-10")
    after = [r for r in written(world, seen) if r.records_read]
    assert after[0].records_read == 1, "only the change, not the store"
    assert not after[0].bootstrap
    assert len(await gold_records(owner)) == 11


async def test_a_silver_commit_landing_during_a_tick_is_taken_by_the_next_exactly_once(
    worlds: Worlds, sessions: Sessions, owner: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The write is in flight when a tick starts; the slow tick runs while the write
    commits. The test waits for the events, not for wall-clock guesses: the runtime idle
    before the write, the tick's read before the commit (AN-121)."""
    world = await worlds.start(
        StaticNotebooks(gold=[gold_notebook(PROJECT + SLOW, read="changes")]),
        settings=settings(),
    )
    await bootstrapped(world)
    await write_silver(sessions, [signal(1)])
    await stored(owner, "sig-1")
    await settled(world)
    seen = len(world.results)
    tick_read = watch_reads(monkeypatch)
    prepared, _ = SILVER_WRITER.prepare_all(
        [RecordWrite("silver.signals", signal(2), observed_at=T0 + timedelta(seconds=2))]
    )
    async with sessions() as late, late.begin():
        await SILVER_WRITER.write(late, prepared)
        await notify_silver_changed(late, [SilverChange("signals", SOURCE)])
        tick_read.clear()
        world.runtime.silver_changed(SilverChange("signals", SOURCE))
        async with asyncio.timeout(30):
            await tick_read.wait()
    first = await world.next_result() if len(world.results) == seen else world.results[seen]
    assert first.status is GoldTickStatus.WRITTEN
    await stored(owner, "sig-2")
    assert sorted(await gold_records(owner)) == ["sig-1", "sig-2"]
    await asyncio.sleep(0.5)
    await settled(world)
    reads = [r.records_read for r in written(world, seen)]
    assert sum(reads) == 1, f"sig-2 is read exactly once: {reads}"
    assert first.records_read == 0, "the tick that ran during the commit could not see it"


async def test_a_failed_tick_keeps_its_watermark_and_reads_the_change_again(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    world = await worlds.start(
        StaticNotebooks(gold=[gold_notebook(read="changes")]), settings=settings()
    )
    await bootstrapped(world)
    await settled(world)
    seen = len(world.results)
    await write_silver(sessions, [signal(1, title="FAIL")])
    assert (await world.next_result()).status is GoldTickStatus.FAILED
    await write_silver(sessions, [{**signal(1), "observedAt": signal(5)["observedAt"]}])
    await stored(owner, "sig-1")
    retried = [r for r in world.results[seen:] if r.status is GoldTickStatus.WRITTEN]
    assert retried
    assert retried[0].records_read == 1


async def test_a_new_version_bootstraps_its_changes_again(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    await write_silver(sessions, [signal(n) for n in range(4)])
    source = StaticNotebooks(gold=[gold_notebook(read="changes")])
    world = await worlds.start(source, settings=settings())
    await bootstrapped(world)
    seen = len(world.results)
    upper = PROJECT.replace('"title": title,', '"title": title.upper(),')
    source.gold = [gold_notebook(upper, version=2, read="changes")]
    await until(
        lambda: any(
            r.version == 2 and r.bootstrap and r.records_read == 4 for r in written(world, seen)
        ),
        15,
    )
    assert {r["title"] for r in (await gold_records(owner)).values()} == {"SUSPICIOUS SIGN-IN"}


async def test_a_window_reads_only_its_window_and_keeps_the_gold_outside(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    now = T0 + timedelta(minutes=10)
    one_a_minute_from_t0_to_t0_plus_9_min = [signal(60 * n) for n in range(10)]
    await write_silver(sessions, one_a_minute_from_t0_to_t0_plus_9_min)

    def clock() -> datetime:
        return current

    current = now
    world = await worlds.start(
        StaticNotebooks(gold=[gold_notebook(read="window", window="PT5M")]),
        settings=settings(),
        now=clock,
    )
    await until(lambda: bool(written(world)))
    first = written(world)[0]
    assert first.records_read == 5, "observed at T0+5 min to T0+9 min"
    assert sorted(await gold_records(owner)) == [f"sig-{60 * n}" for n in range(5, 10)]
    await settled(world)
    current = now + timedelta(minutes=3)
    seen = len(world.results)
    world.runtime.silver_changed(None)
    await until(lambda: bool(written(world, seen)))
    assert written(world, seen)[0].records_read == 2
    assert len(await gold_records(owner)) == 5, "Gold outside the window is kept"


async def test_the_port_reads_the_capabilitys_own_gold_by_key(
    sessions: Sessions, owner: Sessions
) -> None:
    from vibesoar_worker.capability_data.store import commit

    notebook = gold_notebook(read="changes")
    port = GoldPort(
        capability=Capability.DETECTION,
        notebook_id="detection/gold",
        version=1,
        meta=notebook.meta,
        sessions=sessions,
        max_input_records=100,
    )
    alert = {
        "provider": "sentinel",
        "externalId": "sig-1",
        "via": "sentinel",
        "title": "Known",
        "severity": "high",
        "occurredAt": signal(1)["observedAt"],
    }
    assert await port.emit_record("gold.detection.alerts", alert, None)
    await commit(sessions, port)
    found = await port.gold_records(
        "gold.detection.alerts",
        [{"provider": "sentinel", "externalId": "sig-1"}, {"provider": "x-1", "externalId": "x"}],
    )
    assert found[0] is not None
    assert found[0]["title"] == "Known"
    assert found[1] is None
    with pytest.raises(PortRefusedError) as refused:
        await port.gold_records("gold.detection.alerts", [{"externalId": "sig-1"}])
    assert refused.value.code == "key_invalid"
    with pytest.raises(PortRefusedError) as undeclared:
        await port.gold_records(
            "gold.detection.indicators", [{"sourceId": "x", "entityId": "ip:1"}]
        )
    assert undeclared.value.code == "output_undeclared"
    del owner
