"""AN-043: an equivalence run of the PROD Gold version compares the stored Gold only once
it is that version's (``gold_commit_marks``, migration 0058).

Every demo reset logged a failed run of the PROD version right after its promotion and a
passing one a minute later, with the same version and the same Silver (knots-test,
2026-11-18: ticketing v1 194 of 198 differing, then 0 of 198). The run read the stored
Gold before the Gold runtime had committed the new version's: none after a first
promotion, the previous version's after a later one. These tests reproduce both and the
mark that closes them: the run waits for the version's own, complete Gold, also under
steady ingest, and fails with ``gold_not_current`` (nothing compared) when it never comes.
"""

import asyncio
import dataclasses
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.exc import SQLAlchemyError

from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.notebooks import EquivalenceRunStatus
from vibesoar_db import models as db
from vibesoar_worker.capability_data import equivalence
from vibesoar_worker.capability_data.catalog import GoldNotebook, StaticNotebooks
from vibesoar_worker.capability_data.equivalence import (
    GOLD_NOT_CURRENT,
    Consumer,
    RunResult,
    run_equivalence,
    stored_is_version,
)
from vibesoar_worker.capability_data.port import GoldPort
from vibesoar_worker.capability_data.settings import GoldSettings
from vibesoar_worker.capability_data.store import commit, version_sha256

from .conftest import (
    Sessions,
    add_gold_version,
    gold_notebook,
    needs_sandbox,
    signal,
    write_silver,
)
from .support import Worlds
from .test_equivalence import V1, V2, gold_alerts, job, legacy_alerts, no_loader

FLOW = "detection-gold"
FAST = GoldSettings(poll_seconds=0.05, equivalence_wait_seconds=20)
SHORT = GoldSettings(poll_seconds=0.05, equivalence_wait_seconds=0.5)


@pytest.fixture
def consumer() -> Iterator[Consumer]:
    registered = equivalence.register(
        Consumer("detection-correlation", Capability.DETECTION, legacy_alerts, gold_alerts)
    )
    yield registered
    equivalence.unregister(registered.name)


@pytest.fixture
async def v1_in_prod(owner: Sessions, sessions: Sessions) -> None:
    """Version 1 in PROD, three Silver signals, no Gold committed yet (the promotion just
    happened)."""
    await add_gold_version(owner, V1, version=1, status=FlowVersionStatus.IN_PROD)
    await write_silver(sessions, [signal(1), signal(2), signal(3, severity="low")])


def gold_port(sessions: Sessions, version: int, data: bytes) -> GoldPort:
    return GoldPort(
        capability=Capability.DETECTION,
        notebook_id="detection/gold",
        version=version,
        meta=GoldNotebook.load("detection/gold", version, data).meta,
        sessions=sessions,
        max_input_records=1000,
    )


async def project(port: GoldPort) -> GoldPort:
    """The test notebook's tick, emitted on ``port`` (one alert per Silver signal)."""
    for record in await port.read("silver.signals", None):
        await port.emit_record(
            "gold.detection.alerts",
            {
                "provider": "sentinel",
                "externalId": record["externalId"],
                "via": "sentinel",
                "title": record["title"],
                "severity": record["severity"],
                "occurredAt": record["observedAt"],
            },
            None,
        )
    return port


async def mark(owner: Sessions) -> db.GoldCommitMark | None:
    async with owner() as session:
        return await session.get(db.GoldCommitMark, Capability.DETECTION)


async def registered(owner: Sessions, version: int) -> str:
    """The hash ``flow_versions`` holds for ``detection/gold`` ``version`` (the session's
    database registers each version once, possibly from another test's bytes)."""
    async with owner() as session:
        found = await version_sha256(session, Capability.DETECTION, version)
    assert found is not None
    return found


async def failed_rows(owner: Sessions, run_ids: list[str]) -> int:
    async with owner() as session:
        found = await session.scalar(
            select(func.count())
            .select_from(db.GoldEquivalenceRunRow)
            .where(
                db.GoldEquivalenceRunRow.id.in_([uuid.UUID(r) for r in run_ids]),
                db.GoldEquivalenceRunRow.status == EquivalenceRunStatus.FAILED,
            )
        )
    return int(found or 0)


async def test_a_run_right_after_the_first_promotion_waits_for_the_versions_gold(
    consumer: Consumer, v1_in_prod: None, sessions: Sessions, owner: Sessions
) -> None:
    """The flip of the demo resets: before AN-043 this run failed with every output
    ``(missing)`` (3 compared, 3 differing) and the next one passed. Now it waits for the
    runtime's commit and passes, and no failed run is recorded."""
    del consumer, v1_in_prod
    first, second = job(), job()
    running = asyncio.create_task(run_equivalence(first, sessions, no_loader, settings=FAST))
    await asyncio.sleep(0.5)
    assert not running.done(), "the run waits while the version's Gold is not committed"
    runtimes_tick = await project(gold_port(sessions, 1, V1))
    await commit(sessions, runtimes_tick)
    result = await running
    assert (result.status, result.compared, result.differing) == (
        EquivalenceRunStatus.PASSED,
        3,
        0,
    ), result
    again = await run_equivalence(second, sessions, no_loader, settings=FAST)
    assert (again.status, again.compared, again.differing) == (result.status, 3, 0)
    assert await failed_rows(owner, [first.run_id, second.run_id]) == 0


async def test_without_the_versions_gold_the_run_fails_gold_not_current_comparing_nothing(
    consumer: Consumer, v1_in_prod: None, sessions: Sessions, owner: Sessions
) -> None:
    del consumer, v1_in_prod
    found = job()
    result = await run_equivalence(found, sessions, no_loader, settings=SHORT)
    assert (result.status, result.code) == (EquivalenceRunStatus.FAILED, GOLD_NOT_CURRENT)
    assert (result.compared, result.differing, result.differing_consumers) == (0, 0, ())
    assert result.consumers == ("detection-correlation",)
    async with owner() as session:
        row = await session.get(db.GoldEquivalenceRunRow, uuid.UUID(found.run_id))
    assert row is not None
    assert (row.status, row.compared, row.differing) == (EquivalenceRunStatus.FAILED, 0, 0)


async def _promote_v2(owner: Sessions) -> None:
    """A later promotion: the previous version's Gold is never the new one's evidence."""
    await add_gold_version(owner, V2, version=2, status=FlowVersionStatus.IN_TEST)
    now = datetime.now(UTC)
    async with owner() as session, session.begin():
        session.add(
            db.FlowRun(
                flow_id=FLOW,
                version=2,
                environment=RunEnvironment.TEST,
                started_at=now,
                ended_at=now,
                status=FlowRunStatus.SUCCEEDED,
                input_count=1,
                output_count=1,
                rejected_count=0,
            )
        )
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.flow_id == FLOW, db.FlowVersion.version == 1)
            .values(status=FlowVersionStatus.RETIRED, environment=FlowEnvironment.NONE)
        )
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.flow_id == FLOW, db.FlowVersion.version == 2)
            .values(
                status=FlowVersionStatus.IN_PROD,
                environment=FlowEnvironment.PROD,
                promoted_by="admin2",
                promoted_at=now,
            )
        )


async def _back_to_v1(owner: Sessions) -> None:
    """The session's database is shared: version 1 in PROD, version 2 in TEST again."""
    async with owner() as session, session.begin():
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.flow_id == FLOW, db.FlowVersion.version == 2)
            .values(
                status=FlowVersionStatus.IN_TEST,
                environment=FlowEnvironment.TEST,
                promoted_by=None,
                promoted_at=None,
            )
        )
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.flow_id == FLOW, db.FlowVersion.version == 1)
            .values(status=FlowVersionStatus.IN_PROD, environment=FlowEnvironment.PROD)
        )


@pytest.fixture
async def v2_promoted(v1_in_prod: None, sessions: Sessions, owner: Sessions) -> AsyncIterator[None]:
    """Version 1's Gold committed and caught up, then version 2 promoted (same output)."""
    del v1_in_prod
    await commit(sessions, await project(gold_port(sessions, 1, V1)))
    await _promote_v2(owner)
    try:
        yield
    finally:
        await _back_to_v1(owner)


async def _commit_v2s_first_bootstrap_chunk(sessions: Sessions) -> None:
    """Committed with more to read: not caught up yet."""
    chunk = await project(gold_port(sessions, 2, V2))
    chunk.more = True
    await commit(sessions, chunk)


async def _commit_v2_complete_from_another_notebook(sessions: Sessions) -> None:
    await commit(sessions, await project(gold_port(sessions, 2, V2)), notebook_sha256="f" * 64)


async def _commit_v2s_own_complete_tick(sessions: Sessions) -> None:
    await commit(sessions, await project(gold_port(sessions, 2, V2)))


async def test_a_new_versions_run_never_passes_on_the_previous_versions_gold(
    consumer: Consumer, v2_promoted: None, sessions: Sessions, owner: Sessions
) -> None:
    """Before AN-043 the run of version 2 passed at once: it compared version 1's stored
    Gold (the outputs agree) and became version 2's evidence. Now it passes only after a
    commit of version 2, with version 2's hash, that left nothing more to read."""
    del consumer, v2_promoted
    runs: list[RunResult] = []

    async def attempt() -> RunResult:
        result = await run_equivalence(job(version=2), sessions, no_loader, settings=SHORT)
        runs.append(result)
        return result

    stored = await mark(owner)
    assert stored is not None
    assert stored.notebook_version == 1
    assert (await attempt()).code == GOLD_NOT_CURRENT, "version 1's Gold is no evidence"

    await _commit_v2s_first_bootstrap_chunk(sessions)
    stored = await mark(owner)
    assert stored is not None
    assert (stored.notebook_version, stored.caught_up_at) == (2, None)
    assert (await attempt()).code == GOLD_NOT_CURRENT

    await _commit_v2_complete_from_another_notebook(sessions)
    assert (await attempt()).code == GOLD_NOT_CURRENT

    await _commit_v2s_own_complete_tick(sessions)
    stored = await mark(owner)
    assert stored is not None
    assert (stored.notebook_version, stored.notebook_sha256) == (2, await registered(owner, 2))
    assert stored.caught_up_at is not None
    final = await attempt()
    assert (final.status, final.compared, final.differing) == (EquivalenceRunStatus.PASSED, 3, 0)
    assert all(r.compared == 0 for r in runs[:-1]), "nothing compared on another's Gold"


async def test_a_run_whose_version_is_rolled_back_while_it_waits_fails_version_mismatch(
    consumer: Consumer, v2_promoted: None, sessions: Sessions, owner: Sessions
) -> None:
    del consumer, v2_promoted
    running = asyncio.create_task(
        run_equivalence(job(version=2), sessions, no_loader, settings=FAST)
    )
    await asyncio.sleep(0.3)
    await _back_to_v1(owner)
    result = await running
    assert (result.status, result.code, result.compared) == (
        EquivalenceRunStatus.FAILED,
        equivalence.VERSION_MISMATCH,
        0,
    )


async def test_the_mark_is_written_with_the_records_and_a_failed_commit_writes_neither(
    v1_in_prod: None, sessions: Sessions, owner: Sessions
) -> None:
    """A mark the database refuses (not a hash) rolls back the records of its transaction;
    a record the database refuses (a key over the column's length) writes no mark. A tick
    that emitted nothing still commits its mark; one that left more keeps the version's
    last caught-up time."""
    del v1_in_prod
    port = await project(gold_port(sessions, 1, V1))
    with pytest.raises(SQLAlchemyError):
        await commit(sessions, port, notebook_sha256="not-a-hash")
    broken = await project(gold_port(sessions, 1, V1))
    broken.prepared.append(dataclasses.replace(broken.prepared[0], key="k" * 600))
    with pytest.raises(SQLAlchemyError):
        await commit(sessions, broken)
    async with owner() as session:
        assert await session.scalar(select(func.count()).select_from(db.GoldRecord)) == 0
    assert await mark(owner) is None

    await commit(sessions, port)
    async with owner() as session:
        assert await session.scalar(select(func.count()).select_from(db.GoldRecord)) == 3
    stored = await mark(owner)
    assert stored is not None
    assert (stored.notebook_version, stored.notebook_sha256) == (1, await registered(owner, 1))
    assert stored.caught_up_at is not None
    assert stored.caught_up_at <= stored.committed_at

    before = stored.caught_up_at
    empty = gold_port(sessions, 1, V1)
    empty.more = True
    await commit(sessions, empty)
    kept = await mark(owner)
    assert kept is not None
    assert kept.caught_up_at == before
    assert kept.committed_at >= stored.committed_at


@needs_sandbox
async def test_the_promotion_on_the_real_runtime_then_a_run_passes_without_a_failed_one(
    consumer: Consumer,
    v1_in_prod: None,
    worlds: Worlds,
    sessions: Sessions,
    owner: Sessions,
) -> None:
    """The demo reset's order on a real Gold runtime: the runtime learns of version 1 (the
    promotion, as the host's next poll reads it) and the run is asked for at once, before
    the kernel started or ticked."""
    del consumer, v1_in_prod
    source = StaticNotebooks(gold=[])
    world = await worlds.start(source)
    source.gold = [gold_notebook()]
    found = job()
    result = await run_equivalence(found, sessions, no_loader, settings=FAST)
    assert world.written(), "the run compared after the runtime's commit"
    assert (result.status, result.compared, result.differing) == (
        EquivalenceRunStatus.PASSED,
        3,
        0,
    ), result
    assert await failed_rows(owner, [found.run_id]) == 0


@needs_sandbox
async def test_under_steady_ingest_the_mark_is_caught_up_within_the_wait(
    v1_in_prod: None, worlds: Worlds, sessions: Sessions
) -> None:
    """Signals arrive on every tick (a ``changes`` input bootstrapping two records a tick):
    the version's mark still reaches ``caught_up_at`` well within the run's wait, so the
    gate never stalls on a busy host."""
    del v1_in_prod
    changes = gold_notebook(read="changes")
    world = await worlds.start(
        StaticNotebooks(gold=[changes]),
        settings=GoldSettings(debounce_ms=100, poll_seconds=0.2, chunk_records=2),
    )
    stop = asyncio.Event()

    async def ingest() -> None:
        n = 10
        while not stop.is_set():
            await write_silver(sessions, [signal(n)])
            n += 1
            await asyncio.sleep(0.1)

    feeding = asyncio.create_task(ingest())
    try:
        caught_up = False

        async def check() -> None:
            nonlocal caught_up
            async with sessions() as session, session.begin():
                caught_up = await stored_is_version(
                    session, Capability.DETECTION, 1, changes.spec.sha256
                )

        deadline = asyncio.get_running_loop().time() + FAST.equivalence_wait_seconds
        while not caught_up:
            assert asyncio.get_running_loop().time() < deadline, "never caught up"
            await check()
            await asyncio.sleep(0.1)
        assert world.written(), "committed while signals kept arriving"
    finally:
        stop.set()
        await feeding


@needs_sandbox
async def test_under_steady_ingest_a_run_is_never_gold_not_current(
    consumer: Consumer,
    v1_in_prod: None,
    worlds: Worlds,
    sessions: Sessions,
    owner: Sessions,
) -> None:
    """The PROD version on the real runtime while signals keep arriving: the run's wait
    ends (the outputs may still differ while Silver moves: the retry for filling reads),
    and once the ingest pauses the same version passes."""
    del consumer, v1_in_prod
    await worlds.gold()
    stop = asyncio.Event()
    written = [3]

    async def ingest() -> None:
        while not stop.is_set():
            written[0] += 1
            await write_silver(sessions, [signal(written[0])])
            await asyncio.sleep(0.1)

    feeding = asyncio.create_task(ingest())
    try:
        busy = await run_equivalence(job(), sessions, no_loader, settings=FAST)
        assert busy.code is None, busy
        assert busy.compared > 0
    finally:
        stop.set()
        await feeding

    async def stored() -> int:
        async with owner() as session:
            return int(await session.scalar(select(func.count()).select_from(db.GoldRecord)) or 0)

    deadline = asyncio.get_running_loop().time() + 10
    while await stored() < written[0]:
        assert asyncio.get_running_loop().time() < deadline, "Gold never took the last signal"
        await asyncio.sleep(0.1)
    calm = await run_equivalence(job(), sessions, no_loader, settings=FAST)
    assert (calm.status, calm.compared, calm.differing) == (
        EquivalenceRunStatus.PASSED,
        written[0],
        0,
    ), calm
