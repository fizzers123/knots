"""AN-104: one job per record canary, so no single job of the main loop holds the kernel
starts of every record canary.

On a scratch database with procrastinate's schema and a real worker (concurrency 1, as the
main loop runs):

- the advance is the last job the worker fetches, below the action runs (AN-101), the jobs
  a person waits for and the periodic work;
- the watch never advances a record canary itself; a second deferral for a waiting run adds
  no job, and two jobs of one run never run at once;
- a failing, failed or stalled job frees its lock and the next watch defers the canary again;
- the existing record canary scenarios give byte for byte the same run rows, outbox events
  and audit records through their jobs as through the watch's sequential advance before;
- the demo's PROD record set (``serial``) with kernel starts of the measured length: no
  canary job is longer than :data:`JOB_BUDGET_SECONDS`, though all of them together are.
"""

import asyncio
import json
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final

import procrastinate
import psycopg
import pytest
from procrastinate import JobContext
from procrastinate.jobs import DEFAULT_PRIORITY, Job, Status
from procrastinate.worker import Worker
from pydantic import JsonValue, TypeAdapter
from sqlalchemy import select, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from vibesoar_api.kernel.queue import ACTION_RUN_PRIORITY, PERSON_WAITS_PRIORITY
from vibesoar_audit.writer import append_all
from vibesoar_contracts.content_tests import AUDIT_CANARY_RUN, CanaryRunStatus, CanaryTrigger
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import FlowStage, FlowVersionStatus
from vibesoar_db import models as db
from vibesoar_db.rls import system_sessions
from vibesoar_layers.datasets import PreparedRecord
from vibesoar_worker.app import app as worker_app
from vibesoar_worker.canary import records, runtime, tasks
from vibesoar_worker.canary.definitions import CanaryDefinition
from vibesoar_worker.canary.records import CanaryGoldPort, Produced, RecordProducer
from vibesoar_worker.canary.runner import CanaryRunner, CanarySettings
from vibesoar_worker.canary.service import CanaryService
from vibesoar_worker.capability_data.catalog import GoldNotebook
from vibesoar_worker.silver_records.batch import SilverBatch
from vibesoar_worker.silver_records.catalog import RecordNotebook
from vibesoar_worker.stalled_jobs import IDEMPOTENT_TASKS, Outcome, recover

from .conftest import RESET, Deferrals, Sessions, add_flow_version
from .test_record_canaries import (
    CATALOG,
    CallerInjector,
    StaticSources,
    World,
    as_notebook,
    definition,
    emits_nothing,
    gold_notebook,
    needs_sandbox,
    record_notebook,
)

JOB_BUDGET_SECONDS: Final = 5.0
"""AN-104's acceptance bound for one job of the main loop."""
SILVER_KERNEL_SECONDS: Final = 2.0
"""A Silver run in a fresh sandboxed kernel: 0.61 to 0.98 s measured on the PC on the demo's
PROD set; knots-test's watch took twice the PC's (26 s against 12.5 s), so twice the PC's
longest."""
GOLD_KERNEL_SECONDS: Final = 0.2
"""A Gold kernel start and tick: 0.05 to 0.10 s on the PC, twice the longest."""
TICK_SECONDS: Final = 0.5
"""A testing tick of a running, leased intake kernel (no start): not measurable without the
mock world, so an assumption above any local events read."""
ROUNDS: Final = 60
TAXII_CTI_FLOW: Final = "detection--silver-taxii-cti"
TAXII_CTI_ERROR: Final = "silver_recorded: silver not run (instance_not_configured)"
"""The TAXII Silver version takes its instance's parameters from the configuration in force
(AN-038); the scratch database has no ``taxii-cti`` instance, so its canary could not run, as
through the watch's sequential advance before."""
JsonList = TypeAdapter(list[JsonValue])


def record_canaries() -> list[CanaryDefinition]:
    return [d for d in CATALOG.canaries if d.is_record]


def silver_sources(canaries: Sequence[CanaryDefinition]) -> set[str]:
    return {d.source_id for d in canaries if d.source_id} | {
        b.source_id for d in canaries for b in d.synthetic
    }


@pytest.fixture
def psycopg_url(database_url: str) -> str:
    return make_url(database_url).set(drivername="postgresql").render_as_string(hide_password=False)


def clear_jobs(conninfo: str) -> None:
    with psycopg.connect(conninfo, autocommit=True) as connection:
        connection.execute("DELETE FROM procrastinate_jobs")
        connection.execute("DELETE FROM procrastinate_workers")


@pytest.fixture
async def queue_app(
    psycopg_url: str, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[procrastinate.App]:
    """The worker's app on the scratch database, without its periodic tasks: each test
    defers the watch itself."""
    monkeypatch.setattr(worker_app.periodic_registry, "periodic_tasks", {})
    clear_jobs(psycopg_url)
    with worker_app.replace_connector(procrastinate.PsycopgConnector(conninfo=psycopg_url)):
        async with worker_app.open_async():
            yield worker_app
    clear_jobs(psycopg_url)


def build_world(sessions: Sessions, sources: StaticSources, producer: RecordProducer) -> World:
    injector = CallerInjector(sources.sessions, sources)
    runner = CanaryRunner(
        sessions,
        injector,
        catalog=CATALOG,
        settings=CanarySettings(timeout_seconds=60),
        connector_source="notebooks",
        records=producer,
    )
    return World(runner, sources, injector, sources.sessions)


@pytest.fixture
def records_world(sessions: Sessions) -> World:
    system = system_sessions(sessions.kw["bind"])
    sources = StaticSources(system)
    return build_world(sessions, sources, RecordProducer(system, sources))


@pytest.fixture
def wired(records_world: World) -> Iterator[CanaryService]:
    service = CanaryService(records_world.runner.sessions, records_world.runner)
    runtime.configure(service)
    yield service
    runtime.configure(None)


@dataclass
class JobClock:
    """A worker middleware: how long each job ran, by task."""

    durations: list[tuple[str, float]] = field(default_factory=list)

    async def __call__(
        self, call_next: Callable[[], Awaitable[object]], context: JobContext, worker: Worker
    ) -> object:
        del worker
        started = time.monotonic()
        try:
            return await call_next()
        finally:
            name = context.job.task_name if context.job is not None else ""
            self.durations.append((name, time.monotonic() - started))

    def of(self, task_name: str) -> list[float]:
        return [seconds for name, seconds in self.durations if name == task_name]


async def drain(app: procrastinate.App, clock: JobClock | None = None) -> None:
    await app.run_worker_async(
        queues=[tasks.QUEUE],
        wait=False,
        install_signal_handlers=False,
        listen_notify=False,
        worker_middleware=[clock if clock is not None else JobClock()],
    )


async def one_watch(app: procrastinate.App, clock: JobClock | None = None) -> None:
    """The periodic watch's job, then every job it deferred, as the main loop runs them."""
    await app.configure_task(name=tasks.WATCH_TASK).defer_async(timestamp=0)
    await drain(app, clock)


async def status_of(owner: Sessions, run_id: uuid.UUID) -> CanaryRunStatus:
    async with owner() as session:
        row = await session.get(db.CanaryRun, run_id, populate_existing=True)
        assert row is not None
        return row.status


async def lock_jobs(app: procrastinate.App, run_id: uuid.UUID) -> list[Job]:
    return list(await app.job_manager.list_jobs_async(queueing_lock=tasks.advance_lock(run_id)))


async def tick_canary(world: World, owner: Sessions) -> uuid.UUID:
    """``silver-anyrun``: a testing tick canary started and waiting for its first advance."""
    found = definition("silver-anyrun")
    await add_flow_version(
        owner, found.flow_id or "", 1, status=FlowVersionStatus.IN_PROD, source_id="anyrun"
    )
    world.sources.silvers["anyrun"] = record_notebook("anyrun")
    world.injector.read = False
    return await world.runner.start(found, CanaryTrigger.PROMOTION, version=1)


def test_canary_advances_come_after_every_other_job_of_the_worker() -> None:
    others = [task for name, task in worker_app.tasks.items() if name != tasks.ADVANCE_TASK]
    assert others
    assert tasks.advance_canary.priority == tasks.ADVANCE_PRIORITY
    assert min(task.priority for task in others) > tasks.ADVANCE_PRIORITY
    assert tasks.ADVANCE_PRIORITY < DEFAULT_PRIORITY < PERSON_WAITS_PRIORITY
    assert PERSON_WAITS_PRIORITY < ACTION_RUN_PRIORITY
    scheduled = {p.task.name for p in worker_app.periodic_registry.periodic_tasks.values()}
    assert tasks.ADVANCE_TASK not in scheduled
    assert (tasks.advance_canary.queue, tasks.advance_canary.name) == (
        tasks.QUEUE,
        tasks.ADVANCE_TASK,
    )


async def test_the_watch_defers_a_record_canary_and_never_advances_it_itself(
    records_world: World, owner: Sessions
) -> None:
    run_id = await tick_canary(records_world, owner)
    service = CanaryService(records_world.runner.sessions, records_world.runner)
    deferrals = Deferrals()

    await service.watch(deferrals)

    assert deferrals.run_ids == [run_id]
    assert records_world.sources.ticks == [], "no testing tick in the watch"
    assert await status_of(owner, run_id) is CanaryRunStatus.RUNNING


async def test_two_deferrals_for_one_waiting_run_add_no_second_job(
    queue_app: procrastinate.App,
) -> None:
    run_id = uuid.uuid4()

    assert await tasks.defer_advance(run_id) is True
    assert await tasks.defer_advance(run_id) is False

    [job] = await lock_jobs(queue_app, run_id)
    assert (job.task_name, job.priority, job.lock, job.status) == (
        tasks.ADVANCE_TASK,
        tasks.ADVANCE_PRIORITY,
        tasks.advance_lock(run_id),
        Status.TODO.value,
    )
    assert job.task_kwargs == {"run_id": str(run_id)}


async def test_two_jobs_of_one_run_never_run_at_once(queue_app: procrastinate.App) -> None:
    run_id = uuid.uuid4()
    manager = queue_app.job_manager
    first_worker = await manager.register_worker()
    second_worker = await manager.register_worker()
    await tasks.defer_advance(run_id)
    running = await manager.fetch_job(queues=[tasks.QUEUE], worker_id=first_worker)
    assert running is not None

    assert await tasks.defer_advance(run_id) is True, "one may wait behind the running job"
    assert await manager.fetch_job(queues=[tasks.QUEUE], worker_id=second_worker) is None

    await manager.finish_job(running, status=Status.SUCCEEDED, delete_job=False)
    after = await manager.fetch_job(queues=[tasks.QUEUE], worker_id=second_worker)
    assert after is not None
    assert after.queueing_lock == tasks.advance_lock(run_id)


async def test_a_failing_advance_ends_its_job_and_the_next_watch_defers_it_again(
    queue_app: procrastinate.App,
    records_world: World,
    wired: CanaryService,
    owner: Sessions,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_id = await tick_canary(records_world, owner)

    async def broken(run: uuid.UUID) -> None:
        del run
        raise RuntimeError

    monkeypatch.setattr(records_world.runner, "advance", broken)
    await one_watch(queue_app)

    [job] = await lock_jobs(queue_app, run_id)
    assert job.status == Status.SUCCEEDED.value, "logged by type, the job ended"
    assert await status_of(owner, run_id) is CanaryRunStatus.RUNNING
    assert await tasks.defer_advance(run_id) is True, "the lock is free again"


async def test_a_failed_job_frees_its_lock_and_the_next_watch_defers_it_again(
    queue_app: procrastinate.App,
    records_world: World,
    wired: CanaryService,
    owner: Sessions,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_id = await tick_canary(records_world, owner)

    async def job_fails(run: uuid.UUID) -> None:
        del run
        raise RuntimeError

    advance = wired.advance
    monkeypatch.setattr(wired, "advance", job_fails)
    await one_watch(queue_app)
    [failed] = await lock_jobs(queue_app, run_id)
    assert failed.status == Status.FAILED.value

    monkeypatch.setattr(wired, "advance", advance)
    await one_watch(queue_app)

    jobs = await lock_jobs(queue_app, run_id)
    assert sorted(str(j.status) for j in jobs) == sorted(
        [Status.FAILED.value, Status.SUCCEEDED.value]
    )
    assert records_world.sources.ticks == ["anyrun"]
    assert await status_of(owner, run_id) is CanaryRunStatus.PASSED


async def test_a_stalled_job_is_failed_by_the_recovery_and_the_next_watch_defers_it_again(
    queue_app: procrastinate.App,
    records_world: World,
    wired: CanaryService,
    owner: Sessions,
    psycopg_url: str,
) -> None:
    """A dead worker left the advance ``doing``: FT-092 fails it like any task it does not
    list (it may have run a kernel half-way), which frees the lock."""
    assert tasks.ADVANCE_TASK not in IDEMPOTENT_TASKS
    run_id = await tick_canary(records_world, owner)
    manager = queue_app.job_manager
    dead = await manager.register_worker()
    await tasks.defer_advance(run_id)
    stalled = await manager.fetch_job(queues=[tasks.QUEUE], worker_id=dead)
    assert stalled is not None
    with psycopg.connect(psycopg_url, autocommit=True) as connection:
        connection.execute(
            "UPDATE procrastinate_workers SET last_heartbeat = now() - interval '1 minute' "
            "WHERE id = %s",
            (dead,),
        )
    assert await tasks.defer_advance(run_id) is True, "one waits behind the stalled job"
    assert await manager.fetch_job(queues=[tasks.QUEUE], worker_id=dead) is None

    [recovered] = await recover(manager)

    assert (recovered.task_name, recovered.outcome) == (tasks.ADVANCE_TASK, Outcome.FAILED)
    await drain(queue_app)
    assert await status_of(owner, run_id) is CanaryRunStatus.PASSED
    statuses = sorted(str(j.status) for j in await lock_jobs(queue_app, run_id))
    assert statuses == sorted([Status.FAILED.value, Status.SUCCEEDED.value])


@dataclass(frozen=True)
class Scenario:
    """One of ``test_record_canaries``' scenarios: its canary, the PROD version, and PROD as
    the test sets it."""

    canary_id: str
    version: int
    prepare: Callable[[World, Sessions], Awaitable[None]]
    timeout_seconds: float = 60


async def _silver_passes(world: World, owner: Sessions) -> None:
    await _in_prod(owner, "silver-defender-endpoint", 3)
    world.sources.silvers["defender-endpoint"] = record_notebook("defender-endpoint", 3)


async def _silver_makes_no_record(world: World, owner: Sessions) -> None:
    await _in_prod(owner, "silver-defender-endpoint", 2)
    world.sources.silvers["defender-endpoint"] = record_notebook(
        "defender-endpoint", 2, emits_nothing("defender-endpoint")
    )


async def _silver_off(world: World, owner: Sessions) -> None:
    await _in_prod(owner, "silver-defender-endpoint", 1)
    world.sources.silvers["defender-endpoint"] = "silver_off"


async def _testing_tick(world: World, owner: Sessions) -> None:
    await _in_prod(owner, "silver-anyrun", 1)
    world.sources.silvers["anyrun"] = record_notebook("anyrun")
    world.injector.read = False


async def _tick_cannot_run(world: World, owner: Sessions) -> None:
    await _testing_tick(world, owner)
    world.sources.tick_code = "kernel_elsewhere"


async def _gold_synthetic(world: World, owner: Sessions) -> None:
    await _in_prod(owner, "gold-firewall-policy", 4)
    world.sources.silvers["fortigate"] = record_notebook("fortigate", 7)
    world.sources.golds[Capability.FIREWALL_POLICY] = gold_notebook("firewall_policy", 4)


async def _gold_of_another_version(world: World, owner: Sessions) -> None:
    await _in_prod(owner, "gold-detection", 2)
    world.sources.silvers["defender-endpoint"] = record_notebook("defender-endpoint", 1)
    world.sources.golds[Capability.DETECTION] = gold_notebook("detection", 1)


async def _in_prod(owner: Sessions, canary_id: str, version: int) -> None:
    found = definition(canary_id)
    await add_flow_version(
        owner,
        found.flow_id or "",
        version,
        status=FlowVersionStatus.IN_PROD,
        source_id=found.source_id,
    )


SCENARIOS: Final = {
    "silver_passes": Scenario("silver-defender-endpoint", 3, _silver_passes),
    "silver_makes_no_record": Scenario("silver-defender-endpoint", 2, _silver_makes_no_record),
    "silver_off": Scenario("silver-defender-endpoint", 1, _silver_off),
    "testing_tick": Scenario("silver-anyrun", 1, _testing_tick),
    "tick_cannot_run": Scenario("silver-anyrun", 1, _tick_cannot_run),
    "gold_synthetic": Scenario("gold-firewall-policy", 4, _gold_synthetic),
    "gold_of_another_version": Scenario(
        "gold-detection", 2, _gold_of_another_version, timeout_seconds=2
    ),
}

VOLATILE: Final = frozenset(
    {
        "duration_ms",
        "durationMs",
        "started_at",
        "ended_at",
        "at",
        "occurredAt",
        "eventId",
        "outboxId",
    }
)
"""What differs between any two runs whatever schedules them: times, durations, and the
outbox's own id and event id that an audit record names."""


def _stable(value: JsonValue) -> JsonValue:
    if isinstance(value, dict):
        return {k: _stable(v) for k, v in sorted(value.items()) if k not in VOLATILE}
    if isinstance(value, list):
        return [_stable(v) for v in value]
    return value


def _bytes(rows: list[JsonValue], run_id: uuid.UUID, found: CanaryDefinition) -> bytes:
    """The rows as canonical JSON, the run's own ids named by their role."""
    encoded = json.dumps(_stable(rows), sort_keys=True, default=str)
    for index, signal in enumerate(found.signal_ids(run_id)):
        encoded = encoded.replace(signal, f"<signal-{index}>")
    for own, role in ((str(run_id), "<run>"), (run_id.hex, "<run>"), (run_id.hex[:12], "<run>")):
        encoded = encoded.replace(own, role)
    return encoded.encode()


async def evidence(owner: Sessions, run_id: uuid.UUID, found: CanaryDefinition) -> bytes:
    """The run row, the outbox events of the scenario and their audit records."""
    async with owner() as session, session.begin():
        first = int(await session.scalar(text("SELECT coalesce(max(seq), 0) FROM audit_log")) or 0)
        await session.run_sync(_append)
        run = await session.get(db.CanaryRun, run_id, populate_existing=True)
        assert run is not None
        events = await session.scalars(select(db.OutboxEvent).order_by(db.OutboxEvent.id))
        audit = await session.scalars(
            select(db.AuditRecord).where(db.AuditRecord.seq > first).order_by(db.AuditRecord.seq)
        )
        rows: list[JsonValue] = [
            JsonList.validate_python(
                [
                    run.flow_id,
                    run.version,
                    run.automation_id,
                    run.trigger.value,
                    run.status.value,
                    run.steps,
                    run.ticket_id,
                    run.error_summary,
                    run.registered_signal_ids,
                    run.canary_entity_ids,
                ]
            ),
            JsonList.validate_python(
                [
                    [e.event_type, e.aggregate_type, e.aggregate_id, e.actor_id, e.payload]
                    for e in events
                ]
            ),
            JsonList.validate_python(
                [[a.actor_id, a.action, a.resource, a.outcome, a.details] for a in audit]
            ),
        ]
    return _bytes(rows, run_id, found)


def _append(session: Session) -> None:
    append_all(session)


async def reset(owner: Sessions) -> None:
    async with owner() as session, session.begin():
        await session.execute(text("TRUNCATE canary_records"))
        for statement in RESET:
            await session.execute(text(statement))


async def sequential(world: World, owner: Sessions, run_id: uuid.UUID) -> None:
    """Before AN-104: the watch advanced every running canary in its own job."""
    for _ in range(ROUNDS):
        await world.runner.advance_all()
        if await status_of(owner, run_id) is not CanaryRunStatus.RUNNING:
            return
        await asyncio.sleep(0.1)
    pytest.fail("the canary did not finish")


async def through_jobs(app: procrastinate.App, owner: Sessions, run_id: uuid.UUID) -> None:
    for _ in range(ROUNDS):
        await one_watch(app)
        if await status_of(owner, run_id) is not CanaryRunStatus.RUNNING:
            return
        await asyncio.sleep(0.1)
    pytest.fail("the canary did not finish")


@needs_sandbox
@pytest.mark.parametrize("name", sorted(SCENARIOS))
async def test_a_record_canary_gives_the_same_verdict_evidence_and_audit_through_its_jobs(
    queue_app: procrastinate.App,
    records_world: World,
    wired: CanaryService,
    owner: Sessions,
    name: str,
) -> None:
    scenario = SCENARIOS[name]
    found = definition(scenario.canary_id)
    records_world.runner.settings = CanarySettings(timeout_seconds=scenario.timeout_seconds)
    seen: list[bytes] = []
    for path in ("sequential", "jobs"):
        await reset(owner)
        await scenario.prepare(records_world, owner)
        run_id = await records_world.runner.start(
            found, CanaryTrigger.PROMOTION, version=scenario.version
        )
        if path == "sequential":
            await sequential(records_world, owner, run_id)
        else:
            await through_jobs(queue_app, owner, run_id)
        seen.append(await evidence(owner, run_id, found))
        records_world.sources.ticks.clear()
        records_world.sources.tick_code = None
        records_world.injector.read = True

    before, after = seen
    assert after.decode() == before.decode()
    assert AUDIT_CANARY_RUN.encode() in after


async def _pad(started: float, seconds: float) -> None:
    await asyncio.sleep(max(0.0, seconds - (time.monotonic() - started)))


@dataclass
class PaddedSources(StaticSources):
    """A testing tick of :data:`TICK_SECONDS`."""

    async def events_tick(self, source: str, since: datetime) -> str | None:
        started = time.monotonic()
        code = await super().events_tick(source, since)
        await _pad(started, TICK_SECONDS)
        return code


@dataclass
class PaddedKernels(RecordProducer):
    """PROD's Silver version in the real sandbox, padded to :data:`SILVER_KERNEL_SECONDS`."""

    @staticmethod
    async def _run_silver(
        notebook: RecordNotebook, batch: SilverBatch
    ) -> list[PreparedRecord] | Produced:
        started = time.monotonic()
        produced = await RecordProducer._run_silver(notebook, batch)
        await _pad(started, SILVER_KERNEL_SECONDS)
        return produced


async def demo_prod_set(owner: Sessions, world: World) -> list[CanaryDefinition]:
    """Every record canary's subject live in PROD at version 1, as ``make demo-reset``
    leaves the demo with the switches at gold: the Silver record flows enabled, every Gold
    notebook's flow in PROD (never enabled, ND11)."""
    canaries = record_canaries()
    for source in silver_sources(canaries):
        world.sources.silvers[source] = record_notebook(source, 1)
    for capability in {
        Capability(d.notebook_id.partition("/")[0]) for d in canaries if d.is_gold and d.notebook_id
    }:
        world.sources.golds[capability] = gold_notebook(capability.value, 1)
    for found in canaries:
        flow_id = found.flow_id or ""
        await add_flow_version(
            owner,
            flow_id,
            1,
            status=FlowVersionStatus.IN_PROD,
            source_id=found.source_id,
            stage=FlowStage.CORRELATE if found.is_gold else FlowStage.NORMALISE,
        )
        await as_notebook(owner, flow_id, found.notebook_id or "")
        if not found.is_gold:
            async with owner() as session, session.begin():
                await session.execute(
                    update(db.Flow).where(db.Flow.id == flow_id).values(enabled=True)
                )
    return canaries


@needs_sandbox
@pytest.mark.serial
async def test_no_main_loop_job_holds_the_demo_prod_record_canaries(
    queue_app: procrastinate.App,
    sessions: Sessions,
    owner: Sessions,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    system = system_sessions(sessions.kw["bind"])
    sources = PaddedSources(system)
    world = build_world(sessions, sources, PaddedKernels(system, sources))
    service = CanaryService(world.runner.sessions, world.runner)
    real_gold_tick = records.gold_tick

    async def padded_gold_tick(notebook: GoldNotebook, port: CanaryGoldPort) -> str | None:
        started = time.monotonic()
        code = await real_gold_tick(notebook, port)
        await _pad(started, GOLD_KERNEL_SECONDS)
        return code

    monkeypatch.setattr(records, "gold_tick", padded_gold_tick)
    canaries = await demo_prod_set(owner, world)
    runtime.configure(service)
    clock = JobClock()
    try:
        started = await service.schedule()
        assert len(started) == len(canaries)
        for _ in range(ROUNDS):
            await one_watch(queue_app, clock)
            async with owner() as session:
                running = await session.scalar(
                    text("SELECT count(*) FROM canary_runs WHERE status = 'running'")
                )
            if not running:
                break
    finally:
        runtime.configure(None)

    async with owner() as session:
        verdicts = {
            flow: (status, summary)
            for flow, status, summary in await session.execute(
                select(db.CanaryRun.flow_id, db.CanaryRun.status, db.CanaryRun.error_summary)
            )
        }
    not_passed = {f: v for f, v in verdicts.items() if v[0] is not CanaryRunStatus.PASSED}
    assert not_passed == {TAXII_CTI_FLOW: (CanaryRunStatus.ERROR, TAXII_CTI_ERROR)}
    advances = clock.of(tasks.ADVANCE_TASK)
    watches = clock.of(tasks.WATCH_TASK)
    assert len(advances) >= len(canaries)
    assert max(advances) < JOB_BUDGET_SECONDS, sorted(advances)[-3:]
    assert max(watches) < JOB_BUDGET_SECONDS, sorted(watches)[-3:]
    assert sum(advances) > JOB_BUDGET_SECONDS, "in one job, as before, they would not fit"
