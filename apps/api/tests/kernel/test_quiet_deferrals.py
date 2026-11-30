"""AN-089: each of the API's deferrals asks the queueing lock first, like the worker's (AN-088).

Every deferral runs in its caller's transaction inside a savepoint, so a refusal by the unique
index rolls back only the savepoint: ``pg_stat_database.xact_rollback`` never counts it (the
control below shows that), yet PostgreSQL still logs an ``ERROR`` line for it. The meters are
therefore three, all asserted exactly:

- ``xact_rollback`` of the scratch database (the backlog's meter), which must not grow;
- the driver's ``handle_error`` event on the API's engine, which sees every refused statement;
- the server's own ``pg_stat_user_tables.n_tup_ins`` of ``procrastinate_jobs``, which counts
  an insert the index refuses (its heap tuple is written first), inside a savepoint too, and
  needs no hook in the code under test.

PostgreSQL 16 publishes a backend's counts lazily. Each measured step therefore ends with one
marker insert and one marker rollback on the same backend, both after
``pg_stat_force_next_flush()``; the reader clears its snapshot and waits until both markers are
published, so the counts before them are published too, and subtracts them. The control, today's
statement before AN-089, reads +1 on the insert meter and on ``handle_error``, so a 0 is a 0.
"""

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import psycopg
import pytest
from sqlalchemy import event, text
from sqlalchemy.engine import ExceptionContext, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import vibesoar_api
from vibesoar_api.activity import attachments
from vibesoar_api.connector_content import lifecycle as connector_content
from vibesoar_api.firewall import assessment
from vibesoar_api.flows import service as flows
from vibesoar_api.identity import decisions as identity_decisions
from vibesoar_api.kernel import queue
from vibesoar_api.kernel.queue import ACTION_RUN_PRIORITY, PERSON_WAITS_PRIORITY
from vibesoar_api.notebooks import sync as notebooks
from vibesoar_api.signals import intake
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_db.queueing import BACKGROUND_PRIORITY

from .queue_scratch import empty_queue, scratch_queue_database

PUBLISH_WAIT_SECONDS: Final = 30.0
LOCK_WAIT_SECONDS: Final = 10.0
RUN_ID: Final = uuid.UUID("0b8f3a52-6c1e-4d0e-9f53-0a0890000001")
ATTACHMENT_ID: Final = uuid.UUID("0b8f3a52-6c1e-4d0e-9f53-0a0890000002")
CONTENT_RUN_ID: Final = uuid.UUID("0b8f3a52-6c1e-4d0e-9f53-0a0890000003")
REPORT_ID: Final = "0b8f3a52-6c1e-4d0e-9f53-0a0890000004"
SHA256: Final = "a" * 64
POINT: Final = next(iter(DecisionPoint))
PORTAL_REPORT: Final = intake.PortalReportSignal(
    report_id=REPORT_ID,
    submitted_at=datetime(2026, 11, 25, 9, 0, tzinfo=UTC),
    submitted_by="jmeier",
    category="phishing",
)
TODAYS_STATEMENT: Final = text(
    "SELECT procrastinate_defer_jobs_v1(ARRAY[ROW(:queue, :task, :priority, NULL, :lock, "
    "CAST(:args AS jsonb), NULL)::procrastinate_job_to_defer_v1])"
)
"""Every API deferral's statement before AN-089: the insert without the check."""
MARKER_QUEUE: Final = "an089-marker"


@dataclass(frozen=True)
class Deferral:
    """One API deferral and the job it queues (its caller gets ``None`` back, as before)."""

    run: Callable[[AsyncSession], Awaitable[None]]
    queue: str
    task: str
    queueing_lock: str
    priority: int
    args: Mapping[str, JsonValue] | None


DEFERRALS: Final[dict[str, Deferral]] = {
    "action run": Deferral(
        lambda s: queue.defer_with_procrastinate(s, RUN_ID),
        queue.ACTIONS_QUEUE,
        queue.EXECUTE_RUN_TASK,
        queue.action_run_lock(RUN_ID),
        ACTION_RUN_PRIORITY,
        {"run_id": str(RUN_ID)},
    ),
    "attachment scan": Deferral(
        lambda s: attachments.defer_scan(s, ATTACHMENT_ID, SHA256),
        attachments.SCAN_QUEUE,
        attachments.SCAN_TASK,
        attachments.scan_lock(ATTACHMENT_ID, SHA256),
        PERSON_WAITS_PRIORITY,
        {"attachment_id": str(ATTACHMENT_ID)},
    ),
    "connector content tests": Deferral(
        lambda s: connector_content.defer(s, connector_content.TEST_TASK, [CONTENT_RUN_ID]),
        connector_content.QUEUE,
        connector_content.TEST_TASK,
        f"{connector_content.TEST_TASK}:{CONTENT_RUN_ID}",
        PERSON_WAITS_PRIORITY,
        {"run_ids": [str(CONTENT_RUN_ID)]},
    ),
    "firewall change assessment": Deferral(
        lambda s: assessment.queue(s, assessment.ASSESS_TASK, assessment.ASSESS_LOCK, {}),
        assessment.QUEUE,
        assessment.ASSESS_TASK,
        assessment.ASSESS_LOCK,
        PERSON_WAITS_PRIORITY,
        {},
    ),
    "firewall import selection": Deferral(
        lambda s: assessment.queue(
            s, assessment.SELECT_TASK, assessment.SELECT_LOCK, {"force": True}
        ),
        assessment.QUEUE,
        assessment.SELECT_TASK,
        assessment.SELECT_LOCK,
        PERSON_WAITS_PRIORITY,
        {"force": True},
    ),
    "flow test run": Deferral(
        lambda s: flows.defer(s, flows.TEST_TASK, "flow-test:an089", {"version": 1}),
        flows.QUEUE,
        flows.TEST_TASK,
        "flow-test:an089",
        PERSON_WAITS_PRIORITY,
        {"version": 1},
    ),
    "identity decision": Deferral(
        lambda s: identity_decisions.defer(s, POINT),
        identity_decisions.QUEUE,
        identity_decisions.TASK,
        f"decisions-{POINT.value}",
        PERSON_WAITS_PRIORITY,
        {"point": POINT.value},
    ),
    "notebook test run": Deferral(
        lambda s: notebooks.defer(s, notebooks.TEST_TASK, "notebook-test:an089", {"n": "x"}),
        notebooks.QUEUE,
        notebooks.TEST_TASK,
        "notebook-test:an089",
        PERSON_WAITS_PRIORITY,
        {"n": "x"},
    ),
    "reported-mail intake": Deferral(
        lambda s: intake.queue_portal_report(s, ticket_id="SEC-INC-48213", report=PORTAL_REPORT),
        intake.QUEUE,
        intake.TASK,
        f"signal:portal:{REPORT_ID}",
        BACKGROUND_PRIORITY,
        None,
    ),
}


@dataclass(frozen=True)
class Counts:
    rollbacks: int
    inserts: int

    def __add__(self, other: "Counts") -> "Counts":
        return Counts(self.rollbacks + other.rollbacks, self.inserts + other.inserts)

    def __sub__(self, other: "Counts") -> "Counts":
        return Counts(self.rollbacks - other.rollbacks, self.inserts - other.inserts)


MARKERS: Final = Counts(rollbacks=1, inserts=1)


@dataclass
class Api:
    """The API's engine on the scratch database, on one backend, with the driver's errors."""

    sessions: async_sessionmaker[AsyncSession]
    errors: list[BaseException] = field(default_factory=list)

    def refusals(self) -> int:
        return sum(isinstance(error, psycopg.errors.UniqueViolation) for error in self.errors)


@pytest.fixture(scope="module")
def conninfo() -> Iterator[str]:
    with scratch_queue_database("an089") as url:
        yield url


@pytest.fixture
def database(conninfo: str) -> str:
    empty_queue(conninfo)
    return conninfo


@asynccontextmanager
async def api_on(conninfo: str) -> AsyncIterator[Api]:
    engine = create_async_engine(
        make_url(conninfo)
        .set(drivername="postgresql+psycopg")
        .render_as_string(hide_password=False),
        pool_size=1,
        max_overflow=0,
    )
    api = Api(async_sessionmaker(engine))

    def record(context: ExceptionContext) -> None:
        api.errors.append(context.original_exception)

    event.listen(engine.sync_engine, "handle_error", record)
    try:
        yield api
    finally:
        await engine.dispose()


def server_counts(conninfo: str) -> Counts:
    with psycopg.connect(conninfo, autocommit=True) as connection:
        connection.execute("SELECT pg_stat_clear_snapshot()")
        row = connection.execute(
            "SELECT d.xact_rollback, coalesce(t.n_tup_ins, 0) FROM pg_stat_database d "
            "LEFT JOIN pg_stat_user_tables t ON t.relname = 'procrastinate_jobs' "
            "WHERE d.datname = current_database()"
        ).fetchone()
    assert row is not None
    return Counts(rollbacks=int(row[0]), inserts=int(row[1]))


async def published(conninfo: str, at_least: Counts) -> Counts:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + PUBLISH_WAIT_SECONDS
    counts = server_counts(conninfo)
    while (
        counts.rollbacks < at_least.rollbacks or counts.inserts < at_least.inserts
    ) and loop.time() < deadline:
        await asyncio.sleep(0.2)
        counts = server_counts(conninfo)
    return counts


async def markers(api: Api) -> None:
    """One genuine insert and one rolled-back transaction on the API's backend, flushed."""
    async with api.sessions() as session, session.begin():
        await session.execute(
            TODAYS_STATEMENT,
            {
                "queue": MARKER_QUEUE,
                "task": MARKER_QUEUE,
                "priority": 0,
                "lock": f"{MARKER_QUEUE}:{uuid.uuid4()}",
                "args": "{}",
            },
        )
        await session.execute(text("SELECT pg_stat_force_next_flush()"))
    async with api.sessions() as session:
        await session.execute(text("SELECT pg_stat_force_next_flush()"))
        await session.rollback()


async def settled(conninfo: str, api: Api) -> Counts:
    """The counts once everything the API's backend did so far is published."""
    start = server_counts(conninfo)
    await markers(api)
    return await published(conninfo, start + MARKERS)


async def measured(
    conninfo: str, api: Api, step: Callable[[], Awaitable[None]], *, expected_inserts: int = 0
) -> tuple[Counts, int]:
    """What ``step`` adds to the meters: the server's counts and the driver's refusals. The
    reader waits for the markers and for ``expected_inserts`` more (another backend's)."""
    before = await settled(conninfo, api)
    refusals = api.refusals()
    await step()
    await markers(api)
    after = await published(conninfo, before + MARKERS + Counts(0, expected_inserts))
    return after - before - MARKERS, api.refusals() - refusals


def jobs(conninfo: str, queueing_lock: str) -> list[tuple[int, str, str, str, int, object]]:
    with psycopg.connect(conninfo, autocommit=True) as connection:
        rows = connection.execute(
            "SELECT id, status::text, queue_name, task_name, priority, args "
            "FROM procrastinate_jobs WHERE queueing_lock = %s ORDER BY id",
            (queueing_lock,),
        ).fetchall()
    return [(int(r[0]), str(r[1]), str(r[2]), str(r[3]), int(r[4]), r[5]) for r in rows]


def waiting(conninfo: str, queueing_lock: str) -> list[int]:
    return [job[0] for job in jobs(conninfo, queueing_lock) if job[1] == "todo"]


def set_status(conninfo: str, job_id: int, status: str) -> None:
    with psycopg.connect(conninfo, autocommit=True) as connection:
        connection.execute(
            "UPDATE procrastinate_jobs SET status = %s::procrastinate_job_status WHERE id = %s",
            (status, job_id),
        )


async def in_a_request(api: Api, deferral: Deferral) -> None:
    """The deferral in a caller's transaction that goes on afterwards and commits."""
    async with api.sessions() as session, session.begin():
        await deferral.run(session)
        assert (await session.execute(text("SELECT 1"))).scalar_one() == 1


async def blocked_on_a_lock(conninfo: str) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + LOCK_WAIT_SECONDS
    while loop.time() < deadline:
        with psycopg.connect(conninfo, autocommit=True) as connection:
            row = connection.execute(
                "SELECT count(*) FROM pg_stat_activity "
                "WHERE datname = current_database() AND wait_event_type = 'Lock'"
            ).fetchone()
        if row is not None and int(row[0]) > 0:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("the deferral never waited on the uncommitted job")


@pytest.mark.parametrize("name", sorted(DEFERRALS))
async def test_a_deferral_without_a_waiting_job_queues_the_same_job_as_before(
    database: str, name: str
) -> None:
    deferral = DEFERRALS[name]
    async with api_on(database) as api:
        await in_a_request(api, deferral)
    [(_, status, queue_name, task_name, priority, args)] = jobs(database, deferral.queueing_lock)
    assert (status, queue_name, task_name, priority) == (
        "todo",
        deferral.queue,
        deferral.task,
        deferral.priority,
    )
    if deferral.args is not None:
        assert args == deferral.args


@pytest.mark.parametrize("name", sorted(DEFERRALS))
async def test_a_deferral_while_a_job_waits_defers_nothing_and_is_never_refused(
    database: str, name: str
) -> None:
    deferral = DEFERRALS[name]
    async with api_on(database) as api:
        await in_a_request(api, deferral)
        first = waiting(database, deferral.queueing_lock)

        async def again() -> None:
            for _ in range(3):
                await in_a_request(api, deferral)

        added, refusals = await measured(database, api, again)
    assert (added, refusals) == (Counts(rollbacks=0, inserts=0), 0)
    assert waiting(database, deferral.queueing_lock) == first
    assert len(first) == 1


async def test_the_control_todays_statement_is_refused_and_the_meters_see_it(
    database: str,
) -> None:
    deferral = DEFERRALS["firewall change assessment"]
    parameters = {
        "queue": deferral.queue,
        "task": deferral.task,
        "priority": deferral.priority,
        "lock": deferral.queueing_lock,
        "args": "{}",
    }
    async with api_on(database) as api:
        await in_a_request(api, deferral)

        async def todays_deferral() -> None:
            async with api.sessions() as session, session.begin():
                try:
                    async with session.begin_nested():
                        await session.execute(TODAYS_STATEMENT, parameters)
                except IntegrityError:
                    pass

        added, refusals = await measured(database, api, todays_deferral)
    assert (added, refusals) == (Counts(rollbacks=0, inserts=1), 1)
    assert len(waiting(database, deferral.queueing_lock)) == 1


@pytest.mark.parametrize("name", sorted(DEFERRALS))
async def test_a_running_job_does_not_hold_back_the_next_deferral(database: str, name: str) -> None:
    deferral = DEFERRALS[name]
    async with api_on(database) as api:
        await in_a_request(api, deferral)
        [running] = waiting(database, deferral.queueing_lock)
        set_status(database, running, "doing")
        await in_a_request(api, deferral)
    [next_job] = waiting(database, deferral.queueing_lock)
    assert next_job != running


@pytest.mark.parametrize("name", sorted(DEFERRALS))
async def test_a_lost_race_is_refused_by_the_index_once(database: str, name: str) -> None:
    deferral = DEFERRALS[name]
    async with api_on(database) as api:

        async def race() -> None:
            with psycopg.connect(database) as holder:
                row = holder.execute(
                    "SELECT (procrastinate_defer_jobs_v1(ARRAY[ROW(%s, %s, 0, NULL, %s, "
                    "'{}'::jsonb, NULL)::procrastinate_job_to_defer_v1]))[1]",
                    (deferral.queue, deferral.task, deferral.queueing_lock),
                ).fetchone()
                assert row is not None
                holder.execute("SELECT pg_stat_force_next_flush()")
                racing = asyncio.create_task(in_a_request(api, deferral))
                await blocked_on_a_lock(database)
                holder.commit()
                await racing
            held.append(int(row[0]))

        held: list[int] = []
        added, refusals = await measured(database, api, race, expected_inserts=2)
    assert (added, refusals) == (Counts(rollbacks=0, inserts=2), 1)
    assert waiting(database, deferral.queueing_lock) == held


def test_no_api_module_keeps_a_deferral_statement_of_its_own() -> None:
    sources = Path(vibesoar_api.__file__).parent
    own = [
        str(path.relative_to(sources))
        for path in sorted(sources.rglob("*.py"))
        if "procrastinate_defer" in path.read_text(encoding="utf-8")
    ]
    assert own == []
