"""The queue task: registration, payload validation, backoff, a deferral as the API makes
it (``procrastinate_defer_jobs_v1`` with the idempotency key as queueing lock), retries
until the file is held, and an outage that fails no other task (NFR-12)."""

import contextlib
import json
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from uuid import UUID

import procrastinate
import pytest
from procrastinate.jobs import Job
from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

import vibesoar_worker
from vibesoar_attachments import MockScanner
from vibesoar_db.engine import async_engine
from vibesoar_db.models import CommentAttachment
from vibesoar_db.rls import system_sessions
from vibesoar_worker.app import app
from vibesoar_worker.attachments import (
    MAX_RETRIES,
    QUEUE,
    TASK_ALIAS,
    TASK_NAME,
    ScanJob,
    ScannerBreaker,
    ScanRetryError,
    defer_scan,
    idempotency_key,
    runtime,
    scan_attachment,
    tasks,
)
from vibesoar_worker.discovery import discover_task_modules
from vibesoar_worker.exceptions import QUEUE as EXCEPTIONS_QUEUE
from vibesoar_worker.exceptions import TASK_NAME as SWEEP_TASK
from vibesoar_worker.exceptions import tasks as exceptions_tasks

from .conftest import PDF, AddFile, Sessions

_DEFER = text(
    "SELECT procrastinate_defer_jobs_v1(ARRAY[ROW(:queue, :task, 0, NULL, :lock, "
    "CAST(:args AS jsonb), NULL)::procrastinate_job_to_defer_v1])"
)


def job(attempts: int) -> Job:
    return Job(
        id=1, queue=QUEUE, lock=None, queueing_lock=None, task_name=TASK_NAME, attempts=attempts
    )


def test_the_task_is_registered_and_discovered() -> None:
    assert "vibesoar_worker.attachments" in discover_task_modules(vibesoar_worker)
    assert app.tasks[TASK_NAME] is scan_attachment
    assert TASK_ALIAS in scan_attachment.aliases
    assert scan_attachment.queue == "attachments"


def test_three_retries_with_exponential_backoff() -> None:
    error = ScanRetryError("mock_failure")
    delays: list[int | None] = []
    for attempts in range(MAX_RETRIES + 2):
        before = datetime.now(UTC)
        decision = tasks.RETRY_STRATEGY.get_retry_decision(exception=error, job=job(attempts))
        if decision is None or decision.retry_at is None:
            delays.append(None)
        else:
            delays.append(round((decision.retry_at - before).total_seconds()))
    assert delays == [5, 25, 125, None, None]
    assert tasks.is_final_attempt(MAX_RETRIES)
    assert not tasks.is_final_attempt(MAX_RETRIES - 1)


def test_only_a_failed_scan_is_retried() -> None:
    decision = tasks.RETRY_STRATEGY.get_retry_decision(exception=ValueError("bug"), job=job(0))
    assert decision is None


@pytest.mark.parametrize("bad", ["", "not-a-uuid", "'; DROP TABLE comment_attachments; --"])
def test_the_job_payload_is_validated(bad: str) -> None:
    with pytest.raises(ValidationError):
        ScanJob(attachment_id=bad)


@pytest.fixture
async def queue_app(psycopg_url: str) -> AsyncIterator[procrastinate.App]:
    with app.replace_connector(procrastinate.PsycopgConnector(conninfo=psycopg_url)):
        async with app.open_async():
            yield app


@pytest.fixture
def wired(sessions: Sessions) -> Iterator[MockScanner]:
    scanner = MockScanner()
    runtime.configure(
        sessions=sessions.worker, scanner=scanner, breaker=ScannerBreaker(cooldown_seconds=0)
    )
    yield scanner
    runtime.configure()


async def run_worker(queue_app: procrastinate.App, *queues: str) -> None:
    await queue_app.run_worker_async(
        queues=list(queues or (QUEUE,)),
        wait=False,
        install_signal_handlers=False,
        listen_notify=False,
    )


async def defer_like_the_api(sessions: Sessions, file_id: UUID, task: str = TASK_NAME) -> None:
    """What AT-003 does in the comment's transaction. When a job for this file already
    waits, the queueing lock refuses the second one."""
    async with sessions.owner() as session, session.begin():
        sha256 = await session.scalar(
            select(CommentAttachment.sha256).where(CommentAttachment.id == file_id)
        )
        assert sha256 is not None
        try:
            async with session.begin_nested():
                await session.execute(
                    _DEFER,
                    {
                        "queue": QUEUE,
                        "task": task,
                        "lock": idempotency_key(file_id, sha256),
                        "args": json.dumps({"attachment_id": str(file_id)}),
                    },
                )
        except IntegrityError:
            pass


async def jobs_for(sessions: Sessions, file_id: UUID) -> list[tuple[str, int]]:
    async with sessions.owner() as session:
        rows = await session.execute(
            text(
                "SELECT status, attempts FROM procrastinate_jobs "
                "WHERE args->>'attachment_id' = :a ORDER BY id"
            ),
            {"a": str(file_id)},
        )
        return [(str(status), int(attempts)) for status, attempts in rows]


async def fast_forward(sessions: Sessions, file_id: UUID) -> None:
    async with sessions.owner() as session, session.begin():
        await session.execute(
            text(
                "UPDATE procrastinate_jobs SET scheduled_at = now() "
                "WHERE args->>'attachment_id' = :a AND status = 'todo'"
            ),
            {"a": str(file_id)},
        )


async def status_of(sessions: Sessions, file_id: UUID) -> str:
    async with sessions.owner() as session:
        value = await session.scalar(
            select(CommentAttachment.scan_status).where(CommentAttachment.id == file_id)
        )
    return str(value)


async def test_a_deferred_scan_runs_once(
    queue_app: procrastinate.App, wired: MockScanner, sessions: Sessions, add_file: AddFile
) -> None:
    """A second deferral is absorbed by the queueing lock. Delivered again (a crash, a
    replay): nothing is scanned or written again."""
    file_id = await add_file(PDF)
    await defer_like_the_api(sessions, file_id)
    await defer_like_the_api(sessions, file_id)
    assert await jobs_for(sessions, file_id) == [("todo", 0)]

    await run_worker(queue_app)

    assert await status_of(sessions, file_id) == "clean"
    assert await jobs_for(sessions, file_id) == [("succeeded", 1)]
    assert wired.scans == 1

    await defer_scan(file_id, "0" * 64)
    await run_worker(queue_app)
    assert wired.scans == 1
    assert await status_of(sessions, file_id) == "clean"


async def test_a_job_under_the_short_name_runs_the_same_task(
    queue_app: procrastinate.App, wired: MockScanner, sessions: Sessions, add_file: AddFile
) -> None:
    file_id = await add_file(PDF)
    await defer_like_the_api(sessions, file_id, task=TASK_ALIAS)
    await run_worker(queue_app)
    assert await status_of(sessions, file_id) == "clean"


async def test_retries_on_the_queue_end_with_the_file_held(
    queue_app: procrastinate.App, sessions: Sessions, add_file: AddFile
) -> None:
    runtime.configure(
        sessions=sessions.worker,
        scanner=MockScanner(failures=100),
        breaker=ScannerBreaker(cooldown_seconds=0),
    )
    try:
        file_id = await add_file(PDF)
        await defer_like_the_api(sessions, file_id)
        for attempt in range(MAX_RETRIES):
            await run_worker(queue_app)
            assert await jobs_for(sessions, file_id) == [("todo", attempt + 1)]
            assert await status_of(sessions, file_id) == "scanning"
            await fast_forward(sessions, file_id)
        await run_worker(queue_app)
    finally:
        runtime.configure()

    assert await status_of(sessions, file_id) == "failed"
    assert await jobs_for(sessions, file_id) == [("succeeded", MAX_RETRIES + 1)]


async def test_a_scanner_outage_fails_no_other_task(
    queue_app: procrastinate.App, sessions: Sessions, add_file: AddFile, database_url: str
) -> None:
    engine = async_engine(database_url)
    exceptions_tasks.configure(system_sessions(engine))
    runtime.configure(
        sessions=sessions.worker,
        scanner=MockScanner(failures=100),
        breaker=ScannerBreaker(cooldown_seconds=60),
    )
    try:
        down = [await add_file(PDF), await add_file(PDF)]
        for file_id in down:
            await defer_like_the_api(sessions, file_id)
        with contextlib.suppress(procrastinate.exceptions.AlreadyEnqueued):
            await app.tasks[SWEEP_TASK].defer_async(timestamp=1_700_000_000)

        await run_worker(queue_app, QUEUE, EXCEPTIONS_QUEUE)

        for file_id in down:
            assert await jobs_for(sessions, file_id) == [("todo", 1)], "retried, not failed"
            assert await status_of(sessions, file_id) == "scanning"
        async with sessions.owner() as session:
            rows = await session.execute(
                text("SELECT status FROM procrastinate_jobs WHERE task_name = :t"),
                {"t": SWEEP_TASK},
            )
            sweeps = {str(status) for (status,) in rows}
        assert "succeeded" in sweeps
        assert "failed" not in sweeps
    finally:
        runtime.configure()
        exceptions_tasks.configure(None)
        await engine.dispose()
