import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import procrastinate
import pytest
from procrastinate.jobs import Job
from pydantic import SecretStr, ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import vibesoar_worker
from vibesoar_connector_sdk import (
    Connector,
    ConnectorRegistry,
    DevFileSecretsProvider,
    SecretsProvider,
)
from vibesoar_connector_sdk.testing import FakeConnector
from vibesoar_contracts.actions import ActionRunCreate
from vibesoar_contracts.enums import ActionRunStatus
from vibesoar_worker.actions import ActionService, RetryableActionError, runtime, tasks
from vibesoar_worker.app import app
from vibesoar_worker.discovery import discover_task_modules

REQUESTER = "smoke-analyst"
TICKET = "SEC-INC-0001"


def job(attempts: int) -> Job:
    return Job(
        id=1,
        queue=tasks.QUEUE,
        lock=None,
        queueing_lock=None,
        task_name=tasks.TASK_NAME,
        attempts=attempts,
    )


def test_task_is_registered_and_discovered() -> None:
    assert "vibesoar_worker.actions" in discover_task_modules(vibesoar_worker)
    assert app.tasks[tasks.TASK_NAME] is tasks.execute_action_run
    assert tasks.execute_action_run.queue == "actions"


def test_retries_use_exponential_backoff() -> None:
    error = RetryableActionError("503")
    waits = []
    for attempts in range(6):
        decision = tasks.RETRY_STRATEGY.get_retry_decision(exception=error, job=job(attempts))
        waits.append(None if decision is None else decision.retry_at)
    assert waits[tasks.MAX_RETRIES] is None, "no retry after the last attempt"
    assert all(w is not None for w in waits[: tasks.MAX_RETRIES])
    assert tasks.is_final_attempt(tasks.MAX_RETRIES)
    assert not tasks.is_final_attempt(tasks.MAX_RETRIES - 1)


def test_backoff_grows_exponentially() -> None:
    error = RetryableActionError("503")
    delays = []
    for attempts in range(tasks.MAX_RETRIES):
        before = datetime.now(UTC)
        decision = tasks.RETRY_STRATEGY.get_retry_decision(exception=error, job=job(attempts))
        assert decision is not None
        assert decision.retry_at is not None
        delays.append(round((decision.retry_at - before).total_seconds()))
    assert delays == [2, 4, 8, 16]


def test_only_retryable_errors_are_retried() -> None:
    decision = tasks.RETRY_STRATEGY.get_retry_decision(exception=ValueError("bug"), job=job(0))
    assert decision is None


@pytest.mark.parametrize("bad", ["", "not-a-uuid", "'; DROP TABLE action_runs; --"])
def test_job_payload_is_validated(bad: str) -> None:
    with pytest.raises(ValidationError):
        tasks.ExecuteRunJob(run_id=bad)


@pytest.fixture
async def queue_app(psycopg_url: str) -> AsyncIterator[procrastinate.App]:
    with app.replace_connector(procrastinate.PsycopgConnector(conninfo=psycopg_url)):
        async with app.open_async():
            yield app


@pytest.fixture
async def wired(
    sessions: async_sessionmaker[AsyncSession], provider: DevFileSecretsProvider
) -> AsyncIterator[tuple[ActionService, FakeConnector]]:
    connector = FakeConnector(secrets=provider)
    registry = ConnectorRegistry(redactor=provider.redactor)
    await registry.register(connector)
    service = ActionService(sessions, registry, defer=tasks.defer_execution)
    runtime.configure(service)
    yield service, connector
    runtime.configure(None)


async def run_worker(queue_app: procrastinate.App) -> None:
    await queue_app.run_worker_async(
        queues=[tasks.QUEUE], wait=False, install_signal_handlers=False, listen_notify=False
    )


async def request(service: ActionService, action_id: str = "fake.collect_logs") -> UUID:
    outcome = await service.request_run(
        TICKET,
        ActionRunCreate(action_id=action_id, idempotency_key=f"task-{uuid.uuid4()}"),
        requested_by=REQUESTER,
    )
    return UUID(outcome.run.id)


async def jobs_for(sessions: async_sessionmaker[AsyncSession], run_id: UUID) -> list[str]:
    async with sessions() as session:
        rows = await session.execute(
            text(
                "SELECT status FROM procrastinate_jobs WHERE task_name = :t"
                " AND args->>'run_id' = :r ORDER BY id"
            ),
            {"t": tasks.TASK_NAME, "r": str(run_id)},
        )
        return [str(row[0]) for row in rows]


async def test_queue_executes_a_run_once(
    queue_app: procrastinate.App,
    wired: tuple[ActionService, FakeConnector],
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    """A duplicate deferral is absorbed by the queueing lock, and delivering the job again
    (for example after a crash) does not execute again."""
    service, connector = wired
    run_id = await request(service)
    await tasks.defer_execution(run_id)
    assert await jobs_for(sessions, run_id) == ["todo"]

    await run_worker(queue_app)

    assert (await service.get_run(run_id)).status is ActionRunStatus.SUCCEEDED
    assert len(connector.calls) == 1
    assert await jobs_for(sessions, run_id) == ["succeeded"]

    await tasks.defer_execution(run_id)
    await run_worker(queue_app)
    assert len(connector.calls) == 1


async def test_queue_retries_with_backoff(
    queue_app: procrastinate.App,
    wired: tuple[ActionService, FakeConnector],
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    service, connector = wired
    connector.fail_with = ConnectionError("503")
    run_id = await request(service)

    started = datetime.now(UTC)
    await run_worker(queue_app)

    assert (await service.get_run(run_id)).status is ActionRunStatus.QUEUED
    async with sessions() as session:
        row = (
            await session.execute(
                text(
                    "SELECT status, attempts, scheduled_at FROM procrastinate_jobs"
                    " WHERE args->>'run_id' = :r"
                ),
                {"r": str(run_id)},
            )
        ).one()
    status, attempts, scheduled_at = row
    assert (status, attempts) == ("todo", 1)
    assert isinstance(scheduled_at, datetime)
    assert scheduled_at >= started + timedelta(seconds=tasks.BACKOFF_BASE_SECONDS - 1)


async def test_default_runtime_builds_connectors_with_the_secrets_provider(
    database_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[SecretsProvider] = []

    def factory(secrets: SecretsProvider) -> Connector:
        seen.append(secrets)
        return FakeConnector(secrets=secrets)

    monkeypatch.setattr(runtime, "_factories", [])
    runtime.add_connector_factory(factory)
    settings = runtime.ActionsSettings(
        database_url=SecretStr(database_url), dev_secrets_file=tmp_path / "dev-secrets.json"
    )

    service = await runtime.build_default_service(tasks.defer_execution, settings)

    assert len(seen) == 1
    assert isinstance(seen[0], DevFileSecretsProvider)
    assert "fake.collect_logs" in service.registry.catalog
    assert service.registry.redactor is seen[0].redactor


async def test_get_service_is_lazy_and_cached(
    wired: tuple[ActionService, FakeConnector],
) -> None:
    service, _ = wired
    assert await runtime.get_service(tasks.defer_execution) is service
