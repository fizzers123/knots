from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import procrastinate
import pytest
from pydantic import ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import vibesoar_worker
from vibesoar_connector_sdk import PermanentConnectorError
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Priority, TicketType
from vibesoar_contracts.playbooks import PlaybookMode, PlaybookRun, PlaybookRunStatus
from vibesoar_db import models as db
from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.app import app
from vibesoar_worker.discovery import discover_task_modules
from vibesoar_worker.playbooks import (
    CONNECTOR_ID,
    TASK_NAME,
    DbChildTaskWriter,
    OrchestrationConnector,
    defer_advance,
    runtime,
    tasks,
)
from vibesoar_worker.playbooks.builtin import ChildTaskParams, GateParams

from .conftest import INCIDENT, STARTER, World

RUN_ID = "3c9e1f2a-7b4d-4e6a-9c1b-2d3e4f5a6b7c"


def test_task_is_registered_and_discovered() -> None:
    assert "vibesoar_worker.playbooks" in discover_task_modules(vibesoar_worker)
    assert app.tasks[TASK_NAME] is tasks.advance_playbook
    assert tasks.advance_playbook.queue == "playbooks"


def test_the_builtin_connector_is_registered_with_the_action_runtime() -> None:
    assert runtime.orchestration_connector in actions_runtime._factories
    runtime.install()
    assert actions_runtime._factories.count(runtime.orchestration_connector) == 1


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"id": "not-a-uuid", "playbookId": "x-y", "playbookVersion": 1},
        {
            "id": RUN_ID,
            "playbookId": "credential-stealer-response",
            "playbookVersion": 1,
            "ticketId": "'; DROP TABLE tickets; --",
            "startedBy": "rkeller",
        },
    ],
)
async def test_job_payload_is_validated(bad: dict[str, JsonValue]) -> None:
    with pytest.raises(ValidationError):
        await tasks.advance_playbook(ref=bad)


def run_with(status: PlaybookRunStatus) -> PlaybookRun:
    return PlaybookRun(
        id=RUN_ID,
        playbook_id="x-y",
        playbook_version=1,
        ticket_id=INCIDENT,
        started_by=STARTER,
        mode=PlaybookMode.BUILTIN,
        status=status,
    )


def test_polling_stops_when_the_run_is_finished() -> None:
    assert tasks.next_poll_seconds(run_with(PlaybookRunStatus.RUNNING)) == 2
    assert tasks.next_poll_seconds(run_with(PlaybookRunStatus.WAITING_FOR_APPROVAL)) == 30
    for done in (
        PlaybookRunStatus.SUCCEEDED,
        PlaybookRunStatus.FAILED,
        PlaybookRunStatus.REJECTED,
    ):
        assert tasks.next_poll_seconds(run_with(done)) is None


@pytest.fixture
async def queue_app(psycopg_url: str) -> AsyncIterator[procrastinate.App]:
    with app.replace_connector(procrastinate.PsycopgConnector(conninfo=psycopg_url)):
        async with app.open_async():
            yield app


async def jobs(
    sessions: async_sessionmaker[AsyncSession], run_id: str
) -> list[tuple[str, datetime]]:
    async with sessions() as session:
        rows = await session.execute(
            text(
                "SELECT status, scheduled_at FROM procrastinate_jobs WHERE task_name = :t"
                " AND args->'ref'->>'id' = :r ORDER BY id"
            ),
            {"t": TASK_NAME, "r": run_id},
        )
        return [(str(row[0]), row[1]) for row in rows]


async def test_the_queue_advances_a_run_and_looks_again_later(
    queue_app: procrastinate.App, world: World
) -> None:
    """A second deferral is absorbed by the queueing lock. The queued step runs on the
    drain here, on the actions queue in production."""
    runtime.configure(world.engine)
    try:
        run = await world.start("blast-radius-check", {"deviceIds": ["device:a"]})
        await defer_advance(run.ref())
        await defer_advance(run.ref())
        assert [s for s, _ in await jobs(world.sessions, run.id)] == ["todo"]

        await world.drain()
        before = datetime.now(UTC)
        await queue_app.run_worker_async(
            queues=[tasks.QUEUE], wait=False, install_signal_handlers=False, listen_notify=False
        )
        states = await jobs(world.sessions, run.id)
        assert [s for s, _ in states] == ["succeeded", "todo"], "rescheduled: next step queued"
        assert states[1][1] >= before + timedelta(seconds=tasks.POLL_RUNNING_SECONDS - 1)
        assert [c.action_id for c in world.fake.calls] == ["fake.isolate_device"]
    finally:
        runtime.configure(None)


async def test_get_engine_returns_the_configured_engine(world: World) -> None:
    runtime.configure(world.engine)
    try:
        assert await runtime.get_engine() is world.engine
    finally:
        runtime.configure(None)


def child_params(**changes: object) -> ChildTaskParams:
    values: dict[str, object] = {
        "parent_ticket_id": INCIDENT,
        "ticket_type": TicketType.VULNERABILITY,
        "title": "Patch 7-Zip",
        "priority": Priority.HIGH,
        "assignment_group_id": "vulnerability-management",
        "requested_by": STARTER,
    }
    values.update(changes)
    return ChildTaskParams.model_validate(values)


async def test_a_child_task_is_created_once_per_idempotency_key(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    writer = DbChildTaskWriter(sessions)
    first = await writer.create(child_params(), idempotency_key="child-key-0001")
    again = await writer.create(child_params(), idempotency_key="child-key-0001")
    other = await writer.create(child_params(), idempotency_key="child-key-0002")
    assert first == again
    assert other != first
    async with sessions() as session:
        count = await session.scalar(
            select(func.count()).select_from(db.Ticket).where(db.Ticket.id == first)
        )
    assert count == 1


async def test_a_vulnerability_child_inherits_services_and_the_sla(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    """A PROD tier 0 service gives 7 days (``vibesoar_policy.sla``). Only vulnerabilities
    get the remediation SLA."""
    async with sessions() as session, session.begin():
        owner = await session.scalar(select(db.User.id).order_by(db.User.id).limit(1))
        assert owner is not None
        session.add(
            db.Service(
                id="AA-1901",
                name="Client Workplace",
                criticality="tier0",
                data_classification="internal",
                owner_id=owner,
                business_unit="IT Workplace Services",
            )
        )
        await session.flush()
        session.add_all(
            [
                db.ServiceInstance(
                    id="AT-1902", service_id="AA-1901", environment="PROD", name="PROD"
                ),
                db.TicketService(ticket_id=INCIDENT, service_id="AA-1901"),
            ]
        )
    try:
        before = datetime.now(UTC)
        writer = DbChildTaskWriter(sessions)
        child = await writer.create(child_params(), idempotency_key="child-sla-0001")
        hunt = await writer.create(
            child_params(ticket_type=TicketType.THREAT_HUNT), idempotency_key="child-sla-0002"
        )
        async with sessions() as session:
            row = await session.get(db.Ticket, child)
            other = await session.get(db.Ticket, hunt)
            linked = list(
                await session.scalars(
                    select(db.TicketService.service_id).where(db.TicketService.ticket_id == child)
                )
            )
        assert row is not None
        assert row.due_at is not None
        assert before + timedelta(days=7) <= row.due_at <= datetime.now(UTC) + timedelta(days=7)
        assert linked == ["AA-1901"]
        assert other is not None
        assert other.due_at is None
    finally:
        async with sessions() as session, session.begin():
            await session.execute(text("DELETE FROM ticket_services WHERE service_id = 'AA-1901'"))
            await session.execute(text("DELETE FROM service_instances WHERE id = 'AT-1902'"))
            await session.execute(text("DELETE FROM services WHERE id = 'AA-1901'"))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"parent_ticket_id": "SEC-INC-99999"}, "unknown parent"),
        ({"assignment_group_id": "no-such-group"}, "unknown assignment group"),
    ],
)
async def test_child_tasks_need_a_known_parent_and_group(
    sessions: async_sessionmaker[AsyncSession], changes: dict[str, object], message: str
) -> None:
    with pytest.raises(PermanentConnectorError, match=message):
        await DbChildTaskWriter(sessions).create(
            child_params(**changes), idempotency_key=f"child-bad-{message}"
        )


async def test_the_builtin_connector_dry_runs_and_refuses_unknown_actions(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    connector = OrchestrationConnector(DbChildTaskWriter(sessions))
    description = await connector.describe()
    assert description.id == CONNECTOR_ID
    gate = GateParams(playbook_run_id=RUN_ID, step_id="gate")
    result = await connector.execute(
        "playbook.approval_gate", gate, dry_run=True, idempotency_key="k" * 8
    )
    assert result.dry_run
    dry = await connector.execute(
        "playbook.child_task", child_params(), dry_run=True, idempotency_key="k" * 8
    )
    assert dry.dry_run
    assert "childTicketId" not in dry.data
    with pytest.raises(PermanentConnectorError):
        await connector.execute("playbook.other", gate, dry_run=False, idempotency_key="k" * 8)
    with pytest.raises(PermanentConnectorError):
        await connector.query("anything", {})
