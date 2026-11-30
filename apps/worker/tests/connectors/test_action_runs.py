"""Action runs record the connector definition version (CG16), and a run on a ``testing``
work item reaches the broker marked as such (CG14)."""

import uuid
from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorRegistry, DevFileSecretsProvider
from vibesoar_connector_sdk.testing import FakeConnector
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS
from vibesoar_contracts.actions import ActionRun, ActionRunCreate
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ActionRunStatus, ApprovalDecision, ConnectorImplementation
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db import models as db
from vibesoar_worker import connectors
from vibesoar_worker.actions import ActionService

from .support import APPROVER, REQUESTER, SECOND_APPROVER, TICKET, Recorder, loader

ISOLATE = "endpoint.isolate"


async def _defer(_run_id: UUID) -> None:
    return None


async def _service(
    sessions: async_sessionmaker[AsyncSession],
    secrets_file: Path,
    baseline_dir: Path,
    world: Recorder,
) -> tuple[ActionService, connectors.ConnectorLoader]:
    built = loader(secrets_file, baseline_dir, world)
    registry = ConnectorRegistry(redactor=DevFileSecretsProvider(secrets_file).redactor)
    for connector in built.suite():
        if getattr(connector, "connector_id", None) == "defender-endpoint":
            await registry.register(connector)
    await registry.register(FakeConnector())
    connectors.activate(built)
    return ActionService(sessions, registry, defer=_defer), built


async def _request(
    service: ActionService,
    action_id: str,
    params: dict[str, JsonValue],
    *,
    dry_run: bool,
    ticket_id: str = TICKET,
) -> ActionRun:
    outcome = await service.request_run(
        ticket_id,
        ActionRunCreate(
            action_id=action_id,
            params=params,
            dry_run=dry_run,
            idempotency_key=f"cn014-{uuid.uuid4()}",
        ),
        requested_by=REQUESTER,
    )
    run = outcome.run
    for approver in (APPROVER, SECOND_APPROVER):
        if run.status is ActionRunStatus.WAITING_FOR_APPROVAL:
            run = await service.decide(
                UUID(run.id), approver_id=approver, decision=ApprovalDecision.APPROVE
            )
    assert run.status is ActionRunStatus.QUEUED
    return run


async def _row(sessions: async_sessionmaker[AsyncSession], run: ActionRun) -> db.ActionRun:
    async with sessions() as session:
        row = await session.get(db.ActionRun, UUID(run.id))
        assert row is not None
        return row


async def _events(
    sessions: async_sessionmaker[AsyncSession], run: ActionRun
) -> list[db.OutboxEvent]:
    async with sessions() as session:
        rows = await session.scalars(
            select(db.OutboxEvent)
            .where(db.OutboxEvent.aggregate_id == run.id)
            .order_by(db.OutboxEvent.id)
        )
        return list(rows)


async def test_a_content_run_records_its_version_at_request_and_execution(
    sessions: async_sessionmaker[AsyncSession],
    secrets_file: Path,
    baseline_dir: Path,
    world: Recorder,
) -> None:
    service, built = await _service(sessions, secrets_file, baseline_dir, world)
    version = built.version_of("defender-endpoint")
    assert version is not None
    run = await _request(service, ISOLATE, EXAMPLE_ACTION_PARAMS[ISOLATE], dry_run=True)
    assert run.planned_connector_version == 1
    assert run.connector_version is None

    status = await service.execute_run(UUID(run.id), final_attempt=True)
    assert status is ActionRunStatus.SUCCEEDED
    row = await _row(sessions, run)
    assert row.planned_connector_version == 1
    assert row.connector_version == 1
    assert row.implementation is ConnectorImplementation.DECLARATIVE
    assert row.content_sha256 == version.content_sha256
    finished = await service.get_run(UUID(run.id))
    assert (finished.connector_version, finished.implementation) == (
        1,
        ConnectorImplementation.DECLARATIVE,
    )

    events = await _events(sessions, run)
    assert all(e.payload["plannedConnectorVersion"] == 1 for e in events)
    last = events[-1]
    assert last.event_type == "action_run.succeeded"
    assert last.payload["connectorVersion"] == 1
    assert last.payload["implementation"] == "declarative"
    assert last.payload["contentSha256"] == version.content_sha256


async def test_a_code_run_records_nothing(
    sessions: async_sessionmaker[AsyncSession],
    secrets_file: Path,
    baseline_dir: Path,
    world: Recorder,
) -> None:
    service, _built = await _service(sessions, secrets_file, baseline_dir, world)
    run = await _request(service, "fake.collect_logs", {}, dry_run=False)
    assert run.planned_connector_version is None
    await service.execute_run(UUID(run.id), final_attempt=True)
    row = await _row(sessions, run)
    assert (row.planned_connector_version, row.connector_version) == (None, None)
    assert (row.implementation, row.content_sha256) == (None, None)
    for event in await _events(sessions, run):
        assert not {"plannedConnectorVersion", "connectorVersion", "implementation"} & set(
            event.payload
        )


async def test_without_an_active_loader_nothing_is_planned(
    sessions: async_sessionmaker[AsyncSession],
    secrets_file: Path,
    baseline_dir: Path,
    world: Recorder,
) -> None:
    service, _built = await _service(sessions, secrets_file, baseline_dir, world)
    connectors.activate(None)
    run = await _request(service, ISOLATE, EXAMPLE_ACTION_PARAMS[ISOLATE], dry_run=True)
    assert run.planned_connector_version is None
    await service.execute_run(UUID(run.id), final_attempt=True)
    row = await _row(sessions, run)
    assert row.connector_version == 1, "execution records what actually ran"


async def test_a_run_on_a_testing_item_never_writes(
    sessions: async_sessionmaker[AsyncSession],
    secrets_file: Path,
    baseline_dir: Path,
    world: Recorder,
) -> None:
    service, _built = await _service(sessions, secrets_file, baseline_dir, world)
    async with sessions() as session, session.begin():
        session.add(db.TicketTag(ticket_id=TICKET, tag_id=TESTING_TAG))
    try:
        real = await _request(service, ISOLATE, EXAMPLE_ACTION_PARAMS[ISOLATE], dry_run=False)
        status = await service.execute_run(UUID(real.id), final_attempt=True)
        assert status is ActionRunStatus.FAILED
        row = await _row(sessions, real)
        assert row.result is not None
        assert "testing_dry_run_only" in str(row.result["error"])
        assert row.connector_version == 1, "the version that refused is recorded"
        assert not [w for w in world.seen if w.method == "POST"], "nothing was written"

        dry = await _request(service, ISOLATE, EXAMPLE_ACTION_PARAMS[ISOLATE], dry_run=True)
        assert await service.execute_run(UUID(dry.id), final_attempt=True) is (
            ActionRunStatus.SUCCEEDED
        )
    finally:
        async with sessions() as session, session.begin():
            tag = await session.get(db.TicketTag, (TICKET, TESTING_TAG))
            if tag is not None:
                await session.delete(tag)
