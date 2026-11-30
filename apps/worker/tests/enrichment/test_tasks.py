"""Queue tasks, the periodic sweep and the runtime wiring."""

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import procrastinate
import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import vibesoar_worker
from vibesoar_connector_sdk import Connector, ConnectorRegistry, SecretsProvider
from vibesoar_connectors_mock import TenableMock
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus
from vibesoar_db.models import ContextSection as ContextRow
from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.actions import tasks as actions_tasks
from vibesoar_worker.app import app
from vibesoar_worker.discovery import discover_task_modules
from vibesoar_worker.enrichment import (
    QUEUE,
    SWEEP_TASK_NAME,
    TASK_NAME,
    EnrichJob,
    EnrichmentService,
    defer_enrichment,
    enrich_ticket,
    run_sweep,
    runtime,
    tasks,
)
from vibesoar_worker.enrichment.store import lock_for

from .conftest import INCIDENT, MakeTicket, World

K = ContextSectionKind


def test_tasks_are_registered_and_discovered() -> None:
    assert "vibesoar_worker.enrichment" in discover_task_modules(vibesoar_worker)
    assert app.tasks[TASK_NAME] is enrich_ticket
    assert enrich_ticket.queue == QUEUE
    assert app.tasks[SWEEP_TASK_NAME].queue == QUEUE


def test_sweep_is_periodic_every_ten_seconds() -> None:
    periodic = app.periodic_registry.periodic_tasks[(SWEEP_TASK_NAME, tasks.SWEEP_PERIODIC_ID)]
    assert periodic.cron == "* * * * * */10"


@pytest.mark.parametrize(
    "payload",
    [
        {"ticketId": "not-a-ticket"},
        {"ticketId": "SEC-INC-48213'; --"},
        {"ticketId": INCIDENT, "entityIds": ["no kind"]},
        {"ticketId": INCIDENT, "entityIds": ["device:a/b"]},
        {"ticketId": INCIDENT, "entityIds": [f"device:d{i}" for i in range(51)]},
        {"ticketId": INCIDENT, "kinds": ["weather"]},
        {"ticketId": INCIDENT, "kinds": []},
        {"ticketId": INCIDENT, "unexpected": True},
    ],
)
def test_job_payload_is_validated(payload: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        EnrichJob.model_validate(payload)


async def test_a_bad_job_fails_before_any_connector_is_called(world: World) -> None:
    with pytest.raises(ValidationError):
        await enrich_ticket("DROP TABLE tickets")
    assert world.suite.tenable.operations[-1] == "fetch_inventory", "only the scenario's calls"


async def test_defer_validates_and_locks_per_ticket(
    queue_app: procrastinate.App, sessions: async_sessionmaker[AsyncSession]
) -> None:
    with pytest.raises(ValidationError):
        await defer_enrichment("SEC-INC-1")
    job_id = await defer_enrichment(
        INCIDENT, entity_ids=["device:laptop-zh-0412"], kinds=[K.ACCESS]
    )
    async with sessions() as session:
        row = (
            await session.execute(
                text("SELECT lock, args FROM procrastinate_jobs WHERE id = :id"), {"id": job_id}
            )
        ).one()
        await session.execute(text("DELETE FROM procrastinate_jobs WHERE id = :id"), {"id": job_id})
        await session.commit()
    assert row.lock == lock_for(INCIDENT)
    assert row.args == {
        "ticket_id": INCIDENT,
        "entity_ids": ["device:laptop-zh-0412"],
        "kinds": ["access"],
    }


async def set_sections(
    sessions: async_sessionmaker[AsyncSession],
    ticket_id: str,
    status: ContextStatus,
    fetched_at: datetime | None,
    kinds: list[ContextSectionKind] | None = None,
) -> None:
    async with sessions() as session, session.begin():
        for kind in kinds or list(ContextSectionKind):
            session.add(
                ContextRow(ticket_id=ticket_id, kind=kind, status=status, fetched_at=fetched_at)
            )


async def candidates(
    service: EnrichmentService,
) -> dict[str, tuple[ContextSectionKind, ...] | None]:
    items = await service.sweep_candidates(task_name=TASK_NAME, limit=1000)
    return {item.ticket_id: item.kinds for item in items}


async def test_sweep_selects_tickets_that_need_enrichment(
    service: EnrichmentService,
    make_ticket: MakeTicket,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    now = datetime.now(UTC)
    fresh = await make_ticket("SEC-INC-91001")
    done = await make_ticket("SEC-INC-91002")
    await set_sections(sessions, done, ContextStatus.OK, now)
    stale = await make_ticket("SEC-INC-91003")
    await set_sections(sessions, stale, ContextStatus.OK, now)
    async with sessions() as session, session.begin():
        await session.execute(
            update(ContextRow)
            .where(ContextRow.ticket_id == stale, ContextRow.kind == K.VULNERABILITIES)
            .values(status=ContextStatus.DEGRADED, fetched_at=now - timedelta(minutes=10))
        )
    recent = await make_ticket("SEC-INC-91004")
    await set_sections(sessions, recent, ContextStatus.OK, now)
    async with sessions() as session, session.begin():
        await session.execute(
            update(ContextRow)
            .where(ContextRow.ticket_id == recent, ContextRow.kind == K.VULNERABILITIES)
            .values(status=ContextStatus.DEGRADED)
        )
    stuck = await make_ticket("SEC-INC-91005")
    await set_sections(sessions, stuck, ContextStatus.PENDING, None, [K.ENDPOINT])
    resolved = await make_ticket("SEC-INC-91006", state="resolved")
    request = await make_ticket("FW-REQ-91007", ticket_type="firewall_request", state="open")
    old = await make_ticket("SEC-INC-91008", created_at=now - timedelta(days=45))

    found = await candidates(service)

    assert found[fresh] is None, "no sections at all: a full enrichment"
    assert done not in found
    assert found[stale] == (K.VULNERABILITIES,)
    assert recent not in found, "degraded only a moment ago: not retried yet"
    assert found[stuck] is not None
    assert set(found[stuck] or ()) == set(ContextSectionKind), "pending without a job"
    assert resolved not in found
    assert request not in found, "requests are not enriched by the sweep"
    assert old not in found


async def test_sweep_skips_tickets_with_an_enrichment_in_flight(
    queue_app: procrastinate.App,
    service: EnrichmentService,
    make_ticket: MakeTicket,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    ticket = await make_ticket("SEC-INC-91010")
    job_id = await defer_enrichment(ticket)
    try:
        assert ticket not in await candidates(service)
    finally:
        async with sessions() as session, session.begin():
            await session.execute(
                text("DELETE FROM procrastinate_jobs WHERE id = :id"), {"id": job_id}
            )
    assert ticket in await candidates(service)


async def test_sweep_fills_a_ticket_created_without_deferral_within_15_seconds(
    queue_app: procrastinate.App,
    wired: EnrichmentService,
    make_ticket: MakeTicket,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    ticket = await make_ticket(INCIDENT, entity_refs=("device:laptop-zh-0412",))
    started = time.monotonic()

    queued = await run_sweep()
    await queue_app.run_worker_async(
        queues=[QUEUE], wait=False, install_signal_handlers=False, listen_notify=False
    )

    assert queued >= 1
    async with sessions() as session:
        rows = (
            await session.execute(
                select(ContextRow.kind, ContextRow.status).where(ContextRow.ticket_id == ticket)
            )
        ).all()
    assert {kind for kind, _ in rows} == set(ContextSectionKind)
    assert {status for _, status in rows} == {ContextStatus.OK}
    assert time.monotonic() - started < 15.0


async def test_default_runtime_shares_the_action_engine_registry(
    database_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def factory(secrets: SecretsProvider) -> Connector:
        return TenableMock(secrets=secrets)

    monkeypatch.setattr(actions_runtime, "_factories", [factory])
    monkeypatch.setattr(actions_runtime, "_service", None)
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", database_url)
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", str(tmp_path / "dev-secrets.json"))
    config = runtime.EnrichmentSettings(
        database_url=SecretStr(database_url), enrichment_budget_seconds=3
    )
    runtime.configure(None, config)
    try:
        service = await runtime.get_service()
        assert service is await runtime.get_service(), "built once, then cached"
        actions = await actions_runtime.get_service(actions_tasks.defer_execution)
        assert service.registry is actions.registry
        assert [r.connector_id for r in service.registry.runners()] == ["tenable"]
    finally:
        runtime.configure(None)
        actions_runtime.configure(None)


def test_settings_reject_unsafe_values() -> None:
    with pytest.raises(ValidationError):
        runtime.EnrichmentSettings(enrichment_budget_seconds=0)
    with pytest.raises(ValidationError):
        runtime.EnrichmentSettings(enrichment_retry_degraded_seconds=1)
    with pytest.raises(ValueError, match="budget"):
        EnrichmentService(async_sessionmaker(), ConnectorRegistry(), budget_seconds=0)
