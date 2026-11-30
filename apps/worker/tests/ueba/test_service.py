"""End to end against a throwaway database: score stored on the user entity."""

import json

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog.testing import capture_logs

from vibesoar_connector_sdk import Connector, ConnectorRegistry
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability, Step
from vibesoar_db import models as db
from vibesoar_worker.app import app
from vibesoar_worker.ueba import TASK_NAME, Mode, UebaService, runtime
from vibesoar_worker.ueba.models import RESTRICTED_ATTRIBUTE, UEBA_ATTRIBUTE
from vibesoar_worker.ueba.tasks import PERIODIC_TASK_NAME, score_users

from .fakes import NOW, QueryConnector, demo_suite, file_activity, hr_source

Sessions = async_sessionmaker[AsyncSession]


async def _service(sessions: Sessions, *extra: QueryConnector) -> UebaService:
    suite = await demo_suite()
    registry = ConnectorRegistry()
    connectors: list[Connector] = [suite.active_directory, suite.entra_id, suite.defender_endpoint]
    for connector in [*connectors, *extra]:
        await registry.register(connector)
    return UebaService(sessions, registry, now=lambda: NOW)


async def _entity(sessions: Sessions, entity_id: str) -> db.Entity:
    async with sessions() as session:
        row = await session.get(db.Entity, entity_id)
        assert row is not None
        return row


async def _events(sessions: Sessions) -> list[db.OutboxEvent]:
    async with sessions() as session:
        return list(await session.scalars(select(db.OutboxEvent).order_by(db.OutboxEvent.id)))


NOTICE: dict[str, JsonValue] = {
    "userId": "msteiner",
    "kind": "notice_period",
    "effectiveFrom": "2026-10-01",
}


async def test_builtin_run_stores_14_on_jana_with_the_factor_breakdown(sessions: Sessions) -> None:
    """No decision flow in PROD: the KNOTS default decided, and the score says so (S4)."""
    service = await _service(
        sessions, file_activity({"jmeier": 214, "msteiner": 180}), hr_source([NOTICE])
    )
    summary = await service.run()

    assert summary.mode is Mode.BUILTIN
    assert summary.provider == "builtin"
    assert sorted(summary.stored) == [
        f"user:{u}" for u in sorted(["avogel", "jmeier", "msteiner", "rhuber", "rkeller"])
    ]
    jana = await _entity(sessions, "user:jmeier")
    ueba = jana.attributes[UEBA_ATTRIBUTE]
    assert isinstance(ueba, dict)
    assert ueba["score"] == 14
    assert ueba["verdict"] == "likely_victim"
    assert [f["id"] for f in ueba["factors"]] == [
        "off_hours_activity",
        "bulk_downloads",
        "unusual_sign_in_location",
        "hr_signals",
        "malware_on_own_device",
    ]
    assert ueba["weightsVersion"] == "ueba-lite-1"
    decision = ueba["decision"]
    assert isinstance(decision, dict)
    assert (decision["status"], decision["fallbackReason"], decision["flowId"]) == (
        "fallback",
        "no_flow",
        None,
    )
    assert jana.attributes["title"] == "kept"
    assert jana.sources == ["active-directory", "ueba"]


async def test_hr_signals_are_only_in_the_restricted_envelope_and_never_in_events_or_logs(
    sessions: Sessions,
) -> None:
    """One audit record per decision: ids, statuses and the version, never a value."""
    service = await _service(sessions, hr_source([NOTICE]))
    with capture_logs() as logs:
        await service.run()

    marco = await _entity(sessions, "user:msteiner")
    assert "notice" not in json.dumps(marco.attributes[UEBA_ATTRIBUTE]).lower()
    envelope = marco.attributes[RESTRICTED_ATTRIBUTE]
    assert isinstance(envelope, dict)
    assert (envelope["classification"], envelope["needToKnow"]) == ("confidential", "hr")
    assert "In notice period" in json.dumps(envelope)
    assert envelope["scoreWithRestricted"] == 16
    public = marco.attributes[UEBA_ATTRIBUTE]
    assert isinstance(public, dict)
    assert public["score"] == 0

    events = await _events(sessions)
    assert {e.event_type for e in events} == {"entity.upserted", "decision.recorded"}
    upserts = [e for e in events if e.event_type == "entity.upserted"]
    assert all(
        e.payload == {"source": "ueba", "created": False, "aliasesAdded": 0} for e in upserts
    )
    recorded = [e for e in events if e.event_type == "decision.recorded"]
    assert len(recorded) == len(upserts) == 5
    assert "notice" not in json.dumps([e.payload for e in recorded]).lower()
    assert all("score" not in e.payload and "record" not in e.payload for e in recorded)
    assert "notice" not in json.dumps(logs).lower()
    assert "16" not in json.dumps([e.get("score") for e in logs])


async def test_a_rerun_with_the_same_result_writes_nothing(sessions: Sessions) -> None:
    """No new activity, no new decision: 5 entity updates and 5 decisions the first time,
    nothing the second."""
    service = await _service(sessions)
    first = await service.run()
    assert len(first.requested) == 5
    before = len(await _events(sessions))
    second = await service.run()
    assert second.stored == []
    assert second.requested == []
    assert len(second.unchanged) == 5
    assert len(await _events(sessions)) == before == 10


async def test_users_not_in_the_graph_are_skipped(sessions: Sessions) -> None:
    async with sessions() as session, session.begin():
        row = await session.get(db.Entity, "user:rhuber")
        assert row is not None
        await session.delete(row)
    summary = await (await _service(sessions)).run()
    assert summary.not_in_graph == ["rhuber"]
    async with sessions() as session:
        assert await session.get(db.Entity, "user:rhuber") is None


async def test_overlay_mode_follows_the_step_provider(sessions: Sessions) -> None:
    async with sessions() as session, session.begin():
        session.add(
            db.StepProvider(capability=Capability.UEBA, step=Step.DETECT, provider="sentinel-ueba")
        )
    external = QueryConnector(
        "sentinel-ueba",
        {
            "ueba_score": [
                {
                    "userId": "jmeier",
                    "score": 14,
                    "computedAt": "2026-10-27T08:00:00Z",
                    "factors": [
                        {
                            "id": "malware_on_own_device",
                            "label": "Malware on own device",
                            "points": 14,
                        }
                    ],
                }
            ]
        },
    )
    summary = await (await _service(sessions, external)).run()
    assert (summary.mode, summary.provider) == (Mode.OVERLAY, "sentinel-ueba")
    assert summary.stored == ["user:jmeier"]
    jana = await _entity(sessions, "user:jmeier")
    ueba = jana.attributes[UEBA_ATTRIBUTE]
    assert isinstance(ueba, dict)
    assert (ueba["mode"], ueba["source"], ueba["score"]) == ("overlay", "sentinel-ueba", 14)
    assert "sentinel-ueba" in jana.sources


async def test_the_task_runs_the_configured_service(sessions: Sessions) -> None:
    service = await _service(sessions)
    runtime.configure(service)
    try:
        await score_users()
    finally:
        runtime.configure(None)
    jana = await _entity(sessions, "user:jmeier")
    assert UEBA_ATTRIBUTE in jana.attributes


def test_tasks_are_registered() -> None:
    assert {TASK_NAME, PERIODIC_TASK_NAME} <= set(app.tasks)
