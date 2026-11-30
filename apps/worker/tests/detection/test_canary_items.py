"""NB-037: detection's poll never ingests a registered canary item (LR-1).

The canary of a Silver record notebook or a Gold notebook publishes its alert into
``defender-endpoint``; detection's poll reads the same product. A registered canary alert
(the run's own event id, only the run's declared entities) opens no incident; the same
alert without a registration is a real look-alike and opens one as today.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Final

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.scenario import run_scenario
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_db.models import CanaryRun, Ticket
from vibesoar_worker.detection import DetectionService, DetectionSettings, IngestAction
from vibesoar_worker.detection.store import signal_id

Sessions = async_sessionmaker[AsyncSession]
SOURCE: Final = "defender-endpoint"
DEVICE: Final = "device:canary-mde-01"
USER: Final = "user:canary-mde"


def canary_alert(
    suite: MockSuite, at: datetime, event_id: str, entities: tuple[str, ...] = (DEVICE, USER)
) -> None:
    """As the mock world's injection publishes it (``MockConnector.emit``)."""
    suite.defender_endpoint.emit(
        event_id,
        "alert",
        at,
        list(entities),
        {
            "id": event_id,
            "title": "KNOTS canary: synthetic credential theft",
            "severity": "High",
            "category": "CredentialAccess",
            "mitreTechniques": ["T1555.003"],
        },
    )


async def register(owner: Sessions, event_id: str) -> None:
    async with owner() as session, session.begin():
        await session.execute(
            text(
                "INSERT INTO automation_rules (id, name, trigger, playbook_id, "
                "requires_approval) VALUES ('isolate-critical-edr', 'Isolate', '{}'::jsonb, "
                "'isolate', false) ON CONFLICT DO NOTHING"
            )
        )
        session.add(
            CanaryRun(
                id=uuid.uuid4(),
                automation_id="isolate-critical-edr",
                trigger="schedule",
                status="running",
                started_at=datetime.now(UTC),
                steps=[{"name": "event_injected", "status": "pending"}],
                registered_signal_ids=[str(signal_id(SOURCE, event_id))],
                canary_entity_ids=[DEVICE, USER],
            )
        )


async def incidents(owner: Sessions) -> list[str]:
    async with owner() as session:
        return list(await session.scalars(select(Ticket.id).order_by(Ticket.id)))


async def test_a_registered_canary_alert_opens_no_incident_and_a_lookalike_does(
    sessions: Sessions, owner: Sessions
) -> None:
    suite = build_suite()
    registry = ConnectorRegistry()
    await suite.register(registry)
    result = await run_scenario("sec-inc-48213", suite=suite)
    assert result.alert is not None
    detection = DetectionService(sessions, registry, settings=DetectionSettings())
    await detection.poll_once()
    before = await incidents(owner)

    at = result.alert.occurred_at + timedelta(minutes=5)
    await register(owner, "canary-aaaa00000037-0")
    canary_alert(suite, at, "canary-aaaa00000037-0")
    report = await detection.poll_once()
    assert not [o for o in report.outcomes if "canary-aaaa00000037" in o.alert_key]
    assert await incidents(owner) == before

    unregistered_lookalike = "canary-bbbb00000037-0"
    canary_alert(suite, at + timedelta(minutes=1), unregistered_lookalike)
    report = await detection.poll_once()
    [lookalike] = [o for o in report.outcomes if "canary-bbbb00000037" in o.alert_key]
    assert lookalike.action is IngestAction.CREATED
    assert len(await incidents(owner)) == len(before) + 1


async def test_the_runs_own_alert_naming_an_undeclared_entity_stays_real(
    sessions: Sessions, owner: Sessions
) -> None:
    suite = build_suite()
    registry = ConnectorRegistry()
    await suite.register(registry)
    result = await run_scenario("sec-inc-48213", suite=suite)
    assert result.alert is not None
    detection = DetectionService(sessions, registry, settings=DetectionSettings())
    await detection.poll_once()
    await register(owner, "canary-cccc00000037-0")
    canary_alert(
        suite,
        result.alert.occurred_at + timedelta(minutes=5),
        "canary-cccc00000037-0",
        (DEVICE, "user:jmeier"),
    )
    report = await detection.poll_once()
    [found] = [o for o in report.outcomes if "canary-cccc00000037" in o.alert_key]
    assert found.action in {IngestAction.CREATED, IngestAction.ATTACHED}
