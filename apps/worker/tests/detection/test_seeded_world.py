"""Bug 2: the demo seed's world in the mocks never opens a second incident.

In demo mode the worker's mocks hold the SEC-INC-48213 timeline at the seed's times
(``build_demo_suite``), so the Defender alert of the seeded incident is in the mocks too.
Detection must recognise it (``SEEDED_ALERTS``) while the seeded ticket exists, instead of
opening SEC-INC-50000 for it.
"""

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import SEEDED_ALERTS, SEEDED_STARTS, build_demo_suite
from vibesoar_connectors_mock.scenario import DEFENDER_ALERT_ID, SEC_INC_48213
from vibesoar_db.models import Ticket
from vibesoar_db.seed.demo.graph import ALERT_ID as SEEDED_ALERT_ID
from vibesoar_db.seed.demo.tickets import INCIDENT_48213
from vibesoar_worker.detection import DetectionService, DetectionSettings, IngestAction

from .test_service import alert, demo_number

Sessions = async_sessionmaker[AsyncSession]
START = SEEDED_STARTS[SEC_INC_48213.id]
ALERT_AT = START + next(s.offset for s in SEC_INC_48213.steps if s.title == "Defender alert raised")


def test_the_mocks_replay_the_seeded_incident_at_the_seeds_time() -> None:
    assert SEC_INC_48213.ticket_id == INCIDENT_48213.id
    assert DEFENDER_ALERT_ID == SEEDED_ALERT_ID
    assert INCIDENT_48213.discovered_at == ALERT_AT
    assert {f"defender-endpoint:{SEEDED_ALERT_ID}": INCIDENT_48213.id} == SEEDED_ALERTS


async def _registry() -> ConnectorRegistry:
    registry = ConnectorRegistry()
    await build_demo_suite().register(registry)
    return registry


def _detection(sessions: Sessions, registry: ConnectorRegistry) -> DetectionService:
    """Polls as if it were shortly after the seeded alert, so it is inside the lookback."""
    return DetectionService(
        sessions,
        registry,
        settings=DetectionSettings(),
        now=lambda: ALERT_AT + timedelta(minutes=10),
        known_alerts=SEEDED_ALERTS,
    )


async def _tickets(owner: Sessions) -> list[str]:
    async with owner() as session:
        return list(await session.scalars(select(Ticket.id).order_by(Ticket.id)))


async def test_seeded_alert_is_a_duplicate_of_the_seeded_incident(
    sessions: Sessions, owner: Sessions
) -> None:
    """The seeded incident exists (here created from another alert, numbered 48213)."""
    await demo_number(owner)
    detection = _detection(sessions, await _registry())
    seeded = await detection.ingest(alert("da-seed-stand-in", ALERT_AT, ["user:someone"]))
    assert seeded.ticket_id == INCIDENT_48213.id

    for _ in range(2):
        report = await detection.poll_once()
        outcome = next(
            o for o in report.outcomes if o.alert_key == f"defender-endpoint:{DEFENDER_ALERT_ID}"
        )
        assert outcome.action is IngestAction.DUPLICATE
        assert outcome.ticket_id == INCIDENT_48213.id
    assert await _tickets(owner) == [INCIDENT_48213.id]


async def test_without_the_seeded_ticket_the_alert_opens_an_incident(
    sessions: Sessions, owner: Sessions
) -> None:
    detection = _detection(sessions, await _registry())
    report = await detection.poll_once()
    outcome = next(
        o for o in report.outcomes if o.alert_key == f"defender-endpoint:{DEFENDER_ALERT_ID}"
    )
    assert outcome.action is IngestAction.CREATED
    assert await _tickets(owner) == [outcome.ticket_id]
