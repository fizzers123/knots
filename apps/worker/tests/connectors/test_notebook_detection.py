"""The detection poll on Bronze notebooks (NB-021, LY-023's tap): the same story through
``content`` (today's declarative connector) and ``notebooks`` (Defender for Endpoint's
intake kernel, every event sealed first) opens the same incidents, writes the same outbox
events and resolves the same entities, row for row; the tap writes the outcomes of the
sealed events into ``bronze_outcomes`` and no Bronze row of its own."""

from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from vibesoar_connector_sdk import Connector, ConnectorRegistry
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.scenario import run_scenario
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker import connectors
from vibesoar_worker.connectors.notebooks import NotebookConnector, NotebookRuntime
from vibesoar_worker.detection import DetectionService, DetectionSettings

from .notebook_support import (
    app_rw,
    content_loader,
    fed_world,
    fresh_database,
    needs_sandbox,
    notebook_loader,
    rows,
    write_capabilities,
)
from .support import NOW

pytestmark = needs_sandbox

MDE: Final = "defender-endpoint"
TABLES: Final = {
    "tickets": "SELECT * FROM tickets ORDER BY id",
    "ticket_sla_clocks": "SELECT * FROM ticket_sla_clocks ORDER BY ticket_id, name",
    "ticket_tags": "SELECT ticket_id, tag_id FROM ticket_tags ORDER BY ticket_id, tag_id",
    "outbox": (
        "SELECT event_type, aggregate_type, aggregate_id, actor_id, payload FROM outbox "
        "WHERE event_type NOT LIKE 'bronze.%' ORDER BY id"
    ),
    "entities": "SELECT id, kind, display_name, attributes, sources FROM entities ORDER BY id",
    "entity_aliases": "SELECT * FROM entity_aliases ORDER BY alias",
    "edges": "SELECT * FROM edges ORDER BY id",
    "signals": "SELECT * FROM signals ORDER BY id",
}


class Clock:
    def __init__(self) -> None:
        self.at = NOW

    def __call__(self) -> datetime:
        return self.at


def mde_of(loader: connectors.ConnectorLoader) -> Connector:
    return loader.suite()[connectors.SUITE_IDS.index(MDE)]


async def story(connector: Connector, suite: MockSuite, engine: AsyncEngine) -> list[str]:
    registry = ConnectorRegistry()
    await registry.register(connector)
    result = await run_scenario("sec-inc-48213", suite=suite, start=NOW - timedelta(minutes=25))
    assert result.alert is not None
    alert_at = result.alert.occurred_at
    clock = Clock()
    sessions = async_sessionmaker(engine, expire_on_commit=False)

    def service() -> DetectionService:
        return DetectionService(
            sessions,
            registry,
            settings=DetectionSettings(),
            now=clock,
            bronze=BronzeSettings(enabled=True),
            known_alerts={"defender-endpoint:da-nb-known": "SEC-INC-48213"},
        )

    actions: list[str] = []
    detection = service()
    report = await detection.poll_once()
    actions += [o.action.value for o in report.outcomes]
    for alert_id, device, extra in (
        ("da-nb-second", demo.LAPTOP, {}),
        ("da-nb-other", demo.LAPTOP_2, {}),
        ("da-nb-broken", demo.LAPTOP, {"severity": "Bogus"}),
        ("da-nb-known", demo.LAPTOP, {}),
    ):
        payload: dict[str, JsonValue] = {
            "id": alert_id,
            "title": "Suspicious PowerShell command line",
            "severity": "Medium",
            "category": "Execution",
            "mitreTechniques": ["T1059.001"],
            **extra,
        }
        suite.defender_endpoint.raise_alert(
            f"evt-{alert_id}", device, alert_at + timedelta(minutes=5), [], payload
        )
    for restart in (False, False, True):
        clock.at += timedelta(seconds=2)
        if restart:
            detection = service()
        report = await detection.poll_once()
        assert report.degraded == []
        actions += [o.action.value for o in report.outcomes]
    return actions


async def snapshot(engine: AsyncEngine) -> dict[str, list[dict[str, JsonValue]]]:
    return {name: await rows(engine, query) for name, query in TABLES.items()}


async def test_detection_opens_the_same_incidents_and_the_tap_writes_outcomes(
    tmp_path: Path, secrets_file: Path
) -> None:
    """Every sealed row is the intake's, with no row of the tap's own; the known event
    joins the open case."""
    root = write_capabilities(tmp_path / "capabilities", [MDE])
    with fresh_database() as content_url, fresh_database() as notebooks_url:
        content_engine, notebooks_engine = app_rw(content_url), app_rw(notebooks_url)
        runtime: NotebookRuntime | None = None
        try:
            today = fed_world(secrets_file, tmp_path)
            expected_actions = await story(
                mde_of(content_loader(secrets_file, today.transport)), today.suite, content_engine
            )
            world = fed_world(secrets_file, tmp_path)
            loader, runtime = notebook_loader(secrets_file, world.transport, root, notebooks_engine)
            connector = mde_of(loader)
            assert isinstance(connector, NotebookConnector)
            actions = await story(connector, world.suite, notebooks_engine)
            assert actions == expected_actions
            assert "created" in actions
            expected, got = await snapshot(content_engine), await snapshot(notebooks_engine)
            assert expected["tickets"], "the story opens incidents"
            for table in TABLES:
                assert got[table] == expected[table], table

            sealed = await rows(
                notebooks_engine,
                "SELECT e.transport_id, e.step, e.event_kind, o.outcome, o.reason, o.step AS "
                "decider FROM bronze_events e LEFT JOIN bronze_outcomes o ON o.received_at = "
                "e.received_at AND o.item_id = e.id ORDER BY e.transport_id",
            )
            assert {r["step"] for r in sealed} == {"intake"}
            decided = [r for r in sealed if r["outcome"] is not None]
            assert decided, "the tap wrote outcomes"
            assert {r["decider"] for r in decided} == {"builtin:detection"}
            by_id = {str(r["transport_id"]): r for r in sealed}
            assert by_id["evt-da-nb-second"]["outcome"] == "emitted"
            assert by_id["evt-da-nb-other"]["outcome"] == "emitted"
            assert by_id["evt-da-nb-known"]["outcome"] == "emitted"
            assert by_id["evt-da-nb-broken"]["outcome"] == "rejected"
            assert by_id["evt-da-nb-broken"]["reason"] == "schema"
            assert all(r["outcome"] is not None for r in sealed), "every sealed event decided"
        finally:
            if runtime is not None:
                await runtime.aclose()
            await content_engine.dispose()
            await notebooks_engine.dispose()
