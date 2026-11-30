"""The one rule of docs/history/layers/LAYERS_BACKLOG.md for the detection tap (LY-023): with
the tap on, off, or failing in the database, detection opens the same incidents, writes the
same outbox events and resolves the same entities, **row for row**, and every poll reports the same.

The same story runs on three fresh databases with the same clock: Bronze off, on, and on
with a writer whose statement fails inside the tap's savepoint. Every row of the tables
detection writes is compared, column by column. Left out are only what the database or
the decision task fills on its own (named in :data:`TABLES`), and the decision ids
(random UUIDs), which are replaced by their subject wherever they occur.

The story: the VS-020 provider poll of SEC-INC-48213 (the Defender alert opens it, the
device events and machine actions are ignored), a second alert on the laptop that joins
it, an alert on another device that opens its own case, a malformed alert, an alert a
work item already holds (``known_alerts``), re-polls and a restarted worker; then KNOTS
Simple Detection on the same story: a poll that requests the decisions, the KNOTS
default deciding them, a poll that ingests the detections, and a re-poll.
"""

import json
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.scenario import run_scenario
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_db.models import BronzeEvent
from vibesoar_layers.bronze import BronzeItem, BronzeWriter, WriteReport
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.detection import DetectionService, DetectionSettings, PollReport

from .support import decision_runner
from .tap_support import (
    OFF,
    ON,
    Clock,
    Database,
    bronze_rows,
    fresh_database,
    open_database,
    registry_of,
    system_scope,
    use_builtin,
)

TABLES: Final[Mapping[str, tuple[str, tuple[str, ...]]]] = {
    "tickets": ("SELECT * FROM tickets ORDER BY id", ()),
    "ticket_sla_clocks": (
        "SELECT * FROM ticket_sla_clocks ORDER BY ticket_id, name",
        (),
    ),
    "ticket_tags": ("SELECT * FROM ticket_tags ORDER BY ticket_id, tag_id", ("created_at",)),
    "outbox": (
        "SELECT * FROM outbox WHERE event_type NOT LIKE 'bronze.%' ORDER BY id",
        ("id", "event_id", "occurred_at"),
    ),
    "entities": ("SELECT * FROM entities ORDER BY id", ("updated_at",)),
    "entity_aliases": ("SELECT * FROM entity_aliases ORDER BY alias", ()),
    "edges": ("SELECT * FROM edges ORDER BY id", ()),
    "signals": ("SELECT * FROM signals ORDER BY id", ()),
    "assignment_groups": ("SELECT * FROM assignment_groups ORDER BY id", ()),
    "users": ("SELECT * FROM users ORDER BY id", ("created_at",)),
    "decisions": ("SELECT * FROM decisions ORDER BY subject", ("decided_at",)),
}
"""The tables compared, and the columns the database or the decision task fill on their
own: ``now()`` (``occurred_at``, ``updated_at``, ``created_at``, ``decided_at``), a random
``event_id``, and the outbox ``id``, whose order the decision task's random claim order
sets for its ``decision.recorded`` events. The order of detection's own events is
compared separately (:func:`dump`, ``outbox_order``); every other column must be equal."""


class Failing(BronzeWriter):
    """The tap's write fails in the database: the savepoint rolls it back."""

    async def write(
        self, session: AsyncSession, items: Sequence[BronzeItem], *, now: datetime | None = None
    ) -> WriteReport:
        del items, now
        await session.execute(text("SELECT 1 / 0"))
        return WriteReport()


def start_time() -> datetime:
    return datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=2)


def service(
    database: Database,
    registry: ConnectorRegistry,
    clock: Clock,
    bronze: BronzeSettings,
    failing: bool,
) -> DetectionService:
    built = DetectionService(
        database.sessions,
        registry,
        settings=DetectionSettings(),
        now=clock,
        bronze=bronze,
        known_alerts={"defender-endpoint:da-eq-known": "SEC-INC-48213"},
    )
    if failing:
        built.bronze = Failing(bronze)
    return built


async def story(
    database: Database, bronze: BronzeSettings, failing: bool, at: datetime, tmp: Path
) -> list[PollReport]:
    async with database.owner() as session, session.begin():
        await session.execute(text("SELECT setval('ticket_number_seq', 48213, false)"))
    clock = Clock(at)
    suite, registry = await registry_of()
    result = await run_scenario("sec-inc-48213", suite=suite, start=at - timedelta(minutes=25))
    assert result.alert is not None
    alert_at = result.alert.occurred_at
    reports: list[PollReport] = []

    detection = service(database, registry, clock, bronze, failing)
    reports.append(await detection.poll_once())
    clock.advance(seconds=2)
    for alert_id, device, payload in (
        ("da-eq-second", demo.LAPTOP, {}),
        ("da-eq-other", demo.LAPTOP_2, {}),
        ("da-eq-broken", demo.LAPTOP, {"severity": "Bogus"}),
        ("da-eq-known", demo.LAPTOP, {}),
    ):
        suite.defender_endpoint.raise_alert(
            f"evt-{alert_id}",
            device,
            alert_at + timedelta(minutes=5),
            [],
            {
                "id": alert_id,
                "title": "Suspicious PowerShell command line",
                "severity": "Medium",
                "category": "Execution",
                "mitreTechniques": ["T1059.001"],
                **payload,
            },
        )
    reports.append(await detection.poll_once())
    clock.advance(seconds=2)
    reports.append(await detection.poll_once())
    restarted = service(database, registry, clock, bronze, failing)
    clock.advance(seconds=2)
    reports.append(await restarted.poll_once())

    await use_builtin(database.owner)
    builtin = service(database, registry, clock, bronze, failing)
    clock.advance(seconds=2)
    reports.append(await builtin.poll_once())
    decided = await decision_runner(database.sessions, tmp).decide_pending(
        DecisionPoint.DETECTION_RULES
    )
    assert decided == 5
    clock.advance(seconds=2)
    reports.append(await builtin.poll_once())
    clock.advance(seconds=2)
    reports.append(await builtin.poll_once())
    return reports


def _rename(value: object, names: Mapping[str, str]) -> object:
    """``value`` with every decision id replaced by its subject (JSON through)."""
    if isinstance(value, str):
        for old, new in names.items():
            value = value.replace(old, new)
        return value
    if isinstance(value, uuid.UUID) and str(value) in names:
        return names[str(value)]
    if isinstance(value, dict | list):
        return json.loads(str(_rename(json.dumps(value, sort_keys=True), names)))
    return value


async def dump(database: Database) -> dict[str, list[dict[str, object]]]:
    """The detection tables, without volatile columns. The decision task records its
    decisions in its own (random) order; detection's events keep theirs, compared in
    ``outbox_order``."""
    tables: dict[str, list[dict[str, object]]] = {}
    async with database.owner() as session, session.begin():
        await system_scope(session)
        names = {
            str(i): f"<decision {s}>"
            for i, s in await session.execute(text("SELECT id, subject FROM decisions"))
        }
        for name, (query, volatile) in TABLES.items():
            rows = (await session.execute(text(query))).mappings()
            tables[name] = [
                {k: _rename(v, names) for k, v in row.items() if k not in volatile} for row in rows
            ]
        tables["outbox_order"] = [
            {"type": e["event_type"], "aggregate": e["aggregate_id"]}
            for e in tables["outbox"]
            if e["event_type"] != "decision.recorded"
        ]
        tables["outbox"].sort(key=lambda e: json.dumps(e, sort_keys=True, default=str))
        sequence = await session.scalar(text("SELECT last_value FROM ticket_number_seq"))
        tables["ticket_number_seq"] = [{"last_value": sequence}]
    return tables


def differences(
    off: Mapping[str, Sequence[Mapping[str, object]]],
    on: Mapping[str, Sequence[Mapping[str, object]]],
) -> list[str]:
    """Where two databases differ: table, row number and column names only."""
    found: list[str] = []
    for name in off:
        if len(off[name]) != len(on[name]):
            found.append(f"{name}: {len(off[name])} rows against {len(on[name])}")
            continue
        for index, (a, b) in enumerate(zip(off[name], on[name], strict=True)):
            columns = sorted(k for k in a if a[k] != b.get(k))
            if columns:
                found.append(f"{name}[{index}]: {', '.join(columns)}")
    return found


async def test_the_tap_on_off_or_failing_changes_nothing_detection_writes(
    tmp_path: Path,
) -> None:
    at = start_time()
    dumps: list[dict[str, list[dict[str, object]]]] = []
    reports: list[list[PollReport]] = []
    recorded: list[list[BronzeEvent]] = []
    for index, (bronze, failing) in enumerate(((OFF, False), (ON, False), (ON, True))):
        with fresh_database() as url:
            async for database in open_database(url):
                run = tmp_path / f"run-{index}"
                run.mkdir()
                reports.append(await story(database, bronze, failing, at, run))
                dumps.append(await dump(database))
                recorded.append(await bronze_rows(database.owner))
    off, on, failed = dumps

    assert differences(off, on) == []
    assert differences(off, failed) == []
    assert off == on == failed
    assert reports[0] == reports[1] == reports[2]
    _assert_the_story_is_not_empty(off, reports[0])
    _assert_bronze_holds_every_fetched_item_only_with_the_tap_on(off, recorded)


def _assert_the_story_is_not_empty(
    off: Mapping[str, Sequence[Mapping[str, object]]], reports: Sequence[PollReport]
) -> None:
    """Incidents created, joined, duplicates, a reject, builtin."""
    assert [t["id"] for t in off["tickets"]] == ["SEC-INC-0001", "SEC-INC-48213", "SEC-INC-48214"]
    types = [e["event_type"] for e in off["outbox"]]
    assert types.count("ticket.created") == 2
    assert types.count("detection.alert_attached") >= 3
    assert off["entities"]
    assert len(off["decisions"]) == 5
    assert sum(r.rejected for r in reports) >= 1
    assert any(r.provider == "builtin" and r.outcomes for r in reports)


def _assert_bronze_holds_every_fetched_item_only_with_the_tap_on(
    off: Mapping[str, Sequence[Mapping[str, object]]], recorded: Sequence[Sequence[BronzeEvent]]
) -> None:
    """Nothing with the tap off or failing, every fetched item with it on."""
    assert recorded[0] == []
    assert recorded[2] == []
    rows = recorded[1]
    assert {str(r.outcome) for r in rows} == {"emitted", "ignored", "rejected", "duplicate"}
    assert {r.step.value for r in rows} == {"builtin:detection"}
    signal_ids = {r["id"] for r in off["signals"]}
    assert signal_ids <= {r.id for r in rows}, "every alert signal has its Bronze item"
