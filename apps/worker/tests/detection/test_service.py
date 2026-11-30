"""Detection against a real database, running as ``app_rw`` under row level security."""

import asyncio
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorEvent, ConnectorRegistry
from vibesoar_connectors_mock import FailureMode, build_suite, demo
from vibesoar_connectors_mock.scenario import DEFENDER_ALERT_ID, StepRecord, run_scenario
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.enums import Classification, Priority
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.tickets import Ticket as TicketModel
from vibesoar_db.models import (
    AssignmentGroup,
    Entity,
    EntityAlias,
    OutboxEvent,
    Ticket,
    TicketSlaClock,
    User,
)
from vibesoar_worker.detection import (
    SYSTEM_ACTOR_ID,
    Alert,
    AlertSeverity,
    DetectionService,
    DetectionSettings,
    IngestAction,
)

from .support import decision_runner

SEC_INC_48213 = "SEC-INC-48213"
ALERT_STEP = "Defender alert raised"
Sessions = async_sessionmaker[AsyncSession]


async def scenario_registry(suite: MockSuite | None = None) -> tuple[MockSuite, ConnectorRegistry]:
    suite = suite if suite is not None else build_suite()
    registry = ConnectorRegistry()
    await suite.register(registry)
    return suite, registry


def service(
    sessions: Sessions, registry: ConnectorRegistry, now: Callable[[], datetime] | None = None
) -> DetectionService:
    if now is None:
        return DetectionService(sessions, registry, settings=DetectionSettings())
    return DetectionService(sessions, registry, settings=DetectionSettings(), now=now)


async def demo_number(owner: Sessions) -> None:
    async with owner() as session, session.begin():
        await session.execute(text("SELECT setval('ticket_number_seq', 48213, false)"))


async def incidents(owner: Sessions) -> list[Ticket]:
    async with owner() as session:
        return list(await session.scalars(select(Ticket).order_by(Ticket.id)))


async def events(owner: Sessions, event_type: str | None = None) -> list[OutboxEvent]:
    async with owner() as session:
        stmt = select(OutboxEvent).order_by(OutboxEvent.id)
        if event_type is not None:
            stmt = stmt.where(OutboxEvent.event_type == event_type)
        return list(await session.scalars(stmt))


def second_alert(suite: MockSuite, at: datetime, alert_id: str, device: str = demo.LAPTOP) -> None:
    suite.defender_endpoint.raise_alert(
        f"evt-{alert_id}",
        device,
        at,
        ["user:jmeier"] if device == demo.LAPTOP else [],
        {
            "id": alert_id,
            "title": "Suspicious PowerShell command line",
            "severity": "Medium",
            "category": "Execution",
            "mitreTechniques": ["T1059.001"],
        },
    )


def alert(
    external_id: str,
    at: datetime,
    entities: list[str],
    severity: AlertSeverity = AlertSeverity.HIGH,
) -> Alert:
    return Alert(
        provider="defender-endpoint",
        external_id=external_id,
        via="defender-endpoint",
        title=f"Alert {external_id}",
        severity=severity,
        occurred_at=at,
        entity_ids=entities,
        primary_entity_id=entities[0] if entities else None,
    )


async def test_defender_alert_creates_sec_inc_48213_in_soc_l1_within_5_seconds(
    sessions: Sessions, owner: Sessions
) -> None:
    """Acceptance criterion 1 of VS-020, with the poller at the worker's 2 s cadence and the
    21 minute timeline replayed at 600x real time (about 2 seconds). Polling goes on for
    seconds after the ticket exists, and nothing is duplicated."""
    await demo_number(owner)
    suite, registry = await scenario_registry()
    detection = service(sessions, registry)
    alert_raised: list[float] = []

    def on_step(record: StepRecord) -> None:
        if record.title == ALERT_STEP:
            alert_raised.append(time.monotonic())

    stop = asyncio.Event()
    poller = asyncio.create_task(detection.run(stop))
    try:
        await run_scenario("sec-inc-48213", speed=600, suite=suite, on_step=on_step)
        found_at = None
        for _ in range(200):
            async with owner() as session:
                if await session.get(Ticket, SEC_INC_48213) is not None:
                    found_at = time.monotonic()
                    break
            await asyncio.sleep(0.05)
    finally:
        stop.set()
        await poller

    assert alert_raised, "the scenario raised the Defender alert"
    assert found_at is not None, "SEC-INC-48213 was created"
    assert found_at - alert_raised[0] < 5.0

    tickets = await incidents(owner)
    assert [t.id for t in tickets] == [SEC_INC_48213]
    ticket = tickets[0]
    assert ticket.assignment_group_id == "soc-l1"
    assert ticket.state == "new"
    assert ticket.priority is Priority.HIGH
    assert ticket.classification is Classification.CONFIDENTIAL
    assert ticket.created_by == SYSTEM_ACTOR_ID
    assert ticket.requester_id is None
    assert ticket.assignee_id is None
    assert "LAPTOP-ZH-0412" in ticket.title
    assert DEFENDER_ALERT_ID in ticket.description_md
    assert ticket.discovered_at is not None
    assert ticket.discovered_at <= ticket.created_at
    TicketModel.model_validate(
        {
            "id": ticket.id,
            "type": ticket.type,
            "title": ticket.title,
            "descriptionMd": ticket.description_md,
            "state": ticket.state,
            "priority": ticket.priority,
            "classification": ticket.classification,
            "assignmentGroupId": ticket.assignment_group_id,
            "createdBy": ticket.created_by,
            "createdAt": ticket.created_at,
            "slaPolicyId": ticket.sla_policy_id,
        }
    )

    async with owner() as session:
        group = await session.get(AssignmentGroup, "soc-l1")
        assert group is not None
        assert group.name == "SOC L1"
        actor = await session.get(User, SYSTEM_ACTOR_ID)
        assert actor is not None
        assert actor.roles == []
        assert actor.active is False
        clocks = list(await session.scalars(select(TicketSlaClock)))
        assert ticket.sla_policy_id == "smoke-high"
        assert [c.name for c in clocks] == ["containment"]
        assert clocks[0].due_at == ticket.created_at + timedelta(minutes=60)

    (created,) = await events(owner, "ticket.created")
    assert created.aggregate_type == "ticket"
    assert created.aggregate_id == SEC_INC_48213
    assert created.actor_id == SYSTEM_ACTOR_ID
    payload = created.payload
    assert payload["ticketId"] == SEC_INC_48213
    assert payload["assignmentGroupId"] == "soc-l1"
    assert payload["alertKey"] == f"defender-endpoint:{DEFENDER_ALERT_ID}"
    assert payload["via"] == "defender-endpoint"
    assert payload["verb"] == "created this ticket from alert"
    assert payload["entityRef"] == demo.LAPTOP
    assert payload["correlationKeys"] == [demo.LAPTOP, "user:jmeier"]
    assert "title" not in payload
    assert all("Information stealing" not in str(v) for v in payload.values())
    assert len(await events(owner, "detection.alert_attached")) == 0


async def test_second_alert_on_same_device_within_30_minutes_is_attached(
    sessions: Sessions, owner: Sessions
) -> None:
    """Acceptance criterion 2 of VS-020."""
    await demo_number(owner)
    suite, registry = await scenario_registry()
    result = await run_scenario("sec-inc-48213", suite=suite)
    assert result.alert is not None
    detection = service(sessions, registry)
    first = await detection.poll_once()
    assert [(o.action, o.ticket_id) for o in first.outcomes] == [
        (IngestAction.CREATED, SEC_INC_48213)
    ]

    second_alert(suite, result.alert.occurred_at + timedelta(minutes=29), "da-second-0001")
    report = await detection.poll_once()

    by_key = {o.alert_key: o for o in report.outcomes}
    attached = by_key["defender-endpoint:da-second-0001"]
    assert attached.action is IngestAction.ATTACHED
    assert attached.ticket_id == SEC_INC_48213
    assert demo.LAPTOP in attached.correlated_on
    assert by_key[f"defender-endpoint:{DEFENDER_ALERT_ID}"].action is IngestAction.DUPLICATE
    assert [t.id for t in await incidents(owner)] == [SEC_INC_48213]

    (note,) = await events(owner, "detection.alert_attached")
    assert note.aggregate_id == SEC_INC_48213
    assert note.actor_id == SYSTEM_ACTOR_ID
    assert note.payload["verb"] == "attached alert"
    assert note.payload["object"] == "da-second-0001"
    assert note.payload["alertSeverity"] == "medium"
    correlated = note.payload["correlatedOn"]
    assert isinstance(correlated, list)
    assert demo.LAPTOP in correlated
    async with owner() as session:
        ticket = await session.get(Ticket, SEC_INC_48213)
        assert ticket is not None
        assert ticket.updated_at is not None


async def test_repolling_never_duplicates(sessions: Sessions, owner: Sessions) -> None:
    suite, registry = await scenario_registry()
    await run_scenario("sec-inc-48213", suite=suite)
    detection = service(sessions, registry)
    await detection.poll_once()
    before = len(await events(owner))
    for _ in range(3):
        report = await detection.poll_once()
        assert [o.action for o in report.outcomes] == [IngestAction.DUPLICATE]
    assert len(await events(owner)) == before
    assert len(await incidents(owner)) == 1


async def test_alert_on_same_device_after_the_window_opens_a_new_incident(
    sessions: Sessions, owner: Sessions
) -> None:
    detection = service(sessions, ConnectorRegistry())
    start = datetime(2026, 10, 27, 7, 39, tzinfo=UTC)
    a = await detection.ingest(alert("da-a", start, [demo.LAPTOP]))
    b = await detection.ingest(alert("da-b", start + timedelta(minutes=31), [demo.LAPTOP]))
    assert a.action is IngestAction.CREATED
    assert b.action is IngestAction.CREATED
    assert a.ticket_id != b.ticket_id


async def test_the_window_slides_with_each_attached_alert(
    sessions: Sessions, owner: Sessions
) -> None:
    detection = service(sessions, ConnectorRegistry())
    start = datetime(2026, 10, 27, 7, 39, tzinfo=UTC)
    first = await detection.ingest(alert("da-1", start, [demo.LAPTOP]))
    second = await detection.ingest(alert("da-2", start + timedelta(minutes=25), [demo.LAPTOP]))
    third = await detection.ingest(alert("da-3", start + timedelta(minutes=50), [demo.LAPTOP]))
    assert {second.ticket_id, third.ticket_id} == {first.ticket_id}
    assert third.action is IngestAction.ATTACHED


async def test_alert_on_another_device_opens_a_new_incident(
    sessions: Sessions, owner: Sessions
) -> None:
    suite, registry = await scenario_registry()
    result = await run_scenario("sec-inc-48213", suite=suite)
    assert result.alert is not None
    detection = service(sessions, registry)
    await detection.poll_once()
    second_alert(suite, result.alert.occurred_at + timedelta(minutes=5), "da-other", demo.LAPTOP_2)
    report = await detection.poll_once()
    other = next(o for o in report.outcomes if o.alert_key == "defender-endpoint:da-other")
    assert other.action is IngestAction.CREATED
    assert len(await incidents(owner)) == 2


async def test_alert_after_the_incident_is_resolved_opens_a_new_incident(
    sessions: Sessions, owner: Sessions
) -> None:
    detection = service(sessions, ConnectorRegistry())
    start = datetime(2026, 10, 27, 7, 39, tzinfo=UTC)
    first = await detection.ingest(alert("da-1", start, [demo.LAPTOP]))
    async with owner() as session, session.begin():
        await session.execute(
            text("UPDATE tickets SET state = 'resolved' WHERE id = :id"), {"id": first.ticket_id}
        )
    later = await detection.ingest(alert("da-2", start + timedelta(minutes=5), [demo.LAPTOP]))
    assert later.action is IngestAction.CREATED
    assert later.ticket_id != first.ticket_id


async def test_alerts_without_correlation_entities_never_merge(
    sessions: Sessions, owner: Sessions
) -> None:
    detection = service(sessions, ConnectorRegistry())
    start = datetime(2026, 10, 27, 7, 39, tzinfo=UTC)
    a = await detection.ingest(alert("ip-1", start, [f"ip:{demo.C2_IP}"]))
    b = await detection.ingest(alert("ip-2", start, [f"ip:{demo.C2_IP}"]))
    assert (a.action, b.action) == (IngestAction.CREATED, IngestAction.CREATED)


async def test_malformed_alert_is_rejected_and_creates_nothing(
    sessions: Sessions, owner: Sessions
) -> None:
    suite, registry = await scenario_registry()
    suite.defender_endpoint.raise_alert(
        "evt-bad", demo.LAPTOP, datetime.now(UTC), [], {"id": "da-bad", "severity": "Bogus"}
    )
    report = await service(sessions, registry).poll_once()
    assert report.rejected == 1
    assert report.outcomes == []
    assert await incidents(owner) == []
    assert await events(owner) == []


async def test_a_poison_event_is_counted_and_does_not_block_the_poll(
    sessions: Sessions, owner: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    await demo_number(owner)
    suite, registry = await scenario_registry()
    await run_scenario("sec-inc-48213", suite=suite)
    fetch = suite.defender_endpoint.fetch_events

    async def with_poison(since: datetime) -> list[ConnectorEvent]:
        """``model_construct`` bypasses validation: an item the runner must reject on its
        own."""
        poison = ConnectorEvent.model_construct(id="", kind="alert", occurred_at=since)
        return [poison, *await fetch(since)]

    monkeypatch.setattr(suite.defender_endpoint, "fetch_events", with_poison)
    report = await service(sessions, registry).poll_once()
    assert report.rejected == 1
    assert report.degraded == []
    assert [(o.action, o.ticket_id) for o in report.outcomes] == [
        (IngestAction.CREATED, SEC_INC_48213)
    ]


async def test_provider_outage_degrades_and_creates_nothing(
    sessions: Sessions, owner: Sessions
) -> None:
    suite, registry = await scenario_registry()
    await run_scenario("sec-inc-48213", suite=suite)
    suite.defender_endpoint.inject_failure(FailureMode.UNREACHABLE)
    report = await service(sessions, registry).poll_once()
    assert report.degraded == ["defender-endpoint"]
    assert report.outcomes == []
    assert await incidents(owner) == []


async def test_unregistered_provider_is_degraded(sessions: Sessions, owner: Sessions) -> None:
    report = await service(sessions, ConnectorRegistry()).poll_once()
    assert report.provider == "defender-endpoint"
    assert report.degraded == ["defender-endpoint"]


async def test_concurrent_ingestion_of_one_alert_creates_one_ticket(
    sessions: Sessions, owner: Sessions
) -> None:
    detection = service(sessions, ConnectorRegistry())
    same = alert("da-race", datetime(2026, 10, 27, 7, 39, tzinfo=UTC), [demo.LAPTOP])
    outcomes = await asyncio.gather(*(detection.ingest(same) for _ in range(4)))
    assert sorted(o.action for o in outcomes) == sorted(
        [IngestAction.CREATED] + [IngestAction.DUPLICATE] * 3
    )
    assert len({o.ticket_id for o in outcomes}) == 1
    assert len(await incidents(owner)) == 1


async def test_builtin_rules_correlate_the_scenario_into_one_incident(
    sessions: Sessions, owner: Sessions, tmp_path: Path
) -> None:
    """KNOTS Simple Detection without a promoted flow: the first poll requests one
    decision per rule-source event, the KNOTS default (the packaged rules) decides them in
    the decision task, and the next poll ingests the detections exactly as before SM-013."""
    async with owner() as session, session.begin():
        await session.execute(
            text(
                "INSERT INTO step_providers (capability, step, provider) "
                "VALUES ('detection', 'detect', 'builtin')"
            )
        )
    suite, registry = await scenario_registry()
    await run_scenario("sec-inc-48213", suite=suite)
    detection = service(sessions, registry)
    first = await detection.poll_once()
    assert first.provider == "builtin"
    assert first.outcomes == [], "the poll never waits for a decision"
    decided = await decision_runner(sessions, tmp_path).decide_pending(
        DecisionPoint.DETECTION_RULES
    )
    assert decided == 5, "four Defender device events and one Entra risk detection"
    report = await detection.poll_once()
    actions = [(o.alert_key.split(":")[1], o.action) for o in report.outcomes]
    assert actions == [
        ("vs-builtin-0001", IngestAction.CREATED),
        ("vs-builtin-0002", IngestAction.ATTACHED),
        ("vs-builtin-0003", IngestAction.ATTACHED),
    ]
    (ticket,) = await incidents(owner)
    assert ticket.assignment_group_id == "soc-l1"
    (created,) = await events(owner, "ticket.created")
    assert created.payload["via"] == "detection"
    assert created.payload["viaLabel"] == "KNOTS Simple Detection"
    assert created.payload["ruleId"] == "vs-builtin-0001"
    assert created.payload["decidedBy"] is None
    assert created.payload["fallbackReason"] == "no_flow"
    assert "Decided by: KNOTS Simple Detection, the KNOTS default (`no_flow`)" in (
        ticket.description_md or ""
    )
    again = await detection.poll_once()
    assert {o.action for o in again.outcomes} == {IngestAction.DUPLICATE}


async def test_alert_entities_resolve_through_aliases(sessions: Sessions, owner: Sessions) -> None:
    async with owner() as session, session.begin():
        session.add(
            Entity(
                id=demo.LAPTOP,
                kind="device",
                display_name="LAPTOP-ZH-0412",
                attributes={"os": "Windows 11"},
                sources=["fortinac"],
            )
        )
        await session.flush()
        session.add(EntityAlias(alias="device:laptop-zh-0412.corp.example", entity_id=demo.LAPTOP))
    detection = service(sessions, ConnectorRegistry())
    at = datetime(2026, 10, 27, 7, 39, tzinfo=UTC)
    first = await detection.ingest(alert("da-1", at, ["device:laptop-zh-0412.corp.example"]))
    second = await detection.ingest(alert("da-2", at, [demo.LAPTOP, "ip:203.0.113.47"]))
    assert second.action is IngestAction.ATTACHED
    assert second.ticket_id == first.ticket_id
    async with owner() as session:
        laptop = await session.get(Entity, demo.LAPTOP)
        assert laptop is not None
        assert laptop.sources == ["fortinac", "defender-endpoint"]
        assert laptop.display_name == "LAPTOP-ZH-0412"
        ip = await session.get(Entity, "ip:203.0.113.47")
        assert ip is not None
        assert ip.sources == ["defender-endpoint"]
        count = await session.scalar(
            select(func.count()).select_from(Entity).where(Entity.kind == "device")
        )
        assert count == 1
    upserts = await events(owner, "entity.upserted")
    assert {e.aggregate_id for e in upserts} == {demo.LAPTOP, "ip:203.0.113.47"}
    assert all(set(e.payload) == {"source", "created", "aliasesAdded"} for e in upserts)


async def test_correlation_needs_the_system_scope_under_rls(
    sessions: Sessions, owner: Sessions
) -> None:
    detection = service(sessions, ConnectorRegistry())
    created = await detection.ingest(
        alert("da-1", datetime(2026, 10, 27, 7, 39, tzinfo=UTC), [demo.LAPTOP])
    )
    async with sessions() as session:
        hidden = await session.scalar(
            select(func.count()).select_from(Ticket).where(Ticket.id == created.ticket_id)
        )
        await session.execute(
            text("SELECT set_config('vibesoar.max_classification', 'confidential', true)")
        )
        visible = await session.scalar(
            select(func.count()).select_from(Ticket).where(Ticket.id == created.ticket_id)
        )
    assert (hidden, visible) == (0, 1), "app_rw sees confidential tickets only when cleared"


@pytest.mark.parametrize("minutes", [-29, 29])
async def test_window_is_symmetric_for_late_arriving_alerts(
    sessions: Sessions, owner: Sessions, minutes: int
) -> None:
    detection = service(sessions, ConnectorRegistry())
    at = datetime(2026, 10, 27, 7, 39, tzinfo=UTC)
    first = await detection.ingest(alert("da-1", at, [demo.LAPTOP]))
    late = await detection.ingest(alert("da-2", at + timedelta(minutes=minutes), [demo.LAPTOP]))
    assert late.ticket_id == first.ticket_id
