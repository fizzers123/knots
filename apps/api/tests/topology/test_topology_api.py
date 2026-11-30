"""GP-011: ``GET /topology`` for every role, counts that match the database, no record
values, live health, the intake's heartbeat, the simulated label and the live strip."""

import json
import secrets
import uuid
from datetime import timedelta
from decimal import Decimal

import httpx
import pytest
from sqlalchemy import event, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.topology import probe, service
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connector_sdk.errors import ConnectorUnavailableError
from vibesoar_connector_sdk.testing import FakeConnector
from vibesoar_contracts.content_tests import CanaryRunStatus, CanaryTrigger
from vibesoar_contracts.enums import (
    ActionRunStatus,
    Capability,
    Classification,
    ContextSectionKind,
    ContextStatus,
    EdgeKind,
    EntityKind,
    Priority,
    TicketType,
)
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.topology import Topology
from vibesoar_db import models as db

from .conftest import DENIED, NOW, READERS, AsOwner, Caller

HIDDEN_TITLE = "Secret title of a confidential incident"
HIDDEN_HOST = "LAPTOP-SECRET-01"
HIDDEN_USER = "Jana Secretperson"
HIDDEN_TARGET = "device:laptop-secret-01"
TICKETS = {
    "SEC-INC-90001": (TicketType.INCIDENT, Classification.CONFIDENTIAL),
    "SEC-INC-90002": (TicketType.INCIDENT, Classification.CID),
    "FW-REQ-90003": (TicketType.FIREWALL_REQUEST, Classification.INTERNAL),
    "SEC-INC-90004": (TicketType.INCIDENT, Classification.INTERNAL),
}
TESTING_TICKET = "SEC-INC-90004"


async def _flow(s: AsyncSession, flow_id: str, source_id: str) -> None:
    """A flow with version 1 in PROD, promoted by another admin than its author."""
    s.add(
        db.Flow(
            id=flow_id,
            name=f"{flow_id} flow",
            stage=FlowStage.NORMALISE,
            source_id=source_id,
            repository_path=f"flows/{flow_id}/",
            enabled=True,
        )
    )
    await s.flush()
    s.add(
        db.FlowVersion(
            flow_id=flow_id,
            version=1,
            commit_sha=secrets.token_hex(20),
            branch="main",
            notebook_sha256=secrets.token_hex(32),
            test_sha256=secrets.token_hex(32),
            author_id="pfrei",
            committed_at=NOW - timedelta(days=3),
            test_passed=True,
            tests_run=3,
            tests_failed=0,
            coverage_percent=Decimal(100),
            test_ran_at=NOW - timedelta(days=3),
            environment=FlowEnvironment.TEST,
            deployed_by="pfrei",
            deployed_at=NOW - timedelta(days=3),
            status=FlowVersionStatus.IN_TEST,
        )
    )
    await s.flush()
    s.add(
        db.FlowRun(
            flow_id=flow_id,
            version=1,
            environment=RunEnvironment.TEST,
            started_at=NOW - timedelta(days=3),
            ended_at=NOW - timedelta(days=3),
            status=FlowRunStatus.SUCCEEDED,
            input_count=1,
            output_count=1,
            rejected_count=0,
        )
    )
    await s.flush()
    await s.execute(
        update(db.FlowVersion)
        .where(db.FlowVersion.flow_id == flow_id)
        .values(
            status=FlowVersionStatus.IN_PROD,
            environment=FlowEnvironment.PROD,
            promoted_by="admin2",
            promoted_at=NOW - timedelta(days=2),
        )
    )


async def seed(session: AsyncSession) -> None:
    async with AsOwner(session) as s:
        s.add(db.AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION))
        await s.flush()
        for ticket_id, (kind, classification) in TICKETS.items():
            s.add(
                db.Ticket(
                    id=ticket_id,
                    type=kind,
                    title=HIDDEN_TITLE,
                    state="open" if kind is TicketType.FIREWALL_REQUEST else "new",
                    priority=Priority.HIGH,
                    classification=classification,
                    assignment_group_id="soc-l2",
                )
            )
        await s.flush()
        s.add(db.TicketTag(ticket_id=TESTING_TICKET, tag_id="testing"))
        runs = [
            ("SEC-INC-90001", "fake.isolate_device", ActionRunStatus.SUCCEEDED, timedelta(hours=1)),
            ("SEC-INC-90002", "fake.collect_logs", ActionRunStatus.FAILED, timedelta(hours=2)),
            ("SEC-INC-90001", "fake.collect_logs", ActionRunStatus.SUCCEEDED, timedelta(days=3)),
            (
                "SEC-INC-90001",
                "dir.disable_account",
                ActionRunStatus.WAITING_FOR_APPROVAL,
                timedelta(minutes=5),
            ),
            (
                TESTING_TICKET,
                "fake.isolate_device",
                ActionRunStatus.SUCCEEDED,
                timedelta(minutes=3),
            ),
        ]
        for ticket_id, action_id, status, ago in runs:
            done = status in (ActionRunStatus.SUCCEEDED, ActionRunStatus.FAILED)
            s.add(
                db.ActionRun(
                    action_id=action_id,
                    ticket_id=ticket_id,
                    params={"deviceIds": [HIDDEN_TARGET]},
                    targets=[HIDDEN_TARGET],
                    status=status,
                    requested_by="rkeller",
                    idempotency_key=uuid.uuid4().hex,
                    result={"message": HIDDEN_HOST} if done else None,
                    created_at=NOW - ago,
                    finished_at=NOW - ago + timedelta(seconds=2) if done else None,
                )
            )
        s.add(
            db.AutomationRule(
                id="isolate-fake",
                name="Isolate fake",
                trigger={"kind": "ticket_created"},
                playbook_id="pb-isolate",
                requires_approval=False,
            )
        )
        await s.flush()
        fired: tuple[tuple[str | None, timedelta], ...] = (
            ("SEC-INC-90001", timedelta(hours=1)),
            (None, timedelta(days=2)),
            (TESTING_TICKET, timedelta(minutes=2)),
        )
        for fired_on, fired_ago in fired:
            s.add(
                db.AutomationRun(
                    rule_id="isolate-fake",
                    triggered_at=NOW - fired_ago,
                    trigger_ref="ticket:x",
                    ticket_id=fired_on,
                    status="skipped",
                )
            )
        sections = [
            ("SEC-INC-90001", ContextSectionKind.ENDPOINT, ContextStatus.OK, "fake-edr", 30),
            (
                "SEC-INC-90002",
                ContextSectionKind.IDENTITY_RISK,
                ContextStatus.DEGRADED,
                "fake-dir",
                10,
            ),
            ("FW-REQ-90003", ContextSectionKind.NETWORK, ContextStatus.UNAVAILABLE, "fake-edr", 9),
            (TESTING_TICKET, ContextSectionKind.ENDPOINT, ContextStatus.OK, "fake-edr", 1),
            ("SEC-INC-90001", ContextSectionKind.EMAIL, ContextStatus.OK, "fake-dir", 60 * 30),
        ]
        for section_ticket, section_kind, section_status, source, minutes in sections:
            s.add(
                db.ContextSection(
                    ticket_id=section_ticket,
                    kind=section_kind,
                    status=section_status,
                    source=source,
                    fetched_at=NOW - timedelta(minutes=minutes),
                    data={"hostname": HIDDEN_HOST, "user": HIDDEN_USER},
                )
            )
        s.add_all(
            [
                db.Entity(
                    id=HIDDEN_TARGET,
                    kind=EntityKind.DEVICE,
                    display_name=HIDDEN_HOST,
                    sources=["fake-edr"],
                ),
                db.Entity(
                    id="user:jsecret",
                    kind=EntityKind.USER,
                    display_name=HIDDEN_USER,
                    sources=["fake-dir", "fake-edr"],
                ),
                db.Entity(id="ip:192.0.2.9", kind=EntityKind.IP, display_name="192.0.2.9"),
            ]
        )
        await s.flush()
        s.add(db.Edge(from_id="user:jsecret", to_id=HIDDEN_TARGET, kind=EdgeKind.LOGGED_ON_TO))
        await _flow(s, "fake-siem", "fake-siem")
        for run_status, run_ago in (
            (FlowRunStatus.SUCCEEDED, timedelta(minutes=1)),
            (FlowRunStatus.SUCCEEDED, timedelta(minutes=2)),
            (FlowRunStatus.FAILED, timedelta(minutes=3)),
            (FlowRunStatus.SUCCEEDED, timedelta(days=2)),
        ):
            s.add(
                db.FlowRun(
                    flow_id="fake-siem",
                    version=1,
                    environment=RunEnvironment.PROD,
                    started_at=NOW - run_ago,
                    ended_at=NOW - run_ago + timedelta(milliseconds=400),
                    status=run_status,
                )
            )
        s.add(
            db.CanaryRun(
                flow_id="fake-siem",
                version=1,
                trigger=CanaryTrigger.SCHEDULE,
                status=CanaryRunStatus.PASSED,
                started_at=NOW - timedelta(minutes=4),
                ended_at=NOW - timedelta(minutes=4) + timedelta(seconds=20),
                steps=[{"name": "event_injected", "status": "passed", "durationMs": 5}],
            )
        )
        s.add(
            db.SignalSourceCursor(
                source_id="fake-siem",
                cursor_at=NOW - timedelta(minutes=1),
                updated_at=NOW - timedelta(seconds=10),
            )
        )
        for i, ago in enumerate(
            (timedelta(minutes=5), timedelta(hours=3), timedelta(days=3), timedelta(days=20))
        ):
            s.add(
                db.Signal(
                    id=uuid.uuid4(),
                    source_id="fake-siem",
                    external_id=f"siem-{i}",
                    kind="alert",
                    severity="low",
                    title=HIDDEN_TITLE,
                    observed_at=NOW - ago - timedelta(seconds=30),
                    received_at=NOW - ago,
                    disposition="new",
                )
            )
        s.add(
            db.AuditRecord(
                seq=1,
                at=NOW - timedelta(minutes=1),
                actor_id="rkeller",
                action="ticket.created",
                resource="ticket:SEC-INC-90001",
                outcome="success",
                prev_hash="0" * 64,
                hash="a" * 64,
            )
        )


async def get(client: httpx.AsyncClient) -> Topology:
    response = await client.get("/topology")
    assert response.status_code == 200, response.text
    return Topology.model_validate(response.json())


@pytest.mark.parametrize("name", READERS)
async def test_admins_soc_leads_and_auditors_read_it(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    caller.use(name)
    topology = await get(client)
    assert [n.id for n in topology.nodes] == ["fake-dir", "fake-edr", "fake-siem"]


@pytest.mark.parametrize("name", DENIED)
async def test_everyone_else_is_refused(
    client: httpx.AsyncClient, caller: Caller, name: str, edr: FakeConnector
) -> None:
    caller.use(name)
    response = await client.get("/topology")
    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"
    assert edr.operations == [], "a refused caller starts no health check"


@pytest.mark.parametrize("name", READERS)
async def test_the_counts_match_the_database(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, name: str
) -> None:
    """Every role sees the same work item counts, a platform admin too (no business data,
    but the scale); the canary item counts nowhere."""
    await seed(session)
    caller.use(name)
    totals = (await get(client)).totals
    assert totals.entities == 3
    assert {c.kind: c.count for c in totals.entities_by_kind} == {
        EntityKind.DEVICE: 1,
        EntityKind.USER: 1,
        EntityKind.IP: 1,
    }
    assert totals.edges == 1
    assert {c.type: c.count for c in totals.work_items_by_type} == {
        TicketType.INCIDENT: 2,
        TicketType.FIREWALL_REQUEST: 1,
    }
    assert totals.work_items == 3
    assert (totals.action_runs24h, totals.action_runs_total) == (2, 3)
    assert (totals.automation_runs24h, totals.automation_runs_total) == (1, 2)
    assert (totals.flow_runs24h, totals.flow_runs_total) == (3, 4)
    assert totals.canary_runs24h == 1
    assert (totals.signals24h, totals.signals7d) == (2, 3)
    assert totals.audit.records == 1
    assert totals.audit.head_seq == 1
    assert totals.audit.head_hash == "a" * 64
    assert (totals.products, totals.connectors, totals.point_to_point) == (3, 3, 3)


async def test_the_counts_are_the_database_figures(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """Cross-check against plain SQL as the owner, without row level security."""
    await seed(session)
    totals = (await get(client)).totals
    async with AsOwner(session) as s:
        entities = await s.scalar(select(func.count()).select_from(db.Entity))
        edges = await s.scalar(select(func.count()).select_from(db.Edge))
        flow_runs = await s.scalar(
            select(func.count())
            .select_from(db.FlowRun)
            .where(db.FlowRun.environment == RunEnvironment.PROD)
        )
        tickets = await s.scalar(
            text(
                "SELECT count(*) FROM tickets t WHERE NOT EXISTS (SELECT 1 FROM ticket_tags g "
                "WHERE g.ticket_id = t.id AND g.tag_id = 'testing')"
            )
        )
    assert (totals.entities, totals.edges, totals.flow_runs_total, totals.work_items) == (
        entities,
        edges,
        flow_runs,
        tickets,
    )


async def test_per_node_figures(client: httpx.AsyncClient, session: AsyncSession) -> None:
    """Action runs count when they reached the connector, on real work items; context
    fetches when the connector answered (unavailable means nothing was asked). The last
    contact is the newest context fetch, or the API's health check that it answered (wall
    clock)."""
    await seed(session)
    by_id = {n.id: n for n in (await get(client)).nodes}
    edr, directory, siem = by_id["fake-edr"], by_id["fake-dir"], by_id["fake-siem"]
    assert edr.connector
    assert edr.source
    assert edr.direction == "both"
    assert siem.source
    assert not siem.connector
    assert siem.direction == "reads"
    assert siem.capability == Capability.DETECTION
    assert [a.id for a in edr.actions] == [
        "fake.collect_logs",
        "fake.isolate_device",
        "fake.disable_account",
        "fake.wipe_device",
    ]
    assert "device" in edr.reads
    assert "events" in edr.reads
    assert edr.stats.action_runs24h == 2
    assert edr.stats.action_runs_total == 3
    assert edr.stats.action_failures24h == 1
    assert edr.stats.context_fetches24h == 1
    assert edr.stats.calls24h == 3
    assert edr.stats.errors24h == 1
    assert edr.stats.entities == 2
    assert directory.stats.action_runs_total == 0, "waiting for approval: not called"
    assert directory.stats.context_fetches24h == 1
    assert directory.stats.context_errors24h == 1
    assert directory.stats.entities == 1
    assert directory.stats.last_contact_at is not None
    assert directory.stats.last_contact_at >= NOW - timedelta(minutes=10)
    assert siem.stats.signals24h == 2
    assert siem.stats.signals7d == 3
    assert siem.stats.last_contact_at == NOW - timedelta(seconds=10)
    (flow,) = siem.flows
    assert (flow.flow_id, flow.prod_version, flow.prod_status) == ("fake-siem", 1, "in_prod")
    assert (flow.runs24h, flow.failed_runs24h, flow.canary) == (3, 1, "passing")


async def test_no_record_values_leave_the_route(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await seed(session)
    for name in READERS:
        caller.use(name)
        body = (await client.get("/topology")).text
        for value in (HIDDEN_TITLE, HIDDEN_HOST, HIDDEN_USER, HIDDEN_TARGET, "jsecret"):
            assert value not in body
        for ticket_id in TICKETS:
            assert ticket_id not in body
        assert "deviceIds" not in body
        assert "192.0.2.9" not in body


async def test_the_person_scope_never_changes(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The counts across row level security come from ``topology_counts()``: the request
    never switches to system scope, and the function leaves its own setting cleared. As the
    platform admin, row level security still hides every non-internal ticket."""
    await seed(session)
    statements: list[str] = []

    def record(_conn: object, _cursor: object, statement: str, *_: object) -> None:
        statements.append(statement)

    engine = session.bind
    assert engine is not None
    target = engine.sync_engine if hasattr(engine, "sync_engine") else engine
    event.listen(target, "before_cursor_execute", record)
    try:
        await get(client)
    finally:
        event.remove(target, "before_cursor_execute", record)
    assert statements, "the listener saw the request's statements"
    assert not [s for s in statements if "system_scope" in s and "'on'" in s]
    assert any("topology_counts(" in s for s in statements)
    scope = await session.scalar(text("SELECT current_setting('vibesoar.system_scope', true)"))
    assert scope != "on"
    flag = await session.scalar(text("SELECT current_setting('vibesoar.topology_counts', true)"))
    assert flag in ("", None)
    visible = await session.scalar(select(func.count()).select_from(db.Ticket))
    assert visible == 2, "only the internal tickets, as before the request"


async def test_a_failing_connector_is_down_then_its_circuit_opens(
    client: httpx.AsyncClient, edr: FakeConnector, registry: ConnectorRegistry
) -> None:
    """A health check that the product answered is a contact; nothing else was recorded
    for the directory."""
    by_id = {n.id: n for n in (await get(client)).nodes}
    assert by_id["fake-edr"].health is not None
    assert by_id["fake-edr"].health.state == "ok"
    answered = by_id["fake-dir"].stats.last_contact_at
    assert answered is not None
    assert by_id["fake-dir"].health is not None
    assert by_id["fake-dir"].health.checked_at == answered
    edr.fail_with = ConnectorUnavailableError("fake-edr: HTTP 503")
    probe.forget(registry)
    node = {n.id: n for n in (await get(client)).nodes}["fake-edr"]
    assert node.state == "down"
    assert node.health is not None
    assert node.health.message is not None
    assert "503" in node.health.message
    for _ in range(5):
        probe.forget(registry)
        await get(client)
    node = {n.id: n for n in (await get(client)).nodes}["fake-edr"]
    assert node.state == "circuit_open"
    assert node.health is not None
    assert node.stats.last_contact_at is not None
    assert node.stats.last_contact_at < node.health.checked_at, "failed checks are no contact"
    assert {n.id: n for n in (await get(client)).nodes}["fake-dir"].state == "ok"


async def test_health_is_checked_once_per_ttl(
    client: httpx.AsyncClient, edr: FakeConnector
) -> None:
    for _ in range(3):
        await get(client)
    assert edr.operations.count("health") == 1


async def test_a_hanging_connector_does_not_hold_the_page(
    registry: ConnectorRegistry, edr: FakeConnector
) -> None:
    edr.delay_seconds = 0.5
    await probe.refresh(registry, wait=0.05)
    assert registry.runner("fake-edr").status().state == "ok", "still running: old state"
    await probe.refresh(registry, wait=1.0)
    assert edr.operations.count("health") == 1


@pytest.mark.parametrize(
    ("ago", "state"),
    [
        (timedelta(seconds=10), "ok"),
        (timedelta(seconds=45), "degraded"),
        (timedelta(minutes=6), "down"),
    ],
)
async def test_a_source_without_polls_turns_degraded_then_down(
    client: httpx.AsyncClient, session: AsyncSession, ago: timedelta, state: str
) -> None:
    async with AsOwner(session) as s:
        s.add(db.SignalSourceCursor(source_id="fake-siem", cursor_at=NOW, updated_at=NOW - ago))
    node = {n.id: n for n in (await get(client)).nodes}["fake-siem"]
    assert node.intake is not None
    assert node.intake.state == state
    assert node.intake.poll_state == state
    assert node.intake.signals_state == "ok"
    assert node.state == state
    assert node.intake.last_poll_at == NOW - ago


async def test_late_signals_degrade_a_freshly_polled_source(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The sources dashboard's rule: a median lag of 15 minutes or more is degraded, even
    while the intake polls every few seconds; the panel can say why."""
    async with AsOwner(session) as s:
        s.add(
            db.SignalSourceCursor(
                source_id="fake-siem", cursor_at=NOW, updated_at=NOW - timedelta(seconds=3)
            )
        )
        for i in range(3):
            s.add(
                db.Signal(
                    id=uuid.uuid4(),
                    source_id="fake-siem",
                    external_id=f"late-{i}",
                    kind="alert",
                    severity="low",
                    title=HIDDEN_TITLE,
                    observed_at=NOW - timedelta(hours=2, minutes=i),
                    received_at=NOW - timedelta(minutes=10 + i),
                    disposition="new",
                )
            )
    node = {n.id: n for n in (await get(client)).nodes}["fake-siem"]
    assert node.intake is not None
    assert node.intake.poll_state == "ok"
    assert node.intake.signals_state == "degraded"
    assert node.intake.state == "degraded"
    assert node.intake.lag_seconds is not None
    assert node.intake.lag_seconds >= 15 * 60


def test_staleness_rule() -> None:
    assert service.staleness(None, NOW) is None
    assert service.staleness(NOW - timedelta(seconds=30), NOW) == "ok"
    assert service.staleness(NOW - timedelta(seconds=31), NOW) == "degraded"
    assert service.staleness(NOW - timedelta(minutes=5, seconds=1), NOW) == "down"


@pytest.mark.parametrize(
    ("mode", "expected", "simulated"),
    [
        ("http", "simulated_world", True),
        ("mock", "simulated_in_process", True),
        ("none", "configured", False),
    ],
)
async def test_the_mock_world_shows_as_simulated(
    client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    expected: str,
    simulated: bool,
) -> None:
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", mode)
    service.connector_mode.cache_clear()
    topology = await get(client)
    assert topology.connector_mode == expected
    assert {n.simulated for n in topology.nodes} == {simulated}


async def test_the_live_strip_lists_calls_and_runs_newest_first(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """Action runs are aggregates from ``topology_counts()``: the newest run per action and
    outcome, without a run id."""
    await seed(session)
    live = (await get(client)).live
    kinds = {e.kind for e in live}
    assert kinds == {"flow_run", "action_run", "canary_run", "context_fetch", "source_poll"}
    assert [e.at for e in live] == sorted((e.at for e in live), reverse=True)
    actions = [e for e in live if e.kind == "action_run"]
    assert {(e.operation, e.connector_id, e.outcome) for e in actions} == {
        ("fake.isolate_device", "fake-edr", "ok"),
        ("fake.collect_logs", "fake-edr", "failed"),
        ("fake.collect_logs", "fake-edr", "ok"),
    }, "never the canary item's run, never a run waiting for approval"
    assert all(e.run_id is None and e.duration_ms is None for e in actions)
    flows = [e for e in live if e.kind == "flow_run"]
    assert flows[0].connector_id == "fake-siem"
    assert flows[0].duration_ms == 400
    polls = [e for e in live if e.kind == "source_poll"]
    assert [(e.connector_id, e.at) for e in polls] == [("fake-siem", NOW - timedelta(seconds=10))]
    fetches = {(e.connector_id, e.operation, e.outcome) for e in live if e.kind == "context_fetch"}
    assert fetches == {
        ("fake-edr", "endpoint", "ok"),
        ("fake-dir", "identity_risk", "degraded"),
        ("fake-dir", "email", "ok"),
    }
    raw = json.dumps([e.model_dump(mode="json") for e in live])
    assert "SEC-INC" not in raw
    assert HIDDEN_TARGET not in raw


async def test_an_empty_installation(client: httpx.AsyncClient) -> None:
    topology = await get(client)
    assert topology.totals.work_items == 0
    assert topology.totals.audit.records == 0
    assert topology.totals.audit.head_hash is None
    assert topology.live == []
