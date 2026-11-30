"""Each test session gets a fresh database, migrated to head, seeded and dropped afterwards.

Copied from ``packages/db/tests/conftest.py``. The server comes from
VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``). Without a reachable
server the tests skip, unless VIBESOAR_REQUIRE_DB=1 (set in CI). The seed is a small slice
of the demo world (fictional): SEC-INC-48213, its groups and the people who act on it.

Every test runs with ``response`` version 1 bound (FT-031): the shipped baseline, plus
empty values for the test playbooks below, which declare no configuration.
"""

import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connector_sdk.testing import FakeConnector
from vibesoar_connectors_mock import MockSuite, build_suite
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ApprovalDecision
from vibesoar_contracts.playbooks import (
    PlaybookDefinition,
    PlaybookRun,
    PlaybookRunStatus,
    PlaybookStart,
)
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings
from vibesoar_policy.config.response.active import use_response
from vibesoar_policy.config.response.compiled import CompiledResponse, PlaybookValues
from vibesoar_policy.config.response.compiler import compile_baseline
from vibesoar_worker.actions import ActionService, FourEyesViolationError
from vibesoar_worker.playbooks import (
    DbChildTaskWriter,
    ExternalSoarStub,
    OrchestrationConnector,
    PlaybookEngine,
    PlaybookLibrary,
    load_playbook,
)

INCIDENT = "SEC-INC-48213"
FW_REQ = "FW-REQ-31402"
STARTER = "rkeller"
APPROVER = "rhuber"
SECOND_APPROVER = "msteiner"
DEVICE = "device:laptop-zh-0412"
C2_IP = "203.0.113.47"

CREDENTIAL_STEALER_INPUTS: dict[str, JsonValue] = {
    "deviceId": DEVICE,
    "userId": "jmeier",
    "c2Ip": C2_IP,
}

USERS = [
    (STARTER, "Reto Keller", ["analyst_l2"]),
    (APPROVER, "Rita Huber", ["approver"]),
    (SECOND_APPROVER, "Marco Steiner", ["approver"]),
]
GROUPS = [
    ("soc-l2", "SOC Level 2", "detection"),
    ("vulnerability-management", "Vulnerability Management", "detection"),
    ("network-security", "Network Security", "firewall_policy"),
]


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _with_database(url: str, name: str) -> str:
    return make_url(url).set(database=name).render_as_string(hide_password=False)


def _seed(url: str) -> None:
    created = datetime(2026, 10, 27, 7, 42, tzinfo=UTC)
    engine = sync_engine(url)
    try:
        with Session(engine) as session, session.begin():
            for user_id, name, roles in USERS:
                session.execute(insert(db.User).values(id=user_id, display_name=name, roles=roles))
            for group_id, name, capability in GROUPS:
                session.execute(
                    insert(db.AssignmentGroup).values(id=group_id, name=name, capability=capability)
                )
            session.execute(
                insert(db.Ticket).values(
                    id=INCIDENT,
                    type="incident",
                    title="Credential stealer on LAPTOP-ZH-0412",
                    state="contained",
                    priority="high",
                    classification="confidential",
                    assignment_group_id="soc-l2",
                    assignee_id=STARTER,
                    created_at=created,
                )
            )
            session.execute(
                insert(db.Ticket).values(
                    id=FW_REQ,
                    type="firewall_request",
                    title="Office clients to Srv-Finance SMB",
                    state="implemented",
                    priority="medium",
                    classification="internal",
                    assignment_group_id="network-security",
                    created_at=created,
                )
            )
    finally:
        engine.dispose()


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = _with_database(server, name)
    try:
        upgrade(url)
        _seed(url)
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
def psycopg_url(database_url: str) -> str:
    return make_url(database_url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = async_engine(database_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


TEST_PLAYBOOKS = """
id: blast-radius-check
version: 1
title: Blast radius check
appliesTo: [incident]
inputs:
  - {name: deviceIds, title: Devices, type: entity_ids}
steps:
  - id: isolate-many
    type: action
    title: Isolate the devices
    actionId: fake.isolate_device
    params: {deviceIds: "{{ inputs.deviceIds }}", comment: "{{ ticket.id }}"}
  - id: collect
    type: action
    title: Collect logs
    actionId: fake.collect_logs
---
id: gates
version: 1
title: Gates
appliesTo: [incident]
steps:
  - {id: dual, type: approval, title: Two approvers, approvals: 2}
  - {id: after, type: action, title: Collect logs, actionId: fake.collect_logs}
---
id: branching
version: 1
title: Branching
appliesTo: [incident]
inputs:
  - {name: extraDevices, title: Extra devices, type: entity_ids, required: false}
steps:
  - id: first
    type: action
    title: Wipe a device
    actionId: fake.wipe_device
    continueOnFailure: true
    params: {deviceIds: ["device:laptop-zh-0412"]}
  - id: by-input
    type: condition
    title: Extra devices given
    when: {var: inputs.extraDevices, op: not_empty}
    then:
      - id: isolate-extra
        type: action
        title: Isolate extra devices
        actionId: fake.isolate_device
        params: {deviceIds: "{{ inputs.extraDevices }}"}
    otherwise:
      - {id: no-extra, type: action, title: Collect logs, actionId: fake.collect_logs}
  - id: by-status
    type: condition
    title: Did the wipe fail
    when: {var: steps.first.status, op: equals, value: failed}
    then:
      - id: escalate
        type: child_task
        title: Escalate to network security
        ticketType: firewall_change
        assignmentGroupId: network-security
        taskTitle: "Escalation for {{ ticket.id }}"
---
id: overlay-phishing
version: 1
title: Phishing triage in the external SOAR
appliesTo: [incident]
mode: overlay
overlay: {connectorId: external-soar, externalPlaybookId: pb-phishing-v3}
inputs:
  - {name: sender, title: Sender, type: string}
---
id: overlay-unwired
version: 1
title: Overlay without connector
appliesTo: [incident]
mode: overlay
overlay: {connectorId: other-soar, externalPlaybookId: pb-x}
---
id: broken
version: 1
title: Broken
appliesTo: [incident]
steps:
  - {id: bad, type: action, title: Bad params, actionId: fake.isolate_device, params: {}}
  - {id: unknown, type: action, title: Unknown action, actionId: nothing.here}
"""


def extra_definitions() -> list[PlaybookDefinition]:
    return [load_playbook(part) for part in TEST_PLAYBOOKS.split("\n---\n")]


def response_v1() -> CompiledResponse:
    """``response`` version 1 with the test playbooks' (empty) values."""
    return compile_baseline().with_values(
        *(PlaybookValues(d.id, d.version, {}) for d in extra_definitions())
    )


@pytest.fixture(autouse=True)
def bound_response() -> Iterator[CompiledResponse]:
    with use_response(response_v1()) as compiled:
        yield compiled


@dataclass
class World:
    engine: PlaybookEngine
    service: ActionService
    sessions: async_sessionmaker[AsyncSession]
    suite: MockSuite
    fake: FakeConnector
    soar: ExternalSoarStub
    deferred: list[UUID] = field(default_factory=list)

    async def drain(self) -> None:
        """What the queue does: execute every deferred run."""
        while self.deferred:
            run_id = self.deferred.pop(0)
            await self.service.execute_run(run_id, final_attempt=True)

    async def start(
        self,
        playbook_id: str,
        inputs: dict[str, JsonValue] | None = None,
        *,
        ticket_id: str = INCIDENT,
        key: str | None = None,
    ) -> PlaybookRun:
        return await self.engine.start(
            ticket_id,
            PlaybookStart(
                playbook_id=playbook_id,
                inputs=inputs or {},
                idempotency_key=key or f"test-{uuid.uuid4()}",
            ),
            started_by=STARTER,
        )

    async def approve_current(self, run: PlaybookRun, approver: str = APPROVER) -> None:
        step = next(s for s in run.steps if s.step_id == run.current_step_id)
        assert step.action_run_id is not None
        await self.service.decide(
            UUID(step.action_run_id), approver_id=approver, decision=ApprovalDecision.APPROVE
        )

    async def drive(self, run: PlaybookRun) -> PlaybookRun:
        """Approve every waiting step (as APPROVER, and the second step of a critical action
        as SECOND_APPROVER) and execute until the run is finished."""
        ref = run.ref()
        for _ in range(50):
            if run.status is PlaybookRunStatus.WAITING_FOR_APPROVAL:
                try:
                    await self.approve_current(run)
                except FourEyesViolationError:
                    await self.approve_current(run, approver=SECOND_APPROVER)
            elif run.status is not PlaybookRunStatus.RUNNING:
                return run
            await self.drain()
            run = await self.engine.advance(ref)
        msg = "playbook did not finish"
        raise AssertionError(msg)

    async def action_runs(self, run: PlaybookRun) -> list[db.ActionRun]:
        async with self.sessions() as session:
            rows = await session.scalars(
                select(db.ActionRun)
                .where(db.ActionRun.idempotency_key.like(f"pb:{run.id}:%"))
                .order_by(db.ActionRun.created_at)
            )
            return list(rows)

    async def run_events(self, run: PlaybookRun) -> list[db.OutboxEvent]:
        """Outbox events of the run itself and of its action runs, in order."""
        run_ids = [str(r.id) for r in await self.action_runs(run)]
        async with self.sessions() as session:
            rows = await session.scalars(
                select(db.OutboxEvent)
                .where(db.OutboxEvent.aggregate_id.in_([run.id, *run_ids]))
                .order_by(db.OutboxEvent.id)
            )
            return list(rows)


def status_of(run: PlaybookRun, step_id: str) -> str:
    return next(s.status.value for s in run.steps if s.step_id == step_id)


@pytest.fixture
async def world(sessions: async_sessionmaker[AsyncSession]) -> World:
    suite = build_suite()
    fake = FakeConnector()
    soar = ExternalSoarStub()
    registry = ConnectorRegistry()
    await suite.register(registry)
    await registry.register(fake)
    await registry.register(soar)
    await registry.register(OrchestrationConnector(DbChildTaskWriter(sessions)))
    deferred: list[UUID] = []

    async def defer(run_id: UUID) -> None:
        deferred.append(run_id)

    service = ActionService(sessions, registry, defer=defer)
    library = PlaybookLibrary([*PlaybookLibrary.builtin(), *extra_definitions()])
    engine = PlaybookEngine(service, sessions, library)
    return World(engine, service, sessions, suite, fake, soar, deferred)
