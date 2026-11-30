"""The built-in orchestration connector: approval gates and child tasks as catalog actions.

Making them actions means they run through the same action engine as connector actions:
an approval gate is an action run that waits for one (``high``) or two (``critical``)
approvals, so requester-is-not-approver and one-person-one-step (NFR-05) are enforced by
``ActionService.decide``; a child task is created at most once per run (queued -> running
claim) and once per idempotency key (deterministic outbox event id).
"""

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Protocol
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ActionParams,
    ActionSpec,
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    PermanentConnectorError,
    QueryResult,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability, ConnectorState, Priority, RiskClass, TicketType
from vibesoar_contracts.ids import TICKET_PREFIX, GroupId, Slug, TicketId, UserId, Uuid
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db import models as db
from vibesoar_policy.sla import vulnerability_due_at

CONNECTOR_ID = "vibesoar-orchestration"
APPROVAL_GATE = "playbook.approval_gate"
DUAL_APPROVAL_GATE = "playbook.dual_approval_gate"
CHILD_TASK = "playbook.child_task"
EVENT_NAMESPACE = uuid5(NAMESPACE_URL, "urn:vibesoar:playbooks")


class GateParams(ActionParams):
    playbook_run_id: Uuid
    step_id: Slug


class ChildTaskParams(ActionParams):
    parent_ticket_id: TicketId
    ticket_type: TicketType
    title: str = Field(min_length=1, max_length=300)
    priority: Priority
    assignment_group_id: GroupId
    requested_by: UserId


class ChildTaskWriter(Protocol):
    async def create(self, params: ChildTaskParams, *, idempotency_key: str) -> str:
        """Create the child ticket (once per key) and return its id."""
        ...


SPECS: tuple[ActionSpec, ...] = (
    ActionSpec(
        id=APPROVAL_GATE,
        connector_id=CONNECTOR_ID,
        capability=Capability.ORCHESTRATION,
        title="Approval gate",
        risk_class=RiskClass.HIGH,
        params_model=GateParams,
        supports_dry_run=True,
    ),
    ActionSpec(
        id=DUAL_APPROVAL_GATE,
        connector_id=CONNECTOR_ID,
        capability=Capability.ORCHESTRATION,
        title="Approval gate (two approvers)",
        risk_class=RiskClass.CRITICAL,
        params_model=GateParams,
        supports_dry_run=True,
    ),
    ActionSpec(
        id=CHILD_TASK,
        connector_id=CONNECTOR_ID,
        capability=Capability.TICKETING,
        title="Create child task",
        risk_class=RiskClass.LOW,
        params_model=ChildTaskParams,
        supports_dry_run=True,
    ),
)


class OrchestrationConnector:
    """Implements the SDK ``Connector`` protocol; registered like any product connector."""

    def __init__(self, child_tasks: ChildTaskWriter) -> None:
        self._child_tasks = child_tasks

    async def describe(self) -> ConnectorDescription:
        return ConnectorDescription(
            id=CONNECTOR_ID,
            product="KNOTS orchestration",
            capabilities=[Capability.ORCHESTRATION, Capability.TICKETING],
            actions=list(SPECS),
        )

    async def health(self) -> HealthReport:
        return HealthReport(state=ConnectorState.OK)

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        return []

    async def fetch_inventory(self) -> list[InventoryItem]:
        return []

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        msg = f"HTTP 404 unknown query kind {kind}"
        raise PermanentConnectorError(msg)

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        if isinstance(params, GateParams) and action_id in (APPROVAL_GATE, DUAL_APPROVAL_GATE):
            message = "approval gate would pass" if dry_run else "approval gate passed"
            return ExecutionResult(dry_run=dry_run, message=message)
        if isinstance(params, ChildTaskParams) and action_id == CHILD_TASK:
            if dry_run:
                return ExecutionResult(
                    dry_run=True,
                    message=f"would create a {params.ticket_type.value} task "
                    f"for {params.assignment_group_id}",
                )
            ticket_id = await self._child_tasks.create(params, idempotency_key=idempotency_key)
            return ExecutionResult(
                dry_run=False,
                message=f"created {ticket_id}",
                data={"childTicketId": ticket_id},
            )
        msg = f"HTTP 404 unknown action {action_id}"
        raise PermanentConnectorError(msg)


class DbChildTaskWriter:
    """Inserts the child ticket and its ``ticket.created`` event in one transaction.

    The event id is derived from the idempotency key, so a second call with the same key
    finds the first ticket instead of creating another one. The payload has the keys of
    the ticketing module's ``ticket.created`` (VS-013); titles never enter the outbox.

    A vulnerability child inherits the parent's affected services and is due by the
    remediation SLA of their strictest instance (``vibesoar_policy.sla``, ADR 0013).
    """

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def create(self, params: ChildTaskParams, *, idempotency_key: str) -> str:
        event_id = uuid5(EVENT_NAMESPACE, f"child-task:{idempotency_key}")
        async with self._sessions() as session, session.begin():
            existing = await self._existing(session, event_id)
            if existing is not None:
                return existing
            parent = await session.get(db.Ticket, params.parent_ticket_id)
            if parent is None:
                msg = "HTTP 422 unknown parent ticket"
                raise PermanentConnectorError(msg)
            if await session.get(db.AssignmentGroup, params.assignment_group_id) is None:
                msg = "HTTP 422 unknown assignment group"
                raise PermanentConnectorError(msg)
            now = datetime.now(UTC)
            service_ids, due_at = await self._vulnerability_sla(session, params, parent.id, now)
            number = await session.scalar(select(func.nextval("ticket_number_seq")))
            ticket_id = f"{TICKET_PREFIX[params.ticket_type]}-{number}"
            state = workflow_for(params.ticket_type).initial_state
            inserted = await session.scalar(
                insert(db.OutboxEvent)
                .values(
                    event_id=event_id,
                    event_type="ticket.created",
                    aggregate_type="ticket",
                    aggregate_id=ticket_id,
                    actor_id=params.requested_by,
                    payload={
                        "ticketId": ticket_id,
                        "type": params.ticket_type.value,
                        "state": state,
                        "priority": params.priority.value,
                        "classification": parent.classification.value,
                        "assignmentGroupId": params.assignment_group_id,
                        "assigneeId": None,
                        "parentId": parent.id,
                        "slaPolicyId": None,
                        "dueAt": None if due_at is None else due_at.isoformat(),
                        "serviceIds": list(service_ids),
                        "via": "orchestration",
                    },
                )
                .on_conflict_do_nothing(index_elements=["event_id"])
                .returning(db.OutboxEvent.id)
            )
            concurrent_call_with_the_same_key_won = inserted is None
            if concurrent_call_with_the_same_key_won:
                found = await self._existing(session, event_id)
                if found is None:
                    msg = "HTTP 409 child task conflict"
                    raise PermanentConnectorError(msg)
                return found
            session.add(
                db.Ticket(
                    id=ticket_id,
                    type=params.ticket_type,
                    title=params.title,
                    state=state,
                    priority=params.priority,
                    classification=parent.classification,
                    assignment_group_id=params.assignment_group_id,
                    requester_id=params.requested_by,
                    created_by=params.requested_by,
                    parent_id=parent.id,
                    created_at=now,
                    due_at=due_at,
                )
            )
            if service_ids:
                await session.flush()
                await session.execute(
                    insert(db.TicketService).values(
                        [{"ticket_id": ticket_id, "service_id": sid} for sid in service_ids]
                    )
                )
        return ticket_id

    async def _vulnerability_sla(
        self, session: AsyncSession, params: ChildTaskParams, parent_id: str, now: datetime
    ) -> tuple[list[str], datetime | None]:
        """The parent's services and the SLA due date, for a vulnerability child only."""
        if params.ticket_type is not TicketType.VULNERABILITY:
            return [], None
        service_ids = list(
            await session.scalars(
                select(db.TicketService.service_id)
                .where(db.TicketService.ticket_id == parent_id)
                .order_by(db.TicketService.service_id)
            )
        )
        if not service_ids:
            return [], None
        rows = await session.execute(
            select(db.ServiceInstance.environment, db.Service.criticality)
            .join(db.Service, db.Service.id == db.ServiceInstance.service_id)
            .where(db.ServiceInstance.service_id.in_(service_ids))
        )
        hosts = [(Environment(env), ServiceCriticality(crit)) for env, crit in rows]
        return service_ids, vulnerability_due_at(now, hosts)

    async def _existing(self, session: AsyncSession, event_id: UUID) -> str | None:
        found: str | None = await session.scalar(
            select(db.OutboxEvent.aggregate_id).where(db.OutboxEvent.event_id == event_id)
        )
        return found
