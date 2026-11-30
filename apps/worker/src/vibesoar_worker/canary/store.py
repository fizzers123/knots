"""Database side of canaries: runs, the facts each step checks, closing, degrading.

Every function expects a session in system scope (``apply_system_scope``): canaries are
KNOTS' own writer, like detection. ``canary_runs`` holds ids, statuses, durations and
step and field names only, never a record value (migration 0014: ``app_rw`` inserts,
updates the columns a running run fills in, never deletes).
"""

import uuid
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from pydantic import JsonValue
from sqlalchemy import ColumnElement, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.content_tests import (
    AUDIT_CANARY_RUN,
    AUDIT_FLOW_DEGRADED,
    CanaryRun,
    CanaryRunStatus,
    CanaryStep,
    CanaryStepName,
    CanaryTrigger,
)
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import (
    IN_PROD_STATUSES,
    FlowEnvironment,
    FlowRunStatus,
    FlowVersionStatus,
    RunEnvironment,
    previous_prod_version,
)
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db import models as db
from vibesoar_worker.canary.views import flow_versions
from vibesoar_worker.detection.store import SYSTEM_ACTOR_ID, SYSTEM_ACTOR_NAME

CANARY_AGGREGATE = "canary_run"
FLOW_VERSION_AGGREGATE = "flow_version"
TRANSITIONED = "ticket.transitioned"
PROMOTED = "flow.promoted_to_prod"
ROLLED_BACK = "flow.rolled_back"
NOTEBOOK_PROMOTED = "notebook.promoted_to_prod"
NOTEBOOK_ROLLED_BACK = "notebook.rolled_back"
"""NB-015's switches of a notebook version (``AUDIT_NOTEBOOK_*``): for a Silver record
notebook, a Gold notebook, a moved Silver, Decide or Enrich notebook, whose versions are
flow versions, the switch wants the flow canary of that version (NB-037)."""
FLOW_KINDS: Final = frozenset({"silver", "gold", "decide", "enrich"})
"""Notebook kinds whose versions are flow versions: their switch wants the flow canary."""
DUPLICATE_WINDOW: Final = timedelta(minutes=5)
"""A ``flow.*`` and a ``notebook.*`` event of the same flow, version and trigger this close
together are one change: it gets one canary."""
AUDIT_FLOW_RECOVERED = "flow.recovered"
"""A degraded version passed a later canary and is ``in_prod`` again (LR-4)."""


def run_of(row: db.CanaryRun) -> CanaryRun:
    return CanaryRun(
        id=str(row.id),
        flow_id=row.flow_id,
        automation_id=row.automation_id,
        version=row.version,
        trigger=row.trigger,
        status=row.status,
        started_at=row.started_at,
        ended_at=row.ended_at,
        steps=[CanaryStep.model_validate(s) for s in row.steps],
        ticket_id=row.ticket_id,
        error_summary=row.error_summary,
    )


def steps_json(steps: Sequence[CanaryStep]) -> list[dict[str, object]]:
    return [dict(s.model_dump(mode="json", by_alias=True)) for s in steps]


async def insert_run(
    session: AsyncSession,
    *,
    run_id: uuid.UUID,
    flow_id: str | None,
    version: int | None,
    automation_id: str | None,
    trigger: CanaryTrigger,
    started_at: datetime,
    steps: Sequence[CanaryStep],
    registered_signal_ids: Sequence[str] = (),
    canary_entity_ids: Sequence[str] = (),
) -> db.CanaryRun:
    """Insert the run with its registration (LR-1): the signal ids its events become and
    the canary entities it declares. Committed **before** the injection, so the intake
    knows the run's signals; ``app_rw`` can never change the registration afterwards."""
    row = db.CanaryRun(
        id=run_id,
        flow_id=flow_id,
        version=version,
        automation_id=automation_id,
        trigger=trigger,
        status=CanaryRunStatus.RUNNING,
        started_at=started_at,
        steps=steps_json(steps),
        registered_signal_ids=list(registered_signal_ids),
        canary_entity_ids=list(canary_entity_ids),
    )
    session.add(row)
    await session.flush()
    return row


async def lock_run(session: AsyncSession, run_id: uuid.UUID) -> db.CanaryRun | None:
    """The running run, locked; ``None`` if it finished or another worker holds it."""
    return await session.scalar(
        select(db.CanaryRun)
        .where(db.CanaryRun.id == run_id, db.CanaryRun.status == CanaryRunStatus.RUNNING)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )


async def running_ids(session: AsyncSession, limit: int = 100) -> list[uuid.UUID]:
    return [run_id for run_id, _ in await running(session, limit)]


async def running(session: AsyncSession, limit: int = 100) -> list[tuple[uuid.UUID, str | None]]:
    """The running runs, oldest first, each with its flow (``None`` for an automation)."""
    rows = await session.execute(
        select(db.CanaryRun.id, db.CanaryRun.flow_id)
        .where(db.CanaryRun.status == CanaryRunStatus.RUNNING)
        .order_by(db.CanaryRun.started_at)
        .limit(limit)
    )
    return [(run_id, flow_id) for run_id, flow_id in rows]


async def has_running(
    session: AsyncSession, *, flow_id: str | None, automation_id: str | None
) -> bool:
    found = await session.scalar(
        select(db.CanaryRun.id)
        .where(
            db.CanaryRun.status == CanaryRunStatus.RUNNING,
            db.CanaryRun.flow_id == flow_id
            if flow_id is not None
            else db.CanaryRun.flow_id.is_(None),
            db.CanaryRun.automation_id == automation_id
            if automation_id is not None
            else db.CanaryRun.automation_id.is_(None),
        )
        .limit(1)
    )
    return found is not None


def emit_finished(session: AsyncSession, run: CanaryRun) -> None:
    """``canary.run_finished``: one audit record per run (no work item, so no activity)."""
    failed = next((s.name.value for s in run.steps if s.status.value == "failed"), None)
    payload: dict[str, JsonValue] = {
        "runId": run.id,
        "flowId": run.flow_id,
        "automationId": run.automation_id,
        "version": run.version,
        "trigger": run.trigger.value,
        "status": run.status.value,
        "failedStep": failed,
        "ticketId": run.ticket_id,
        "errorSummary": run.error_summary,
    }
    session.add(
        db.OutboxEvent(
            event_type=AUDIT_CANARY_RUN,
            aggregate_type=CANARY_AGGREGATE,
            aggregate_id=run.id,
            actor_id=None,
            payload=payload,
        )
    )


async def signals(session: AsyncSession, ids: Sequence[uuid.UUID]) -> list[db.Signal]:
    if not ids:
        return []
    return list(await session.scalars(select(db.Signal).where(db.Signal.id.in_(list(ids)))))


@dataclass(frozen=True)
class BronzeFact:
    """A canary item's Bronze row: id, hash and hour only (never the payload)."""

    id: uuid.UUID
    payload_sha256: str
    received_at: datetime
    source_id: str


async def bronze_rows(session: AsyncSession, ids: Sequence[uuid.UUID]) -> list[BronzeFact]:
    """The Bronze rows of ``ids`` (the canary's signal ids are its Bronze ids), oldest
    first (a re-read on a later day is a second row of the same id)."""
    if not ids:
        return []
    rows = await session.execute(
        select(
            db.BronzeEvent.id,
            db.BronzeEvent.payload_sha256,
            db.BronzeEvent.received_at,
            db.BronzeEvent.source_id,
        )
        .where(db.BronzeEvent.id.in_(list(ids)))
        .order_by(db.BronzeEvent.received_at)
    )
    return [BronzeFact(i, sha, at, source) for i, sha, at, source in rows]


async def sealed_hours(
    session: AsyncSession, source_id: str, hours: Sequence[datetime]
) -> frozenset[datetime]:
    """The hours of ``hours`` that ``source_id`` has a Bronze seal for."""
    if not hours:
        return frozenset()
    found = await session.scalars(
        select(db.BronzeSeal.hour).where(
            db.BronzeSeal.source_id == source_id, db.BronzeSeal.hour.in_(list(hours))
        )
    )
    return frozenset(found)


async def earlier_scheduled_run(
    session: AsyncSession, row: db.CanaryRun, *, started_before: datetime, since: datetime
) -> db.CanaryRun | None:
    """The latest scheduled run of the same subject started in ``[since, started_before)``
    (the one whose hour the seal task has sealed by now)."""
    subject = (
        db.CanaryRun.flow_id == row.flow_id
        if row.flow_id is not None
        else db.CanaryRun.automation_id == row.automation_id
    )
    found: db.CanaryRun | None = await session.scalar(
        select(db.CanaryRun)
        .where(
            subject,
            db.CanaryRun.id != row.id,
            db.CanaryRun.trigger == CanaryTrigger.SCHEDULE,
            db.CanaryRun.started_at >= since,
            db.CanaryRun.started_at < started_before,
        )
        .order_by(db.CanaryRun.started_at.desc())
        .limit(1)
    )
    return found


async def ticket(session: AsyncSession, ticket_id: str) -> db.Ticket | None:
    return await session.get(db.Ticket, ticket_id, populate_existing=True)


async def tags(session: AsyncSession, ticket_id: str) -> frozenset[str]:
    rows = await session.scalars(
        select(db.TicketTag.tag_id).where(db.TicketTag.ticket_id == ticket_id)
    )
    return frozenset(str(t) for t in rows)


async def sections(session: AsyncSession, ticket_id: str) -> list[db.ContextSection]:
    return list(
        await session.scalars(
            select(db.ContextSection).where(db.ContextSection.ticket_id == ticket_id)
        )
    )


@dataclass(frozen=True)
class FlowRunFacts:
    succeeded: bool
    failed: bool


async def prod_flow_runs(
    session: AsyncSession, flow_id: str, version: int, since: datetime
) -> FlowRunFacts:
    rows = list(
        await session.scalars(
            select(db.FlowRun.status).where(
                db.FlowRun.flow_id == flow_id,
                db.FlowRun.version == version,
                db.FlowRun.environment == RunEnvironment.PROD,
                db.FlowRun.started_at >= since,
            )
        )
    )
    return FlowRunFacts(
        succeeded=FlowRunStatus.SUCCEEDED in rows,
        failed=any(s is not FlowRunStatus.SUCCEEDED for s in rows),
    )


async def rule_enabled(session: AsyncSession, rule_id: str) -> bool:
    rule = await session.get(db.AutomationRule, rule_id, populate_existing=True)
    return rule is not None and rule.enabled


async def automation_runs(
    session: AsyncSession, rule_id: str, ticket_id: str | None, refs: Sequence[str]
) -> list[db.AutomationRun]:
    """The rule's firings on the canary item or on the canary's signals."""
    match: list[ColumnElement[bool]] = [db.AutomationRun.trigger_ref.in_(list(refs) or [""])]
    if ticket_id is not None:
        match.append(db.AutomationRun.ticket_id == ticket_id)
    return list(
        await session.scalars(
            select(db.AutomationRun).where(db.AutomationRun.rule_id == rule_id, or_(*match))
        )
    )


async def close_ticket(session: AsyncSession, ticket_id: str, now: datetime) -> str | None:
    """Walk the canary item to its closed state along the workflow, one
    ``ticket.transitioned`` event per step (one activity note and one audit record each),
    as the system actor. Returns the final state, ``None`` if there is no such item."""
    row = await session.get(db.Ticket, ticket_id, with_for_update=True, populate_existing=True)
    if row is None:
        return None
    workflow = workflow_for(row.type)
    closed = set(workflow.closed_states)
    await _system_actor(session)
    for _ in range(len(workflow.states)):
        if row.state in closed:
            break
        targets = [t.to_state for t in workflow.transitions if t.from_state == row.state]
        nxt = next((t for t in targets if t in closed), targets[0] if targets else None)
        if nxt is None:
            break
        previous, row.state, row.updated_at = row.state, nxt, now
        await session.flush()
        session.add(
            db.OutboxEvent(
                event_type=TRANSITIONED,
                aggregate_type="ticket",
                aggregate_id=ticket_id,
                actor_id=SYSTEM_ACTOR_ID,
                payload={
                    "ticketId": ticket_id,
                    "fromState": previous,
                    "toState": nxt,
                    "slaMet": [],
                    "reason": "canary",
                },
            )
        )
    await session.flush()
    return row.state


async def _system_actor(session: AsyncSession) -> None:
    await session.execute(
        insert(db.User)
        .values(id=SYSTEM_ACTOR_ID, display_name=SYSTEM_ACTOR_NAME, roles=[], active=False)
        .on_conflict_do_nothing()
    )


async def degrade(
    session: AsyncSession,
    flow_id: str,
    version: int,
    run_id: uuid.UUID,
    failed_step: str,
    now: datetime,
) -> bool:
    """Mark the version PROD runs ``degraded`` after a failing canary (LIVE L10). It keeps
    running (``IN_PROD_STATUSES``); any platform admin may roll back. ``False`` when the
    version is no longer the ``in_prod`` one (already degraded, rolled back, retired)."""
    row = await session.scalar(
        select(db.FlowVersion)
        .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == version)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None or row.status is not FlowVersionStatus.IN_PROD:
        return False
    row.status, row.environment = FlowVersionStatus.DEGRADED, FlowEnvironment.PROD
    row.degraded_at, row.degraded_canary_run_id = now, run_id
    await session.flush()
    rollback = await rollback_target(session, flow_id)
    payload: dict[str, JsonValue] = {
        "flowId": flow_id,
        "version": version,
        "canaryRunId": str(run_id),
        "failedStep": failed_step,
        "rollbackVersion": rollback,
    }
    session.add(
        db.OutboxEvent(
            event_type=AUDIT_FLOW_DEGRADED,
            aggregate_type=FLOW_VERSION_AGGREGATE,
            aggregate_id=f"{flow_id}:{version}",
            actor_id=None,
            payload=payload,
        )
    )
    await session.flush()
    return True


async def scheduled_failure_streak(
    session: AsyncSession, flow_id: str, version: int, flow_steps: Sequence[CanaryStepName]
) -> int:
    """Consecutive finished **scheduled** canaries of the version, newest first, that
    failed in one of ``flow_steps`` (LR-4). ``error`` runs (the canary could not judge)
    neither count nor break the streak; a pass or another failure ends it."""
    rows = await session.scalars(
        select(db.CanaryRun)
        .where(
            db.CanaryRun.flow_id == flow_id,
            db.CanaryRun.version == version,
            db.CanaryRun.trigger == CanaryTrigger.SCHEDULE,
            db.CanaryRun.status != CanaryRunStatus.RUNNING,
        )
        .order_by(db.CanaryRun.started_at.desc(), db.CanaryRun.id.desc())
        .limit(50)
    )
    streak = 0
    for row in rows:
        if row.status is CanaryRunStatus.ERROR:
            continue
        if row.status is not CanaryRunStatus.FAILED:
            break
        failed = next(
            (
                s.name
                for s in map(CanaryStep.model_validate, row.steps)
                if s.status.value == "failed"
            ),
            None,
        )
        if failed not in flow_steps:
            break
        streak += 1
    return streak


async def recover(
    session: AsyncSession, flow_id: str, version: int, run_id: uuid.UUID, now: datetime
) -> bool:
    """A degraded version that still runs in PROD passed a later canary (LR-4): it is
    ``in_prod`` again, ``degraded_at`` is cleared, so ``previous_prod_version`` may return
    to it after a later promotion. One ``flow.recovered`` event (audit). ``False`` when the
    version is not the degraded one PROD runs."""
    row = await session.scalar(
        select(db.FlowVersion)
        .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == version)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None or row.status is not FlowVersionStatus.DEGRADED:
        return False
    previous_run = row.degraded_canary_run_id
    row.status, row.environment = FlowVersionStatus.IN_PROD, FlowEnvironment.PROD
    row.degraded_at, row.degraded_canary_run_id = None, None
    await session.flush()
    payload: dict[str, JsonValue] = {
        "flowId": flow_id,
        "version": version,
        "canaryRunId": str(run_id),
        "degradedCanaryRunId": None if previous_run is None else str(previous_run),
        "recoveredAt": now.isoformat(),
    }
    session.add(
        db.OutboxEvent(
            event_type=AUDIT_FLOW_RECOVERED,
            aggregate_type=FLOW_VERSION_AGGREGATE,
            aggregate_id=f"{flow_id}:{version}",
            actor_id=None,
            payload=payload,
        )
    )
    await session.flush()
    return True


async def rollback_target(session: AsyncSession, flow_id: str) -> int | None:
    """``previous_prod_version`` over the flow's versions (the contract's rule)."""
    found = previous_prod_version(await flow_versions(session, flow_id))
    return None if found is None else found.version


@dataclass(frozen=True)
class FlowInProd:
    flow_id: str
    version: int
    status: FlowVersionStatus


async def flows_in_prod(session: AsyncSession) -> list[FlowInProd]:
    """Enabled flows and the version PROD runs (``in_prod`` or ``degraded``). A Gold
    notebook's flow is never enabled (ND11), yet the Gold runtime computes its PROD version
    whatever the capability switch says: a Gold flow with a version in PROD is live
    (NB-040), so it has its promotion canary before the switch and its periodic canary
    after a rollback to ``legacy``."""
    live = or_(db.Flow.enabled.is_(True), db.Flow.notebook_kind == NotebookKind.GOLD)
    rows = await session.execute(
        select(db.FlowVersion.flow_id, db.FlowVersion.version, db.FlowVersion.status)
        .join(db.Flow, db.Flow.id == db.FlowVersion.flow_id)
        .where(live, db.FlowVersion.status.in_(sorted(IN_PROD_STATUSES)))
        .order_by(db.FlowVersion.flow_id)
    )
    return [FlowInProd(f, v, s) for f, v, s in rows]


async def enabled_rules(session: AsyncSession) -> list[str]:
    rows = await session.scalars(
        select(db.AutomationRule.id)
        .where(db.AutomationRule.enabled.is_(True))
        .order_by(db.AutomationRule.id)
    )
    return list(rows)


@dataclass(frozen=True)
class ProdChange:
    """A promotion or rollback that wants its canary."""

    flow_id: str
    version: int
    trigger: CanaryTrigger
    at: datetime


async def notebook_flow_id(session: AsyncSession, payload: Mapping[str, object]) -> str | None:
    """The flow of a notebook switch whose versions are flow versions (Silver, Gold, Decide,
    Enrich; NB-015): the payload's ``flowId`` (a rollback names it), else the ``flows`` row of
    the notebook (``capability_id`` and ``notebook_stem``): a moved notebook keeps its legacy
    flow id (ND13, ``sentinel``), a new one is ``<capability>--<stem>``. ``None`` for a Bronze
    or Act notebook (their rounds are ``notebooks.py``'s and ``connectors.py``'s)."""
    notebook_id, kind = payload.get("notebookId"), payload.get("kind")
    if not isinstance(notebook_id, str) or kind not in FLOW_KINDS:
        return None
    named = payload.get("flowId")
    if isinstance(named, str):
        return named
    capability, separator, stem = notebook_id.partition("/")
    if not separator or capability not in {c.value for c in Capability}:
        return None
    owner = Capability(capability)
    return await session.scalar(
        select(db.Flow.id).where(db.Flow.capability_id == owner, db.Flow.notebook_stem == stem)
    )


async def purge_records(session: AsyncSession) -> int:
    """``canary_records`` written more than 2 days ago (migration 0034's purge)."""
    found = await session.scalar(select(func.canary_records_purge()))
    return int(found or 0)


async def prod_changes(
    session: AsyncSession, since: datetime, *, not_runs: Collection[str] = ()
) -> list[ProdChange]:
    """Promotions (``flow.promoted_to_prod``, LV-012 / KN-014) and rollbacks
    (``flow.rolled_back``) recorded in the outbox since ``since`` that have no canary run
    of that trigger for that version after them yet. ``not_runs``: runs that do not count
    (the flow canaries of a connector round judge the connector, CN-024). The same change
    told twice (both event families within the duplicate window) is one canary: its first
    event decides."""
    events = await session.scalars(
        select(db.OutboxEvent)
        .where(
            db.OutboxEvent.event_type.in_(
                [PROMOTED, ROLLED_BACK, NOTEBOOK_PROMOTED, NOTEBOOK_ROLLED_BACK]
            ),
            db.OutboxEvent.occurred_at >= since,
        )
        .order_by(db.OutboxEvent.occurred_at, db.OutboxEvent.id)
        .limit(200)
    )
    changes: list[ProdChange] = []
    seen: list[tuple[tuple[str, int, CanaryTrigger], bool, datetime]] = []
    for event in list(events):
        promoted = event.event_type in (PROMOTED, NOTEBOOK_PROMOTED)
        flow_event = event.event_type in (PROMOTED, ROLLED_BACK)
        flow_id = (
            event.payload.get("flowId")
            if flow_event
            else await notebook_flow_id(session, event.payload)
        )
        version = event.payload.get("version" if promoted else "toVersion")
        if not isinstance(flow_id, str) or not isinstance(version, int):
            continue
        trigger = CanaryTrigger.PROMOTION if promoted else CanaryTrigger.ROLLBACK
        key = (flow_id, version, trigger)
        twin = any(
            k == key and family != flow_event and event.occurred_at - at <= DUPLICATE_WINDOW
            for k, family, at in seen
        )
        seen.append((key, flow_event, event.occurred_at))
        if twin:
            continue
        done = await session.scalar(
            select(db.CanaryRun.id)
            .where(
                db.CanaryRun.flow_id == flow_id,
                db.CanaryRun.version == version,
                db.CanaryRun.trigger == trigger,
                db.CanaryRun.started_at >= event.occurred_at,
                db.CanaryRun.id.notin_([uuid.UUID(r) for r in not_runs]),
            )
            .limit(1)
        )
        if done is None:
            changes.append(ProdChange(flow_id, version, trigger, event.occurred_at))
    return changes
