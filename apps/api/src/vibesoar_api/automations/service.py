"""Automation rules: list, read, switch on and off, and their runs (KN-014).

Rules (``vibesoar_policy``, ``automation.*``): ``soc_lead`` reads, enables and disables;
``platform_admin`` and ``auditor`` read. Enabling a rule whose playbook runs actions of
risk ``medium`` or higher needs two people: the first ``enableAutomationRule`` records
the request (``enableRequestedBy``) and the rule stays off; the same call by another
person switches it on. The person who asked can never be the one who switches it on
(the policy and the database both check). Disabling switches the rule off and drops any
pending request, so switching it on again needs two people again.

Rules are platform data without row level security; runs are under forced row level
security: a run on a work item is visible exactly when the work item is.

Events (aggregate ``automation_rule``, no work item: one audit record each, no activity
entry): ``automation_rule.enable_requested``, ``automation_rule.enabled``,
``automation_rule.disabled``. The reason is kept in the audit trail.

Scenario tests of a rule (LIVE L7, LV-012): a rule's scenarios live in the content
repository at ``capabilities/orchestration/automations/<rule>/scenarios/`` (legacy
``flows/automations/<rule>/scenarios/`` only where the commit has no such folder for the
rule: ``content_tests.automation_source``) and are read from the branch head; runs name
that commit. The worker finds them the same way and runs them with the built-in
normalisers of the sources and the rule switched on, every playbook as a dry run
(``vibesoar_worker.flows.scenarios``).
"""

import asyncio
import base64
import binascii
import json
import uuid
from datetime import datetime

from knots.repository import FlowRepository, RepositoryError
from pydantic import AwareDatetime, BaseModel, ConfigDict, ValidationError
from sqlalchemy import select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.flows import content_tests
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.automations import (
    AutomationCondition,
    AutomationRule,
    AutomationRun,
    AutomationToggle,
    AutomationTrigger,
)
from vibesoar_contracts.common import Page, PageQuery
from vibesoar_contracts.content_tests import (
    FlowScenario,
    ScenarioRun,
    ScenarioRunCreate,
    ScenarioRunQuery,
)
from vibesoar_contracts.enums import ErrorCode
from vibesoar_db import models as db
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy import Action, AutomationFacts, Reason, Resource, ResourceKind, can

AGGREGATE = "automation_rule"


def _resource(row: db.AutomationRule | None = None) -> Resource:
    if row is None:
        return Resource(kind=ResourceKind.AUTOMATION_RULE)
    return Resource(
        kind=ResourceKind.AUTOMATION_RULE,
        id=row.id,
        automation=AutomationFacts(
            requires_approval=row.requires_approval,
            max_risk_class=row.max_risk_class,
            enabled=row.enabled,
            enable_requested_by=row.enable_requested_by,
        ),
    )


def _not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Automation rule not found")


def rule_of(row: db.AutomationRule) -> AutomationRule:
    return AutomationRule(
        id=row.id,
        name=row.name,
        description=row.description,
        trigger=AutomationTrigger.model_validate(row.trigger),
        conditions=[AutomationCondition.model_validate(c) for c in row.conditions],
        playbook_id=row.playbook_id,
        enabled=row.enabled,
        requires_approval=row.requires_approval,
        max_risk_class=row.max_risk_class,
        enable_requested_by=row.enable_requested_by,
        enable_requested_at=row.enable_requested_at,
        enabled_by=row.enabled_by,
        enabled_at=row.enabled_at,
        updated_at=row.updated_at,
    )


def require_reader(principal: Principal) -> None:
    authorize(principal, Action.AUTOMATION_READ, _resource(), hide_existence=False)


async def list_rules(session: AsyncSession, principal: Principal) -> list[AutomationRule]:
    require_reader(principal)
    rows = await session.scalars(select(db.AutomationRule).order_by(db.AutomationRule.id))
    return [rule_of(r) for r in rows]


async def _rule(session: AsyncSession, rule_id: str, *, lock: bool = False) -> db.AutomationRule:
    statement = select(db.AutomationRule).where(db.AutomationRule.id == rule_id)
    if lock:
        statement = statement.with_for_update()
    row = await session.scalar(statement.execution_options(populate_existing=True))
    if row is None:
        raise _not_found()
    return row


async def get_rule(session: AsyncSession, principal: Principal, rule_id: str) -> AutomationRule:
    require_reader(principal)
    return rule_of(await _rule(session, rule_id))


async def enable(
    session: AsyncSession,
    principal: Principal,
    rule_id: str,
    body: AutomationToggle,
    now: datetime,
) -> AutomationRule:
    row = await _rule(session, rule_id, lock=True)
    decision = can(principal, Action.AUTOMATION_ENABLE, _resource(row))
    if not decision:
        if decision.reason is Reason.ALREADY_ENABLED:
            raise ApiError(
                409, ErrorCode.CONFLICT, "The rule is on already", {"reason": "already_enabled"}
            )
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": decision.reason.value})
    await ensure_caller(session, principal)
    if decision.reason is Reason.ENABLE_REQUESTED:
        row.enable_requested_by, row.enable_requested_at = principal.user_id, now
        event = "automation_rule.enable_requested"
    else:
        row.enabled, row.enabled_by, row.enabled_at = True, principal.user_id, now
        event = "automation_rule.enabled"
    row.updated_at = now
    await session.flush()
    emit(
        session,
        event_type=event,
        aggregate_type=AGGREGATE,
        aggregate_id=row.id,
        actor_id=principal.user_id,
        payload={
            "ruleId": row.id,
            "playbookId": row.playbook_id,
            "maxRiskClass": row.max_risk_class.value if row.max_risk_class else None,
            "requiresApproval": row.requires_approval,
            "requestedBy": row.enable_requested_by,
            "reason": body.reason,
        },
    )
    await session.flush()
    return rule_of(row)


async def disable(
    session: AsyncSession,
    principal: Principal,
    rule_id: str,
    body: AutomationToggle,
    now: datetime,
) -> AutomationRule:
    row = await _rule(session, rule_id, lock=True)
    authorize(principal, Action.AUTOMATION_DISABLE, _resource(row))
    pending = row.enable_requested_by is not None and not row.enabled
    if not row.enabled and not pending:
        raise ApiError(
            409, ErrorCode.CONFLICT, "The rule is off already", {"reason": "already_disabled"}
        )
    await ensure_caller(session, principal)
    was_enabled = row.enabled
    row.enabled, row.enabled_by, row.enabled_at = False, None, None
    row.enable_requested_by, row.enable_requested_at = None, None
    row.updated_at = now
    await session.flush()
    emit(
        session,
        event_type="automation_rule.disabled",
        aggregate_type=AGGREGATE,
        aggregate_id=row.id,
        actor_id=principal.user_id,
        payload={
            "ruleId": row.id,
            "wasEnabled": was_enabled,
            "cancelledRequest": pending,
            "reason": body.reason,
        },
    )
    await session.flush()
    return rule_of(row)


class _Cursor(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    t: AwareDatetime
    i: str


def _encode(row: db.AutomationRun) -> str:
    raw = json.dumps({"t": row.triggered_at.isoformat(), "i": str(row.id)})
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def _decode(cursor: str | None) -> _Cursor | None:
    if cursor is None:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        parsed = _Cursor.model_validate_json(base64.urlsafe_b64decode(padded.encode()))
        uuid.UUID(parsed.i)
    except (ValueError, binascii.Error, ValidationError):
        raise ApiError(
            422, ErrorCode.VALIDATION_FAILED, "Invalid cursor", {"field": "cursor"}
        ) from None
    return parsed


def run_of(row: db.AutomationRun) -> AutomationRun:
    return AutomationRun(
        id=str(row.id),
        rule_id=row.rule_id,
        triggered_at=row.triggered_at,
        trigger_ref=row.trigger_ref,
        ticket_id=row.ticket_id,
        playbook_run_id=str(row.playbook_run_id) if row.playbook_run_id else None,
        status=row.status,
        message=row.message,
    )


async def _readable(
    session: AsyncSession, principal: Principal, ticket_ids: set[str], now: datetime
) -> set[str]:
    if not ticket_ids:
        return set()
    found, _ = await tickets.scan(session, principal, [TicketRow.id.in_(sorted(ticket_ids))], now)
    return {t.row.id for t in found}


async def list_runs(
    session: AsyncSession, principal: Principal, rule_id: str, query: PageQuery, now: datetime
) -> Page[AutomationRun]:
    """Newest first. A run on a work item is listed only if the caller may read that work
    item (``ticket.read`` and row level security): a platform admin sees the runs that
    named no work item, never which work items a rule fired on. A page may therefore hold
    fewer than ``limit`` runs; ``nextCursor`` continues after the last row read."""
    require_reader(principal)
    await _rule(session, rule_id)
    statement = select(db.AutomationRun).where(db.AutomationRun.rule_id == rule_id)
    after = _decode(query.cursor)
    if after is not None:
        statement = statement.where(
            tuple_(db.AutomationRun.triggered_at, db.AutomationRun.id)
            < tuple_(after.t, uuid.UUID(after.i))
        )
    rows = list(
        await session.scalars(
            statement.order_by(
                db.AutomationRun.triggered_at.desc(), db.AutomationRun.id.desc()
            ).limit(query.limit + 1)
        )
    )
    more = len(rows) > query.limit
    rows = rows[: query.limit]
    readable = await _readable(
        session, principal, {r.ticket_id for r in rows if r.ticket_id is not None}, now
    )
    return Page[AutomationRun](
        items=[run_of(r) for r in rows if r.ticket_id is None or r.ticket_id in readable],
        next_cursor=_encode(rows[-1]) if more and rows else None,
    )


async def _head(repository: FlowRepository) -> str:
    try:
        return await asyncio.to_thread(repository.head)
    except RepositoryError:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "The repository cannot be read",
            {"reason": "repository_unavailable"},
        ) from None


async def list_scenarios(
    session: AsyncSession,
    principal: Principal,
    rule_id: str,
    repository: FlowRepository,
    settings: FlowApiSettings,
) -> list[FlowScenario]:
    require_reader(principal)
    await _rule(session, rule_id)
    head = await _head(repository)
    loaded = await content_tests.scenarios_at(
        repository, head, settings.folder, automation_id=rule_id
    )
    return [item.scenario for item in loaded]


async def start_scenario_runs(
    session: AsyncSession,
    principal: Principal,
    rule_id: str,
    body: ScenarioRunCreate,
    repository: FlowRepository,
    settings: FlowApiSettings,
    now: datetime,
) -> list[ScenarioRun]:
    row = await _rule(session, rule_id, lock=True)
    authorize(principal, Action.AUTOMATION_TEST_RUN, _resource(row))
    head = await _head(repository)
    if body.commit_sha != head:
        raise content_tests.conflict("The repository has another head", "stale_commit")
    await content_tests.ensure_none_running(session, automation_id=rule_id)
    loaded = await content_tests.scenarios_at(
        repository, head, settings.folder, automation_id=rule_id
    )
    chosen = content_tests.selected(loaded, body)
    await ensure_caller(session, principal)
    return await content_tests.start_runs(
        session, principal, chosen, commit_sha=head, now=now, automation_id=rule_id
    )


async def list_scenario_runs(
    session: AsyncSession, principal: Principal, rule_id: str, query: ScenarioRunQuery
) -> Page[ScenarioRun]:
    require_reader(principal)
    await _rule(session, rule_id)
    return await content_tests.scenario_run_page(session, query, automation_id=rule_id)
