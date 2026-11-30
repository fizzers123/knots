"""Canary runs, the canary overview and the rollback of a degraded flow (LIVE L7, L10).

- ``listCanaryRuns``, ``getCanaryOverview``: ``canary.read`` (platform admins, SOC
  leads, auditors). ``canary_runs`` holds ids, statuses, durations and step names only;
  a run's canary work item is named only to callers who may read that work item, like
  automation runs.
- ``rollbackFlow``: any platform admin, without a second person, and only away from a
  ``degraded`` version to the previous PROD version (``previous_prod_version``), both
  named again in the body (``vibesoar_policy.rollback_allowed``). The degraded version is
  retired (it keeps ``degradedAt``, so it is never a rollback target again), the target
  runs in PROD again with ``restoredBy``/``restoredAt``; its original four-eyes
  promotion stays recorded. One ``flow.rolled_back`` event (one audit record; a flow
  belongs to no work item, so no activity entry, as every flow event). The worker's
  canary watcher runs a ``rollback`` canary right after it.
"""

import base64
import binascii
import json
import uuid
from datetime import datetime

from pydantic import AwareDatetime, BaseModel, ConfigDict, JsonValue, ValidationError
from sqlalchemy import select, tuple_
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.flows.service import moved_to_notebooks
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.common import Page
from vibesoar_contracts.content_tests import (
    AUDIT_FLOW_ROLLED_BACK,
    CanaryHealth,
    CanaryHealthStatus,
    CanaryOverview,
    CanaryRun,
    CanaryRunQuery,
    CanaryRunStatus,
    CanaryStep,
    CanaryStepStatus,
    ContentSubject,
)
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.flows import (
    IN_PROD_STATUSES,
    Flow,
    FlowEnvironment,
    FlowRollback,
    FlowTestReport,
    FlowVersion,
    FlowVersionStatus,
    previous_prod_version,
)
from vibesoar_db import models as db
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy import Action, Reason, Resource, ResourceKind, RollbackFacts, rollback_allowed

HISTORY = 100
"""Finished runs per subject the overview looks at."""
CONFLICT_REASONS = frozenset(
    {Reason.NOT_DEGRADED, Reason.NO_PREVIOUS_VERSION, Reason.VERSION_MISMATCH}
)


def canary_resource() -> Resource:
    return Resource(kind=ResourceKind.CANARY, id="")


def require_reader(principal: Principal) -> None:
    authorize(principal, Action.CANARY_READ, canary_resource(), hide_existence=False)


def _report(row: db.FlowVersion) -> FlowTestReport | None:
    if row.test_ran_at is None or row.test_passed is None or row.tests_run is None:
        return None
    return FlowTestReport(
        passed=row.test_passed,
        tests_run=row.tests_run,
        tests_failed=row.tests_failed or 0,
        coverage_percent=float(row.coverage_percent or 0),
        uncovered_lines=list(row.uncovered_lines),
        summary=row.test_summary,
        ran_at=row.test_ran_at,
    )


def version_of(row: db.FlowVersion) -> FlowVersion:
    return FlowVersion(
        version=row.version,
        commit_sha=row.commit_sha,
        branch=row.branch,
        notebook_sha256=row.notebook_sha256,
        test_sha256=row.test_sha256,
        test_report=_report(row),
        author=row.author_id,
        committed_at=row.committed_at,
        environment=row.environment,
        deployed_by=row.deployed_by,
        deployed_at=row.deployed_at,
        promoted_by=row.promoted_by,
        promoted_at=row.promoted_at,
        status=row.status,
        degraded_at=row.degraded_at,
        degraded_canary_run_id=(
            None if row.degraded_canary_run_id is None else str(row.degraded_canary_run_id)
        ),
        restored_by=row.restored_by,
        restored_at=row.restored_at,
    )


def _prod(versions: list[FlowVersion]) -> FlowVersion | None:
    return next((v for v in versions if v.status in IN_PROD_STATUSES), None)


def _rollback_version(flow: db.Flow, versions: list[FlowVersion]) -> int | None:
    """The version ``rollbackFlow`` would return to; never for a flow that a capability
    notebook continues: its rollback is the notebook's, on its notebook page, with its
    rules (ND16, NB-080), and ``rollbackFlow`` answers it 409 ``moved_to_notebooks``."""
    if flow.notebook_stem is not None:
        return None
    prod = _prod(versions)
    if prod is None or prod.status is not FlowVersionStatus.DEGRADED:
        return None
    target = previous_prod_version(versions)
    return None if target is None else target.version


def flow_of(row: db.Flow, rows: list[db.FlowVersion]) -> Flow:
    versions = [version_of(v) for v in sorted(rows, key=lambda v: v.version)]
    test = next((v.version for v in versions if v.status is FlowVersionStatus.IN_TEST), None)
    prod = _prod(versions)
    return Flow(
        id=row.id,
        name=row.name,
        stage=row.stage,
        source_id=row.source_id,
        description=row.description,
        repository_path=row.repository_path,
        enabled=row.enabled,
        test_version=test,
        prod_version=None if prod is None else prod.version,
        rollback_version=_rollback_version(row, versions),
        versions=versions[-500:],
    )


def run_of(row: db.CanaryRun, *, show_ticket: bool) -> CanaryRun:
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
        ticket_id=row.ticket_id if show_ticket else None,
        error_summary=row.error_summary,
    )


class _Cursor(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    s: AwareDatetime
    i: str


def _encode(row: db.CanaryRun) -> str:
    raw = json.dumps({"s": row.started_at.isoformat(), "i": str(row.id)})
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


async def _readable(
    session: AsyncSession, principal: Principal, ticket_ids: set[str], now: datetime
) -> set[str]:
    if not ticket_ids:
        return set()
    found, _ = await tickets.scan(session, principal, [TicketRow.id.in_(sorted(ticket_ids))], now)
    return {t.row.id for t in found}


async def list_runs(
    session: AsyncSession, principal: Principal, query: CanaryRunQuery, now: datetime
) -> Page[CanaryRun]:
    """Newest first, filtered by subject, status and trigger."""
    require_reader(principal)
    statement = select(db.CanaryRun)
    if query.flow_id is not None:
        statement = statement.where(db.CanaryRun.flow_id == query.flow_id)
    if query.automation_id is not None:
        statement = statement.where(db.CanaryRun.automation_id == query.automation_id)
    if query.status is not None:
        statement = statement.where(db.CanaryRun.status == query.status)
    if query.trigger is not None:
        statement = statement.where(db.CanaryRun.trigger == query.trigger)
    after = _decode(query.cursor)
    if after is not None:
        statement = statement.where(
            tuple_(db.CanaryRun.started_at, db.CanaryRun.id) < tuple_(after.s, uuid.UUID(after.i))
        )
    rows = list(
        await session.scalars(
            statement.order_by(db.CanaryRun.started_at.desc(), db.CanaryRun.id.desc()).limit(
                query.limit + 1
            )
        )
    )
    more = len(rows) > query.limit
    rows = rows[: query.limit]
    readable = await _readable(
        session, principal, {r.ticket_id for r in rows if r.ticket_id is not None}, now
    )
    return Page[CanaryRun](
        items=[run_of(r, show_ticket=r.ticket_id in readable) for r in rows],
        next_cursor=_encode(rows[-1]) if more and rows else None,
    )


def _health_fields(runs: list[db.CanaryRun]) -> dict[str, JsonValue]:
    """Status, last run, last failure and consecutive failures from finished runs,
    newest first."""
    finished = [r for r in runs if r.status is not CanaryRunStatus.RUNNING]
    fields: dict[str, JsonValue] = {
        "status": CanaryHealthStatus.UNKNOWN.value,
        "consecutive_failures": 0,
    }
    if finished:
        last = finished[0]
        fields["last_run_id"] = str(last.id)
        fields["last_run_at"] = last.started_at.isoformat()
        if last.status is CanaryRunStatus.PASSED:
            fields["status"] = CanaryHealthStatus.PASSING.value
        elif last.status is CanaryRunStatus.FAILED:
            fields["status"] = CanaryHealthStatus.FAILING.value
            count = 0
            for run in finished:
                if run.status is not CanaryRunStatus.FAILED:
                    break
                count += 1
            fields["consecutive_failures"] = count
    failure = next((r for r in finished if r.status is CanaryRunStatus.FAILED), None)
    if failure is not None:
        fields["last_failure_at"] = (failure.ended_at or failure.started_at).isoformat()
        steps = [CanaryStep.model_validate(s) for s in failure.steps]
        failed = next((s.name for s in steps if s.status is CanaryStepStatus.FAILED), None)
        fields["last_failed_step"] = None if failed is None else failed.value
    return fields


async def _recent(
    session: AsyncSession,
    *,
    flow_id: str | None = None,
    version: int | None = None,
    automation_id: str | None = None,
) -> list[db.CanaryRun]:
    statement = select(db.CanaryRun).where(db.CanaryRun.status != CanaryRunStatus.RUNNING)
    if flow_id is not None:
        statement = statement.where(
            db.CanaryRun.flow_id == flow_id, db.CanaryRun.version == version
        )
    else:
        statement = statement.where(db.CanaryRun.automation_id == automation_id)
    return list(
        await session.scalars(
            statement.order_by(db.CanaryRun.started_at.desc(), db.CanaryRun.id.desc()).limit(
                HISTORY
            )
        )
    )


async def overview(session: AsyncSession, principal: Principal, now: datetime) -> CanaryOverview:
    """Every flow with a version in PROD (health of that version's canaries, degraded,
    the rollback on offer) and every automation rule."""
    require_reader(principal)
    items: list[CanaryHealth] = []
    flows = list(await session.scalars(select(db.Flow).order_by(db.Flow.stage, db.Flow.id)))
    rows = list(
        await session.scalars(
            select(db.FlowVersion).where(db.FlowVersion.flow_id.in_([f.id for f in flows]))
        )
    )
    for flow in flows:
        versions = [
            version_of(v) for v in sorted(rows, key=lambda v: v.version) if v.flow_id == flow.id
        ]
        prod = _prod(versions)
        if prod is None:
            continue
        runs = await _recent(session, flow_id=flow.id, version=prod.version)
        items.append(
            CanaryHealth.model_validate(
                {
                    **_health_fields(runs),
                    "subject": ContentSubject.FLOW.value,
                    "flow_id": flow.id,
                    "name": flow.name,
                    "version": prod.version,
                    "degraded": prod.status is FlowVersionStatus.DEGRADED,
                    "rollback_version": _rollback_version(flow, versions),
                }
            )
        )
    rules = list(await session.scalars(select(db.AutomationRule).order_by(db.AutomationRule.id)))
    for rule in rules:
        runs = await _recent(session, automation_id=rule.id)
        items.append(
            CanaryHealth.model_validate(
                {
                    **_health_fields(runs),
                    "subject": ContentSubject.AUTOMATION.value,
                    "automation_id": rule.id,
                    "name": rule.name,
                }
            )
        )
    return CanaryOverview(generated_at=now, items=items[:500])


def _refused(reason: Reason) -> ApiError:
    if reason in CONFLICT_REASONS:
        return ApiError(
            409, ErrorCode.CONFLICT, "The flow cannot be rolled back now", {"reason": reason.value}
        )
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": reason.value})


async def rollback(
    session: AsyncSession, principal: Principal, flow_id: str, body: FlowRollback, now: datetime
) -> Flow:
    """Return PROD from the degraded version to the previous PROD version.

    The role is checked first, before the flow is looked up, so nobody else learns which
    flows exist or their state. A flow moved to notebooks has the notebook's rollback
    (ND16, NB-080). The database's own rules (a clean TEST run of the target) may still
    refuse the switch: 409 ``refused_by_database``."""
    role_first = rollback_allowed(
        principal,
        flow_id,
        RollbackFacts(prod_version=None, prod_status=None, rollback_version=None),
        from_version=body.from_version,
        to_version=body.to_version,
    )
    if not role_first and role_first.reason not in CONFLICT_REASONS:
        raise _refused(role_first.reason)
    flow = await session.scalar(
        select(db.Flow)
        .where(db.Flow.id == flow_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if flow is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Flow not found")
    moved_to_notebooks(flow)
    rows = list(
        await session.scalars(
            select(db.FlowVersion)
            .where(db.FlowVersion.flow_id == flow_id)
            .order_by(db.FlowVersion.version)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    versions = [version_of(r) for r in rows]
    prod = _prod(versions)
    target = previous_prod_version(versions)
    facts = RollbackFacts(
        prod_version=None if prod is None else prod.version,
        prod_status=None if prod is None else prod.status,
        rollback_version=None if target is None else target.version,
    )
    decision = rollback_allowed(
        principal, flow_id, facts, from_version=body.from_version, to_version=body.to_version
    )
    if not decision:
        raise _refused(decision.reason)
    by_number = {r.version: r for r in rows}
    degraded, restored = by_number[body.from_version], by_number[body.to_version]
    await ensure_caller(session, principal)
    try:
        async with session.begin_nested():
            degraded.status, degraded.environment = FlowVersionStatus.RETIRED, FlowEnvironment.NONE
            await session.flush()
            restored.status, restored.environment = FlowVersionStatus.IN_PROD, FlowEnvironment.PROD
            restored.restored_by, restored.restored_at = principal.user_id, now
            await session.flush()
    except DBAPIError:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "The previous version cannot run in PROD again",
            {"reason": "refused_by_database"},
        ) from None
    emit(
        session,
        event_type=AUDIT_FLOW_ROLLED_BACK,
        aggregate_type="flow",
        aggregate_id=flow_id,
        actor_id=principal.user_id,
        payload={
            "flowId": flow_id,
            "fromVersion": body.from_version,
            "toVersion": body.to_version,
            "degradedCanaryRunId": (
                None
                if degraded.degraded_canary_run_id is None
                else str(degraded.degraded_canary_run_id)
            ),
            "reason": body.reason,
        },
    )
    await session.flush()
    return flow_of(flow, rows)
