"""Reprocess requests and their four-eyes decision (LAYERS L9, ADR 0019 section 3.7, LY-020).

- **Request** (``requestFlowReprocess``, ``flow.reprocess_request``: ``platform_admin``):
  the flow (a source's Silver flow whose source Bronze records, else 409 ``not_recorded``),
  the window, a reason code from the catalog, the PROD version the requester saw, and a
  **justification** (BD-001: no work item is read or created). The facts for
  ``vibesoar_policy.layers.reprocess_request_allowed`` are the version PROD runs now and
  the flow versions that rejected Bronze items of the flow's source in the window. The
  request is refused (409 with the refusal code) unless PROD runs the named version and
  it is newer than every version that rejected items (``prod_not_newer``, also when no
  item was rejected), the window lies within retention and the justification is valid.
- **Approve or reject** (``flow.reprocess_approve``: ``soc_lead``): never the requester
  (403 ``own_request``), only a request still ``requested`` (409 ``not_requested``), while
  PROD still runs the version the request named and the approver names it again (409
  ``prod_changed``), within retention. Approving queues ``vibesoar.flows.reprocess``
  (``vibesoar_worker.flows.reprocess``), which reprocesses the window's rejected items
  once (the run is claimed ``approved`` → ``running``).
- **List** (``layers.read``): the flow's runs, newest first; counts and codes, never a
  payload.

**Reading the rejecting versions.** A person never reads Bronze rows (LAYERS L6); a
``platform_admin`` sees counts only. The request needs one aggregate over the source's
rejected rows in the window: the distinct flow versions and their counts. It runs after
the role check, in a savepoint that switches system scope on for that single ``SELECT``
and is rolled back right after, so the setting never outlives it.

Events (no work item, so one audit record each and **no activity entry**, BD-001):
aggregate ``reprocess_run``: ``flow.reprocess_requested``, ``flow.reprocess_approved``,
``flow.reprocess_rejected``, each with the request's justification; the worker adds
``flow.reprocess_finished``.
"""

import base64
import binascii
import json
import uuid
from datetime import datetime

from pydantic import AwareDatetime, BaseModel, ConfigDict, JsonValue, ValidationError
from sqlalchemy import and_, func, or_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.flows.content_tests import SOURCE_STAGES, conflict, defer, prod_version_of
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.layers import (
    AUDIT_REPROCESS_APPROVED,
    AUDIT_REPROCESS_REJECTED,
    AUDIT_REPROCESS_REQUESTED,
    BronzeOutcome,
    BronzeStep,
    LayersRefusal,
    ReprocessDecision,
    ReprocessRequest,
    ReprocessRun,
    ReprocessRunQuery,
    ReprocessStatus,
)
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.bronze import OUTCOME_OF_ITEM
from vibesoar_layers.ceilings import recorded
from vibesoar_layers.settings import load_settings
from vibesoar_policy import Action, Resource, ResourceKind
from vibesoar_policy.layers import (
    LayersDecision,
    ReprocessFacts,
    reprocess_allowed,
    reprocess_request_allowed,
)

REPROCESS_TASK = "vibesoar.flows.reprocess"
AGGREGATE = "reprocess_run"
FORBIDDEN_REFUSALS = frozenset({LayersRefusal.NO_RULE, LayersRefusal.OWN_REQUEST})
"""Refusals that are the caller's (403); every other refusal is the request's state (409)."""


def run_of(row: db.ReprocessRun) -> ReprocessRun:
    return ReprocessRun(
        id=str(row.id),
        flow_id=row.flow_id,
        flow_version=row.flow_version,
        window_from=row.window_from,
        window_to=row.window_to,
        reason_code=row.reason_code,
        justification=row.justification,
        status=row.status,
        requested_by=row.requested_by,
        requested_at=row.requested_at,
        decided_by=row.decided_by,
        decided_at=row.decided_at,
        started_at=row.started_at,
        ended_at=row.ended_at,
        items_selected=row.items_selected,
        signals_stored=row.signals_stored,
        duplicates=row.duplicates,
        rejected_again=row.rejected_again,
        batches=row.batches,
        error_summary=row.error_summary,
    )


def _refused(decision: LayersDecision) -> ApiError:
    refusal = decision.refusal or LayersRefusal.NO_RULE
    if refusal in FORBIDDEN_REFUSALS:
        return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": refusal.value})
    return conflict("The reprocess request cannot do that now", refusal.value)


def _not_found(what: str) -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, f"{what} not found")


async def _flow(session: AsyncSession, flow_id: str) -> db.Flow:
    flow = await session.get(db.Flow, flow_id)
    if flow is None:
        raise _not_found("Flow")
    return flow


def _source(flow: db.Flow) -> str:
    if flow.stage not in SOURCE_STAGES or flow.source_id is None or not recorded(flow.source_id):
        raise conflict("Bronze holds no items of this flow", "not_recorded")
    return flow.source_id


async def rejecting_versions(
    session: AsyncSession, flow: db.Flow, source: str, start: datetime, end: datetime
) -> dict[int, int]:
    """The flow versions that rejected Bronze items of ``source`` in ``[start, end)``, with
    their counts: one aggregate in a savepoint with system scope, rolled back right after
    (see the module docstring). Canary rows do not count. A broker's ``intake`` seal (ND3,
    NB-026) carries no outcome itself: its rejection is the ``bronze_outcomes`` row the
    intake recorded for it."""
    b = db.BronzeEvent
    o = db.BronzeItemOutcome
    version = func.coalesce(b.flow_version, o.flow_version)
    statement = (
        select(version, func.count())
        .outerjoin(o, OUTCOME_OF_ITEM)
        .where(
            b.source_id == source,
            b.received_at >= start,
            b.received_at < end,
            or_(
                and_(
                    b.outcome == BronzeOutcome.REJECTED,
                    b.step == BronzeStep.FLOW,
                    b.flow_id == flow.id,
                    b.flow_version.is_not(None),
                ),
                and_(
                    b.step == BronzeStep.INTAKE,
                    o.outcome == BronzeOutcome.REJECTED,
                    o.step == BronzeStep.FLOW,
                    o.flow_id == flow.id,
                    o.flow_version.is_not(None),
                ),
            ),
            b.testing.is_(False),
        )
        .group_by(version)
    )
    savepoint = await session.begin_nested()
    try:
        await apply_system_scope(session)
        rows = (await session.execute(statement)).all()
    finally:
        await savepoint.rollback()
    return {int(version): int(count) for version, count in rows if version is not None}


async def request(
    session: AsyncSession,
    principal: Principal,
    flow_id: str,
    body: ReprocessRequest,
    now: datetime,
) -> ReprocessRun:
    authorize(
        principal,
        Action.FLOW_REPROCESS_REQUEST,
        Resource(kind=ResourceKind.FLOW, id=flow_id),
        hide_existence=False,
    )
    flow = await _flow(session, flow_id)
    source = _source(flow)
    window = body.window
    rejected = await rejecting_versions(session, flow, source, window.from_, window.to)
    prod = await prod_version_of(session, flow_id)
    facts = ReprocessFacts(
        prod_version=prod,
        rejecting_versions=frozenset(rejected),
        window_from=window.from_,
        window_to=window.to,
        now=now,
        retention_days=load_settings().retention_days,
        justification=body.justification,
    )
    decision = reprocess_request_allowed(principal, facts, named_version=body.flow_version)
    if not decision.allowed or prod is None:
        raise _refused(decision)
    await ensure_caller(session, principal)
    row = db.ReprocessRun(
        id=uuid.uuid4(),
        flow_id=flow_id,
        flow_version=prod,
        window_from=window.from_,
        window_to=window.to,
        reason_code=body.reason_code,
        justification=body.justification,
        note=body.note,
        requested_by=principal.user_id,
        requested_at=now,
        status=ReprocessStatus.REQUESTED,
    )
    session.add(row)
    await session.flush()
    rejecting: list[JsonValue] = [{"version": v, "items": c} for v, c in sorted(rejected.items())]
    emit(
        session,
        event_type=AUDIT_REPROCESS_REQUESTED,
        aggregate_type=AGGREGATE,
        aggregate_id=str(row.id),
        actor_id=principal.user_id,
        payload={
            "reprocessRunId": str(row.id),
            "flowId": flow_id,
            "sourceId": source,
            "flowVersion": prod,
            "windowFrom": window.from_.isoformat(),
            "windowTo": window.to.isoformat(),
            "reasonCode": body.reason_code.value,
            "justification": body.justification,
            "rejectingVersions": rejecting,
            "itemsRejected": sum(rejected.values()),
        },
    )
    await session.flush()
    await session.refresh(row)
    return run_of(row)


async def decide(
    session: AsyncSession,
    principal: Principal,
    run_id: str,
    body: ReprocessDecision,
    now: datetime,
    *,
    approve: bool,
) -> ReprocessRun:
    authorize(
        principal,
        Action.FLOW_REPROCESS_APPROVE,
        Resource(kind=ResourceKind.REPROCESS_RUN, id=run_id),
        hide_existence=False,
    )
    try:
        key = uuid.UUID(run_id)
    except ValueError:
        raise _not_found("Reprocess run") from None
    row = await session.get(db.ReprocessRun, key, with_for_update=True)
    if row is None:
        raise _not_found("Reprocess run")
    facts = ReprocessFacts(
        prod_version=await prod_version_of(session, row.flow_id),
        rejecting_versions=frozenset(),
        window_from=row.window_from,
        window_to=row.window_to,
        now=now,
        retention_days=load_settings().retention_days,
        justification=row.justification,
        requested_by=row.requested_by,
        requested_version=row.flow_version,
        status=row.status,
    )
    decision = reprocess_allowed(
        row.requested_by, principal, facts, named_version=body.flow_version
    )
    if not decision.allowed:
        raise _refused(decision)
    await ensure_caller(session, principal)
    row.status = ReprocessStatus.APPROVED if approve else ReprocessStatus.REJECTED
    row.decided_by = principal.user_id
    row.decided_at = now
    row.decision_note = body.note
    await session.flush()
    emit(
        session,
        event_type=AUDIT_REPROCESS_APPROVED if approve else AUDIT_REPROCESS_REJECTED,
        aggregate_type=AGGREGATE,
        aggregate_id=str(row.id),
        actor_id=principal.user_id,
        payload={
            "reprocessRunId": str(row.id),
            "flowId": row.flow_id,
            "flowVersion": row.flow_version,
            "windowFrom": row.window_from.isoformat(),
            "windowTo": row.window_to.isoformat(),
            "requestedBy": row.requested_by,
            "justification": row.justification,
        },
    )
    if approve:
        await defer(session, REPROCESS_TASK, f"flow-reprocess:{row.id}", {"run_id": str(row.id)})
    await session.flush()
    return run_of(row)


class _Cursor(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    s: AwareDatetime
    i: str


def _encode(row: db.ReprocessRun) -> str:
    raw = json.dumps({"s": row.requested_at.isoformat(), "i": str(row.id)})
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


async def page(
    session: AsyncSession, principal: Principal, flow_id: str, query: ReprocessRunQuery
) -> Page[ReprocessRun]:
    authorize(
        principal, Action.LAYERS_READ, Resource(kind=ResourceKind.LAYERS), hide_existence=False
    )
    await _flow(session, flow_id)
    t = db.ReprocessRun
    statement = select(t).where(t.flow_id == flow_id)
    if query.status is not None:
        statement = statement.where(t.status == query.status)
    after = _decode(query.cursor)
    if after is not None:
        statement = statement.where(
            tuple_(t.requested_at, t.id) < tuple_(after.s, uuid.UUID(after.i))
        )
    rows = list(
        await session.scalars(
            statement.order_by(t.requested_at.desc(), t.id.desc()).limit(query.limit + 1)
        )
    )
    more = len(rows) > query.limit
    rows = rows[: query.limit]
    cursor = _encode(rows[-1]) if more and rows else None
    return Page[ReprocessRun](items=[run_of(r) for r in rows], next_cursor=cursor)
