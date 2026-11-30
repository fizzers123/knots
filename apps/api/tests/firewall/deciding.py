"""The worker's part of KNOTS Simple Firewall Rule Management, in the API's test session.

The API only requests decisions; the worker decides them with the PROD decision flow and
copies them into the firewall records. These helpers do that for a test, faithfully:

- :func:`decide_with_flow` runs the **shipped notebook** (``flows/simple-*``) in process
  through ``knots.testing``, on the pending request's own input and with the rule base
  lookup answered from the database, checks the record against the contract and the
  capability's catalog like the runner, stores it as decided by the flow;
- :func:`decide_without_flow` stores what the worker records without a flow in PROD
  (``fallback`` with reason ``no_flow``);
- both then run the worker's projection (``vibesoar_worker.firewall_decisions``).

Everything runs in system scope, which is dropped again afterwards, like the outbox
observers of ``conftest``.
"""

import json
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Final

from knots.decisions import check_point, validate_record
from knots.protocol import RecordKind
from knots.testing import Flow, Lookups
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.firewall import store
from vibesoar_contracts.decisions import (
    AssessmentRecord,
    Decision,
    DecisionInput,
    DecisionStatus,
    FallbackReason,
)
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_db.models import Decision as DecisionRow
from vibesoar_worker.firewall import decision_spec
from vibesoar_worker.firewall_decisions import projection
from vibesoar_worker.flows import decisions

CHANGE_RISK: Final = DecisionPoint.FIREWALL_CHANGE_RISK
RECERTIFICATION: Final = DecisionPoint.FIREWALL_RECERTIFICATION
FLOWS: Final = Path(__file__).resolve().parents[4] / "flows"
FLOW_IDS: Final = {
    DecisionPoint.FIREWALL_CHANGE_RISK: "simple-firewall-risk",
    DecisionPoint.FIREWALL_RECERTIFICATION: "simple-firewall-recert",
}
CATALOG: Final = {
    DecisionPoint.FIREWALL_CHANGE_RISK: decision_spec.CHANGE_FINDINGS,
    DecisionPoint.FIREWALL_RECERTIFICATION: decision_spec.RECERT_FINDINGS,
}
COMMIT: Final = "5" * 40


@asynccontextmanager
async def system_scope(session: AsyncSession) -> AsyncIterator[None]:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        yield
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def change_assessment(session: AsyncSession, ticket_id: str) -> Decision:
    """The change record's ``assessment``, as the web reads it through the entity graph."""
    async with system_scope(session):
        found = await store.change_record(session, ticket_id)
    assert found is not None
    assessment = found[1].assessment
    assert assessment is not None
    return assessment


async def pending(session: AsyncSession, point: DecisionPoint) -> list[DecisionRow]:
    return list(
        await session.scalars(
            select(DecisionRow)
            .where(DecisionRow.point == point, DecisionRow.status == DecisionStatus.PENDING)
            .order_by(DecisionRow.requested_at, DecisionRow.subject)
            .execution_options(populate_existing=True)
        )
    )


def item_of(row: DecisionRow) -> DecisionInput:
    return DecisionInput.model_validate(
        {
            "id": str(row.id),
            "point": row.point.value,
            "subject": row.subject,
            "context": (row.input or {}).get("context", {}),
            "requestedAt": row.requested_at.isoformat(),
        }
    )


async def _rulebase(session: AsyncSession) -> Lookups:
    """The rule base lookup of PROD (rules of each firewall, their policy), from the
    database."""
    tables: dict[str, list[dict[str, object]]] = {}
    for rule in await store.load_rules(session):
        firewall = "device:" + rule.rule_id.removeprefix("firewall_rule:").rsplit("-", 1)[0]
        tables.setdefault(firewall, []).append(
            {"id": rule.rule_id, "policy": rule.snapshot.model_dump(mode="json", by_alias=True)}
        )
    plain = json.loads(json.dumps(tables))
    return Lookups(rulebase=plain)


async def decide_with_flow(
    session: AsyncSession,
    point: DecisionPoint,
    now: datetime,
    *,
    parameters: Mapping[str, object] | None = None,
) -> int:
    """Decide every pending request of ``point`` with the shipped flow, then project.
    Returns how many records were projected."""
    flow = Flow.load(FLOWS / FLOW_IDS[point] / "flow.ipynb")
    async with system_scope(session):
        rows = await pending(session, point)
        lookups = await _rulebase(session)
        batch = [item_of(r).model_dump(mode="json", by_alias=True) for r in rows]
        result = flow.run(batch, lookups=lookups, parameters=parameters)
        for row in rows:
            emitted = result.decision_for(row.subject)
            assert emitted is not None, "the flow decides every change"
            record = validate_record(RecordKind.ASSESSMENT, emitted)
            check_point(point, record)
            assert isinstance(record, AssessmentRecord)
            assert {f.kind for f in record.findings} <= CATALOG[point]
            row.status = DecisionStatus.DECIDED
            row.decided_at = now
            row.flow_id, row.flow_version, row.commit_sha = FLOW_IDS[point], 1, COMMIT
            row.record = record.model_dump(mode="json", by_alias=True)
            row.input = None
        await session.flush()
        return await _project(session, point, now)


async def decide_without_flow(session: AsyncSession, point: DecisionPoint, now: datetime) -> int:
    """What the worker records for ``point`` without a flow in PROD, then project."""
    async with system_scope(session):
        rows = await pending(session, point)
        for row in rows:
            record = decisions.fallback_record(item_of(row), FallbackReason.NO_FLOW)
            assert isinstance(record, AssessmentRecord)
            row.status = DecisionStatus.FALLBACK
            row.decided_at = now
            row.fallback_reason = FallbackReason.NO_FLOW
            row.record = record.model_dump(mode="json", by_alias=True)
            row.input = None
        await session.flush()
        return await _project(session, point, now)


async def _project(session: AsyncSession, point: DecisionPoint, now: datetime) -> int:
    if point is DecisionPoint.FIREWALL_CHANGE_RISK:
        return await projection.project_changes_in(session, now)
    return await projection.project_selections_in(session)
