"""The capability switch (ND11) and its evidence, the Gold equivalence runs.

- **Equivalence run** (``capability.equivalence_run``, platform admins): a run of the PROD
  Gold version or of the version in TEST (the gate of a Gold promotion needs a passing run
  of exactly the candidate), named again, with a justification. The API queues it to the worker
  (``vibesoar.notebooks.gold_equivalence``, NB-034) and answers it ``running``; the worker
  writes the finished run into ``gold_equivalence_runs`` (finished runs only, append-only).
- **Switch** (``capability.switch``): to ``legacy`` at once by any platform admin (the
  rollback); to ``gold`` by a platform admin other than the one who requested the run,
  naming a passing run of exactly the PROD Gold version, finished within 24 hours
  (``capability_switch_allowed``; the database repeats the rule). Append-only
  ``capability_switches``; the latest row is the mode, none is ``legacy``.

One audit record each, with the justification, no activity entry (BD-001).
"""

import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebooks import events, facts, rules
from vibesoar_api.notebooks.lifecycle import refuse
from vibesoar_api.notebooks.storage import conflict, flow_row, flow_versions
from vibesoar_api.notebooks.sync import EQUIVALENCE_TASK, defer
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import IN_PROD_STATUSES, FlowVersionStatus
from vibesoar_contracts.notebooks import (
    AUDIT_CAPABILITY_SWITCHED,
    AUDIT_EQUIVALENCE_REQUESTED,
    CapabilitySwitch,
    CapabilitySwitchMode,
    CapabilitySwitchState,
    EquivalenceRunStatus,
    GoldEquivalenceRun,
    GoldEquivalenceRunCreate,
    NotebookKind,
    NotebookRefusal,
)
from vibesoar_db import capability_switches as switches
from vibesoar_db import models as db
from vibesoar_policy.model import Action, ResourceKind
from vibesoar_policy.notebooks import (
    CapabilitySwitchFacts,
    capability_switch_allowed,
    equivalence_run_allowed,
)

GOLD_STEM = "gold"


async def _gold_versions(session: AsyncSession, capability: Capability) -> list[db.FlowVersion]:
    flow = await flow_row(session, capability, GOLD_STEM)
    if flow is None or flow.notebook_kind is not NotebookKind.GOLD:
        return []
    return await flow_versions(session, flow.id)


async def prod_gold_version(session: AsyncSession, capability: Capability) -> int | None:
    """The version of ``<capability>/gold`` PROD runs, if any."""
    rows = await _gold_versions(session, capability)
    return next((v.version for v in rows if v.status in IN_PROD_STATUSES), None)


async def comparable_gold_versions(session: AsyncSession, capability: Capability) -> set[int]:
    """The Gold versions an equivalence run may compare: the one PROD runs (the switch's
    evidence) and the one in TEST (the promotion gate's ``equivalence`` check of exactly
    the candidate, NB-002)."""
    rows = await _gold_versions(session, capability)
    return {
        v.version
        for v in rows
        if v.status in IN_PROD_STATUSES or v.status is FlowVersionStatus.IN_TEST
    }


def run_view(row: db.GoldEquivalenceRunRow) -> GoldEquivalenceRun:
    return GoldEquivalenceRun(
        id=str(row.id),
        capability=row.capability,
        gold_version=row.gold_version,
        requested_by=row.requested_by,
        started_at=row.started_at,
        ended_at=row.ended_at,
        status=row.status,
        consumers=list(row.consumers)[:20],
        compared=row.compared,
        differing=row.differing,
        differing_consumers=list(row.differing_consumers)[:20],
        code=row.code,
    )


async def start_equivalence(
    session: AsyncSession,
    principal: Principal,
    capability: Capability,
    body: GoldEquivalenceRunCreate,
    now: datetime,
) -> GoldEquivalenceRun:
    decision = equivalence_run_allowed(principal, capability, justification=body.justification)
    if decision.refusal is not None:
        raise refuse(decision.refusal, f"Equivalence run refused: {decision.refusal.value}")
    if body.gold_version not in await comparable_gold_versions(session, capability):
        raise conflict(
            "The Gold version named runs neither in PROD nor in TEST",
            NotebookRefusal.VERSION_MISMATCH.value,
        )
    await ensure_caller(session, principal)
    run_id = uuid.uuid4()
    await defer(
        session,
        EQUIVALENCE_TASK,
        f"{EQUIVALENCE_TASK}:{run_id}",
        {
            "runId": str(run_id),
            "capability": capability.value,
            "goldVersion": body.gold_version,
            "requestedBy": principal.user_id,
            "startedAt": now.isoformat(),
            "justification": body.justification,
        },
    )
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_EQUIVALENCE_REQUESTED,
        events.AGGREGATE_CAPABILITY,
        capability.value,
        {"capability": capability.value, "goldVersion": body.gold_version, "runId": str(run_id)},
        justification=body.justification,
    )
    await session.flush()
    return GoldEquivalenceRun(
        id=str(run_id),
        capability=capability,
        gold_version=body.gold_version,
        requested_by=principal.user_id,
        started_at=now,
        status=EquivalenceRunStatus.RUNNING,
    )


async def list_equivalence(
    session: AsyncSession, principal: Principal, capability: Capability
) -> list[GoldEquivalenceRun]:
    rules.require(principal, Action.CAPABILITY_READ, ResourceKind.CAPABILITY, capability.value)
    rows = await session.scalars(
        select(db.GoldEquivalenceRunRow)
        .where(db.GoldEquivalenceRunRow.capability == capability)
        .order_by(db.GoldEquivalenceRunRow.ended_at.desc(), db.GoldEquivalenceRunRow.id)
        .limit(50)
    )
    return [run_view(r) for r in rows]


async def latest_switch(
    session: AsyncSession, capability: Capability
) -> db.CapabilitySwitchRow | None:
    """The latest switch row, a ``gold`` one only with its own ``capability.switched``
    record (NB-080: the worker's consumers read it the same way); ``None`` is ``legacy``."""
    return await switches.verified_switch(session, capability)


def state_of(capability: Capability, row: db.CapabilitySwitchRow | None) -> CapabilitySwitchState:
    if row is None:
        return CapabilitySwitchState(capability=capability, mode=CapabilitySwitchMode.LEGACY)
    return CapabilitySwitchState(
        capability=capability,
        mode=row.mode,
        gold_version=row.gold_version,
        equivalence_run_id=None if row.equivalence_run_id is None else str(row.equivalence_run_id),
        switched_by=row.switched_by,
        switched_at=row.switched_at,
    )


async def switch(
    session: AsyncSession,
    principal: Principal,
    capability: Capability,
    body: CapabilitySwitch,
    now: datetime,
) -> CapabilitySwitchState:
    """Switch the capability's mode. Besides the policy, the database holds its own rule (a
    passing run of another person, within 24 hours); its refusal is the stale evidence."""
    current = await latest_switch(session, capability)
    decision = capability_switch_allowed(
        principal,
        CapabilitySwitchFacts(
            capability=capability,
            mode=CapabilitySwitchMode.LEGACY if current is None else current.mode,
            prod_gold_version=await prod_gold_version(session, capability),
            equivalence_runs=await facts.equivalence_runs(session, capability),
            has_contract=capability in CAPABILITY_CONTRACTS,
        ),
        body,
        now=now,
    )
    if decision.refusal is not None:
        raise refuse(decision.refusal, f"Switch refused: {decision.refusal.value}")
    await ensure_caller(session, principal)
    row = db.CapabilitySwitchRow(
        id=uuid.uuid4(),
        capability=capability,
        mode=body.mode,
        gold_version=body.gold_version,
        equivalence_run_id=None
        if body.equivalence_run_id is None
        else uuid.UUID(body.equivalence_run_id),
        justification=body.justification,
        switched_by=principal.user_id,
        switched_at=now,
    )
    try:
        async with session.begin_nested():
            session.add(row)
            await session.flush()
    except DBAPIError:
        raise conflict(
            "The switch's evidence does not hold", NotebookRefusal.EQUIVALENCE_STALE.value
        ) from None
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_CAPABILITY_SWITCHED,
        events.AGGREGATE_CAPABILITY,
        capability.value,
        {
            "capability": capability.value,
            "mode": body.mode.value,
            "fromMode": (CapabilitySwitchMode.LEGACY if current is None else current.mode).value,
            "goldVersion": body.gold_version,
            "equivalenceRunId": body.equivalence_run_id,
            "switchId": str(row.id),
        },
        justification=body.justification,
    )
    await session.flush()
    return state_of(capability, row)


__all__ = [
    "comparable_gold_versions",
    "latest_switch",
    "list_equivalence",
    "prod_gold_version",
    "run_view",
    "start_equivalence",
    "state_of",
    "switch",
]
