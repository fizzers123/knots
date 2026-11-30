"""LV-013 acceptance: a deliberately broken PROD version is detected by the next canary
within one cycle (degraded after three consecutive scheduled failures, LR-4), and
rollback restores a passing canary.

PROD's flow normaliser is stood in for by :class:`VersionedNormaliser`: like
``FlowNormaliser`` it asks which version PROD runs for the source (``flows.store.
prod_versions``, which treats ``degraded`` like ``in_prod``) and runs that version. Version
2 is the deliberate break: it drops every piece of evidence (no entities). The rollback
is the API's own code (``vibesoar_api.canary.service.rollback``, as ``rollbackFlow``
runs it), and the rollback canary is started by the worker's watcher from the
``flow.rolled_back`` event, as in production.
"""

import dataclasses
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import ClassVar

from sqlalchemy import select

from vibesoar_api.canary.service import rollback
from vibesoar_api.kernel.principal import Principal
from vibesoar_audit.writer import append_all
from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.content_tests import (
    AUDIT_FLOW_DEGRADED,
    AUDIT_FLOW_ROLLED_BACK,
    CanaryRunStatus,
    CanaryStepName,
    CanaryStepStatus,
    CanaryTrigger,
)
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.flows import FlowRollback, FlowVersionStatus
from vibesoar_db import models as db
from vibesoar_worker.canary import store
from vibesoar_worker.canary.definitions import default_catalog
from vibesoar_worker.flows import store as flow_store
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.normalisers import Outcome, Status
from vibesoar_worker.signals.normalisers.defender_xdr import DefenderXdrNormaliser

from .conftest import Deferrals, Sessions, World, add_flow_version, version_row
from .test_canary import drive

XDR = "defender-xdr"
ADMIN = Principal(
    user_id="admin3",
    display_name="Admin 3",
    roles=frozenset({Role.PLATFORM_ADMIN}),
    max_classification=Classification.CONFIDENTIAL,
)


class VersionedNormaliser:
    """Runs the version PROD runs for the source; version 2 is broken."""

    source_id: ClassVar[str] = XDR

    def __init__(self, broken: frozenset[int] = frozenset({2})) -> None:
        self.broken = broken
        self.active: int | None = None
        self.builtin = DefenderXdrNormaliser()

    def normalise(self, batch: Sequence[ConnectorEvent]) -> list[Outcome]:
        outcomes = self.builtin.normalise(batch)
        if self.active not in self.broken:
            return outcomes
        return [
            dataclasses.replace(o, record={**o.record, "entityRefs": []})
            if o.status is Status.EMITTED and o.record is not None
            else o
            for o in outcomes
        ]


async def test_a_broken_prod_version_is_caught_and_rollback_restores_a_passing_canary(
    owner: Sessions, sessions: Sessions, world: World
) -> None:
    """The story, in order:

    1. The next scheduled canary (one cycle) catches the break, but one scheduled failure
       never knocks a version over (LR-4): it takes three consecutive ones while the intake
       is healthy.
    2. The third marks the version PROD runs degraded. It keeps running: no gap.
    3. Any platform admin rolls back, in one step, to the previous PROD version; the
       original four-eyes promotion stays on it.
    4. The watcher sees the rollback and runs its canary through the restored version.
    5. Degrading and rolling back are audited."""
    await add_flow_version(
        owner, XDR, 1, status=FlowVersionStatus.RETIRED, promoted_minutes_ago=120
    )
    await add_flow_version(owner, XDR, 2, status=FlowVersionStatus.IN_PROD, promoted_minutes_ago=30)
    flow = VersionedNormaliser()
    normalisers.register(flow)

    async def active_version() -> None:
        async with sessions() as session, session.begin():
            active = [v for v in await flow_store.prod_versions(session) if v.source_id == XDR]
        flow.active = active[0].version if active else None

    world.before_pump = active_version

    [run_id] = await world.service.schedule()
    [failed] = await drive(world, [run_id])
    assert failed.status is CanaryRunStatus.FAILED
    assert failed.version == 2
    step = next(s for s in failed.steps if s.name is CanaryStepName.SIGNAL_STORED)
    assert step.status is CanaryStepStatus.FAILED
    assert step.message == "signal not testing (fields: entityRefs)"
    assert (await version_row(owner, XDR, 2)).status is FlowVersionStatus.IN_PROD
    for _ in range(2):
        [again] = await drive(world, await world.service.schedule())
        assert again.status is CanaryRunStatus.FAILED
    failed = again
    v2 = await version_row(owner, XDR, 2)
    assert v2.status is FlowVersionStatus.DEGRADED
    assert v2.degraded_canary_run_id == uuid.UUID(failed.id)
    async with sessions() as session, session.begin():
        assert [v.version for v in await flow_store.prod_versions(session)] == [2]

    async with sessions() as session, session.begin():
        restored = await rollback(
            session,
            ADMIN,
            XDR,
            FlowRollback(from_version=2, to_version=1, reason="Canary failed after promotion"),
            datetime.now(UTC),
        )
    assert restored.prod_version == 1
    assert restored.rollback_version is None
    by_number = {v.version: v for v in restored.versions}
    assert by_number[1].status is FlowVersionStatus.IN_PROD
    assert by_number[1].restored_by == "admin3"
    the_original_four_eyes_promoter = "admin2"
    assert by_number[1].promoted_by == the_original_four_eyes_promoter
    assert by_number[2].status is FlowVersionStatus.RETIRED
    assert by_number[2].degraded_at is not None

    deferrals = Deferrals()
    [after] = await world.service.watch(deferrals)
    assert deferrals.run_ids == [], "a flow canary is no record canary"
    assert world.forgotten == 1
    [passed] = await drive(world, [after])
    assert passed.trigger is CanaryTrigger.ROLLBACK
    assert passed.version == 1
    assert passed.status is CanaryRunStatus.PASSED, passed.steps

    async with owner() as session, session.begin():
        await session.run_sync(lambda s: append_all(s))
        actions = set(
            await session.scalars(
                select(db.AuditRecord.action).where(
                    db.AuditRecord.action.in_([AUDIT_FLOW_DEGRADED, AUDIT_FLOW_ROLLED_BACK])
                )
            )
        )
    assert actions == {AUDIT_FLOW_DEGRADED, AUDIT_FLOW_ROLLED_BACK}


async def test_a_degraded_version_is_never_a_rollback_target_again(
    owner: Sessions, sessions: Sessions, world: World
) -> None:
    """With nothing to return to, the version is degraded without a rollback on offer."""
    await add_flow_version(owner, XDR, 1, status=FlowVersionStatus.IN_PROD)
    flow = VersionedNormaliser(broken=frozenset({1}))
    flow.active = 1
    normalisers.register(flow)
    canary = default_catalog().for_flow(XDR)
    assert canary is not None
    run = await world.runner.run(canary, CanaryTrigger.PROMOTION, version=1, pump=world.pump)
    assert run.status is CanaryRunStatus.FAILED
    v1 = await version_row(owner, XDR, 1)
    assert v1.status is FlowVersionStatus.DEGRADED
    async with sessions() as session, session.begin():
        assert await store.rollback_target(session, XDR) is None
