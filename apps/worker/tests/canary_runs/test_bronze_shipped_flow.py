"""A failing ``bronze_shipped`` step through the whole canary run (LY-T7, LG3, LY-040):
it fails the canary and marks the **backend** degraded, but never degrades or rolls back
the flow version, not even after a promotion, where any failing flow step would."""

from prometheus_client import REGISTRY
from sqlalchemy import select

from vibesoar_contracts.content_tests import (
    AUDIT_FLOW_DEGRADED,
    CanaryRunStatus,
    CanaryStepName,
    CanaryStepStatus,
    CanaryTrigger,
)
from vibesoar_contracts.flows import FlowEnvironment, FlowVersionStatus
from vibesoar_db import models as db
from vibesoar_worker.canary import store
from vibesoar_worker.canary.definitions import default_catalog
from vibesoar_worker.canary.runner import CanaryRunner, CanarySettings
from vibesoar_worker.layers.loader import Activation, BackendLoader, LoadState, Unavailable

from .conftest import Sessions, World, add_flow_version, version_row

S = CanaryStepName
BACKEND = "lakehouse"
NOT_LOADED = LoadState(
    Activation(BACKEND, "1.0.0", "0" * 64, "layers-lakehouse"),
    unavailable=Unavailable.VERSION_MISMATCH,
)
"""An active external backend this worker cannot load: ``bronze_shipped`` fails closed."""


class FixedLoader(BackendLoader):
    """The worker's backend loader, always in ``state``."""

    def __init__(self, sessions: Sessions, state: LoadState) -> None:
        super().__init__(sessions)
        self.fixed = state

    async def refresh(self, *, force: bool = False) -> LoadState:
        del force
        return self.fixed


async def flow_events(owner: Sessions) -> list[str]:
    async with owner() as session:
        rows = await session.scalars(
            select(db.OutboxEvent.event_type).where(db.OutboxEvent.aggregate_type == "flow_version")
        )
        return list(rows)


async def test_a_failed_bronze_shipped_never_degrades_the_flow(
    owner: Sessions, sessions: Sessions, world: World
) -> None:
    """A promotion canary, where a failing flow step would degrade the version right away,
    runs on the world's legacy intake as the world's runner does (``conftest``). The backend
    is degraded; the flow version is not: still in PROD, no degradation, no rollback."""
    await add_flow_version(owner, "defender-xdr", 1, status=FlowVersionStatus.IN_PROD)
    definition = default_catalog().for_flow("defender-xdr")
    assert definition is not None
    assert S.BRONZE_SHIPPED not in definition.flow_steps
    for shipped in default_catalog().canaries:
        assert S.BRONZE_SHIPPED not in shipped.flow_steps, shipped.id
        assert S.BRONZE_RECORDED not in shipped.flow_steps, shipped.id
    runner = CanaryRunner(
        sessions,
        world.runner.injector,
        settings=CanarySettings(timeout_seconds=4),
        layers=FixedLoader(sessions, NOT_LOADED),
        connector_source="content",
    )
    before = await flow_events(owner)

    run = await runner.run(definition, CanaryTrigger.PROMOTION, version=1, pump=world.pump)

    assert run.status is CanaryRunStatus.FAILED, run.steps
    by_name = {s.name: s for s in run.steps}
    assert by_name[S.BRONZE_SHIPPED].status is CanaryStepStatus.FAILED
    assert by_name[S.BRONZE_SHIPPED].message == "backend active but not loaded"
    for flow_step in definition.flow_steps:
        assert by_name[flow_step].status is CanaryStepStatus.PASSED, flow_step
    gauge = REGISTRY.get_sample_value("knots_layers_backend_degraded", {"backend": BACKEND})
    assert gauge == 1
    version = await version_row(owner, "defender-xdr", 1)
    assert version.status is FlowVersionStatus.IN_PROD
    assert version.environment is FlowEnvironment.PROD
    assert (version.degraded_at, version.degraded_canary_run_id) == (None, None)
    after = await flow_events(owner)
    added = after[len(before) :]
    assert AUDIT_FLOW_DEGRADED not in added
    assert store.ROLLED_BACK not in added
