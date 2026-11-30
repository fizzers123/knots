"""NB-080, a regression of the demo reset (UEBA stayed ``legacy``): only an **enabled**
Silver flow is read on a schedule.

The Silver runtime runs enabled flows only. The reset promotes every Silver record
notebook first and enables them afterwards; since NB-092 the first scheduled read comes
within five minutes of the promotion, so Defender for Endpoint's first read (30 days back)
could land between the promotion and the enable. It sealed the items, moved the source's
cursor past them, and no Silver flow received them: the stealer alert of SEC-INC-48213 never
reached Gold, and every UEBA equivalence run differed on ``malwareAlerts``. The catalog now
leaves a disabled Silver flow's schedule out, so its first read comes after the enable.
Gold notebooks load whatever their flag (their flows are never enabled)."""

from datetime import UTC, datetime
from decimal import Decimal

from knots.notebook import sha256
from sqlalchemy import update

from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_db import models as db
from vibesoar_worker.capability_data.catalog import ProdNotebooks

from .conftest import PROJECT, JsonObject, Sessions, add_gold_version, gold_meta, notebook_bytes

FLOW_ID = "identity--silver-citrix"
STEM = "silver-citrix"
META: JsonObject = {
    "kind": "silver",
    "capability": "identity",
    "source": "citrix",
    "inputs": [{"dataset": "bronze.citrix"}],
    "outputs": ["silver.sessions"],
    "schedule": {"everySeconds": 900},
}
NOTEBOOK = notebook_bytes(META, "x = 1\n")


async def _silver_in_prod(owner: Sessions) -> None:
    """A Silver notebook with a schedule in PROD, as the life cycle leaves it, disabled."""
    now = datetime(2026, 11, 6, 12, tzinfo=UTC)
    async with owner() as session, session.begin():
        for login in ("admin1", "admin2", "admin3"):
            await session.merge(db.User(id=login, display_name=login, roles=["platform_admin"]))
        if await session.get(db.Flow, FLOW_ID) is None:
            session.add(
                db.Flow(
                    id=FLOW_ID,
                    name="Citrix Silver",
                    stage=FlowStage.NORMALISE,
                    source_id="citrix",
                    repository_path=f"capabilities/identity/{file_of(STEM)}",
                    enabled=False,
                    capability_id=Capability.IDENTITY,
                    notebook_kind=NotebookKind.SILVER,
                    notebook_stem=STEM,
                )
            )
            await session.flush()
        if await session.get(db.FlowVersion, (FLOW_ID, 1)) is None:
            session.add(
                db.FlowVersion(
                    flow_id=FLOW_ID,
                    version=1,
                    commit_sha=f"{7:040x}",
                    branch="main",
                    notebook_sha256=sha256(NOTEBOOK),
                    test_sha256="0" * 64,
                    author_id="admin3",
                    committed_at=now,
                    test_passed=True,
                    tests_run=3,
                    tests_failed=0,
                    coverage_percent=Decimal(100),
                    test_ran_at=now,
                    environment=FlowEnvironment.TEST,
                    deployed_by="admin1",
                    deployed_at=now,
                    status=FlowVersionStatus.IN_TEST,
                )
            )
            await session.flush()
            session.add(
                db.FlowRun(
                    flow_id=FLOW_ID,
                    version=1,
                    environment=RunEnvironment.TEST,
                    started_at=now,
                    ended_at=now,
                    status=FlowRunStatus.SUCCEEDED,
                    input_count=1,
                    output_count=1,
                    rejected_count=0,
                )
            )
            await session.flush()
            await session.execute(
                update(db.FlowVersion)
                .where(db.FlowVersion.flow_id == FLOW_ID, db.FlowVersion.version == 1)
                .values(
                    status=FlowVersionStatus.IN_PROD,
                    environment=FlowEnvironment.PROD,
                    promoted_by="admin2",
                    promoted_at=now,
                )
            )
        await session.execute(update(db.Flow).where(db.Flow.id == FLOW_ID).values(enabled=False))


async def _enable(owner: Sessions, enabled: bool) -> None:
    async with owner() as session, session.begin():
        await session.execute(update(db.Flow).where(db.Flow.id == FLOW_ID).values(enabled=enabled))


async def test_a_disabled_silver_flow_in_prod_is_not_read_on_a_schedule(
    sessions: Sessions, owner: Sessions
) -> None:
    """A promoted Silver flow is read only once enabled; the Gold notebook loads although
    its flow was never enabled."""
    gold = notebook_bytes(gold_meta(), PROJECT)
    await add_gold_version(owner, gold, version=1, status=FlowVersionStatus.IN_PROD)
    await _silver_in_prod(owner)
    files = {f"{1:040x}": gold, f"{7:040x}": NOTEBOOK}

    async def read(notebook_id: str, commit: str, digest: str) -> bytes:
        del notebook_id, digest
        return files[commit]

    catalog = ProdNotebooks(sessions, read)
    try:
        disabled = await catalog.load()
        assert [s.source for s in disabled.silver] == []
        assert [g.kernel_id for g in disabled.gold] == ["gold:detection"]
        await _enable(owner, True)
        enabled = await catalog.load()
        assert [s.source for s in enabled.silver] == ["citrix"]
        assert [g.kernel_id for g in enabled.gold] == ["gold:detection"]
    finally:
        await _enable(owner, False)
