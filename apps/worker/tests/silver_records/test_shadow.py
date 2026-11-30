"""NB-036: the shadow of a Silver candidate. The version in TEST runs on the same PROD
batch after PROD's commit; its records are prepared, never written, and compared by
dataset and key: an unchanged candidate is 100 % ``same``, one that drops a service its
PROD version keeps is ``missing``. The shadow run's row is the gate's evidence."""

import json
import uuid
from datetime import UTC, datetime

from sqlalchemy import select

from vibesoar_contracts.content_tests import ShadowRunStatus
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_db import models as db
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.silver_records.catalog import StaticRecords
from vibesoar_worker.silver_records.runtime import COMMITTED, SilverRuntime
from vibesoar_worker.silver_records.settings import SilverSettings
from vibesoar_worker.silver_records.shadow import SilverShadow

from .conftest import (
    CMDB,
    SOURCE,
    Sessions,
    add_version,
    cmdb_notebook,
    needs_sandbox,
    seal_inventory,
    service,
    silver_rows,
)

pytestmark = needs_sandbox

DROP_SERVICES = (
    '            emit("silver.cmdb_services", service, record, item)',
    "            pass",
)


def candidate_bytes(drop_services: bool) -> bytes:
    document = json.loads(CMDB.read_text(encoding="utf-8"))
    document["cells"].append(
        {"cell_type": "markdown", "id": "candidate", "metadata": {}, "source": "A candidate."}
    )
    text = json.dumps(document, indent=1)
    if drop_services:
        old, new = (json.dumps(x)[1:-1] for x in DROP_SERVICES)
        assert old in text
        text = text.replace(old, new)
    return text.encode()


async def shadow_flow(owner: Sessions, name: str, drop_services: bool) -> tuple[str, uuid.UUID]:
    """A flow of its own: the CMDB notebook in PROD (v1), a candidate in TEST (v2), and a
    running shadow run of one batch."""
    flow_id = f"t-shadow-{name}"
    await add_version(
        owner, CMDB.read_bytes(), version=1, status=FlowVersionStatus.IN_PROD, flow_id=flow_id
    )
    await add_version(
        owner,
        candidate_bytes(drop_services),
        version=2,
        status=FlowVersionStatus.IN_TEST,
        flow_id=flow_id,
    )
    run_id = uuid.uuid4()
    async with owner() as session, session.begin():
        session.add(
            db.ShadowRun(
                id=run_id,
                flow_id=flow_id,
                candidate_version=2,
                candidate_commit_sha=f"{2:040x}",
                prod_version=1,
                status=ShadowRunStatus.RUNNING,
                started_at=datetime.now(UTC),
                started_by="admin1",
                batches_planned=1,
            )
        )
    return flow_id, run_id


async def shadowed(sessions: Sessions, owner: Sessions, name: str, drop: bool) -> db.ShadowRun:
    flow_id, run_id = await shadow_flow(owner, name, drop)
    prod = cmdb_notebook(flow_id=flow_id)
    candidate = cmdb_notebook(version=2, data=candidate_bytes(drop), flow_id=flow_id)
    catalog = StaticRecords({SOURCE: prod}, test=[candidate])
    shadow = SilverShadow(sessions, catalog, SandboxSettings())
    silver = SilverRuntime(sessions, catalog, settings=SilverSettings(enabled=True), shadow=shadow)
    batch = await seal_inventory(sessions, [service(f"AA-37{n}{len(name)}") for n in range(3)])
    assert await silver.handle(batch) == COMMITTED
    await silver.drain()
    async with owner() as session:
        row = await session.scalar(select(db.ShadowRun).where(db.ShadowRun.id == run_id))
    assert row is not None
    return row


async def test_an_unchanged_candidate_is_all_same_and_writes_nothing(
    sessions: Sessions, owner: Sessions
) -> None:
    row = await shadowed(sessions, owner, "same", drop=False)
    assert row.status is ShadowRunStatus.COMPLETED
    assert row.same > 0
    assert (row.changed, row.new, row.missing) == (0, 0, 0)
    assert len(await silver_rows(sessions, "cmdb_services")) == 3, "PROD's records only"


async def test_a_candidate_that_drops_services_is_missing(
    sessions: Sessions, owner: Sessions
) -> None:
    row = await shadowed(sessions, owner, "drop", drop=True)
    assert row.status is ShadowRunStatus.COMPLETED
    assert row.missing > 0
    assert row.new == 0
