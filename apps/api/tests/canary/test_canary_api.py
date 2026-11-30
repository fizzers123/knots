"""Canary runs, the canary overview and the rollback of a degraded flow over HTTP."""

import uuid
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import delete, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.common import Page
from vibesoar_contracts.content_tests import (
    AUDIT_FLOW_ROLLED_BACK,
    CanaryHealthStatus,
    CanaryOverview,
    CanaryRun,
    CanaryRunStatus,
    CanaryStepName,
    ContentSubject,
)
from vibesoar_contracts.flows import Flow, FlowVersionStatus
from vibesoar_db import models as db

from .conftest import NOW, AsOwner, Caller, add_run, add_version, audit_and_activity

XDR = "defender-xdr"
ROLLBACK = {"fromVersion": 2, "toVersion": 1, "reason": "Canary failed after promotion"}


async def degraded_flow(session: AsyncSession) -> uuid.UUID:
    """v1 ran in PROD before; v2 is the version PROD runs and a canary failed on it. The
    failing canary run has no foreign key: the run may be older than the retention."""
    await add_version(
        session, XDR, 1, status=FlowVersionStatus.RETIRED, promoted_at=NOW - timedelta(days=2)
    )
    run_id = uuid.uuid4()
    return run_id


@pytest.mark.parametrize(("name", "status"), [("aweber", 200), ("pfrei", 200), ("lmeier", 403)])
async def test_who_reads_canaries(
    client: httpx.AsyncClient, caller: Caller, name: str, status: int
) -> None:
    caller.use(name)
    assert (await client.get("/canary/runs")).status_code == status
    assert (await client.get("/canary/overview")).status_code == status


async def test_runs_newest_first_filtered_and_paged(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await add_version(
        session, XDR, 1, status=FlowVersionStatus.IN_PROD, promoted_at=NOW - timedelta(days=1)
    )
    old = await add_run(session, flow_id=XDR, version=1, minutes_ago=30)
    failed = await add_run(
        session,
        flow_id=XDR,
        version=1,
        minutes_ago=15,
        status=CanaryRunStatus.FAILED,
        failed=CanaryStepName.SIGNAL_STORED,
    )
    newest = await add_run(session, flow_id=XDR, version=1, minutes_ago=1)
    response = await client.get("/canary/runs", params={"limit": 2})
    assert response.status_code == 200, response.text
    first = Page[CanaryRun].model_validate(response.json())
    assert [r.id for r in first.items] == [str(newest), str(failed)]
    assert first.next_cursor is not None
    rest = Page[CanaryRun].model_validate(
        (await client.get("/canary/runs", params={"limit": 2, "cursor": first.next_cursor})).json()
    )
    assert [r.id for r in rest.items] == [str(old)]
    assert rest.next_cursor is None
    only_failed = Page[CanaryRun].model_validate(
        (await client.get("/canary/runs", params={"status": "failed", "flowId": XDR})).json()
    )
    assert [r.id for r in only_failed.items] == [str(failed)]
    assert (await client.get("/canary/runs", params={"cursor": "%%%"})).status_code == 422


async def test_a_run_names_its_canary_item_only_to_who_may_read_it(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """Platform admins see no business data by default; auditors find test items, tagged."""
    await add_version(
        session, XDR, 1, status=FlowVersionStatus.IN_PROD, promoted_at=NOW - timedelta(days=1)
    )
    await session.execute(
        text(
            "SELECT set_config('vibesoar.system_scope', 'on', true), "
            "set_config('vibesoar.max_classification', 'cid', true)"
        )
    )
    session.add(
        db.Ticket(
            id="SEC-INC-90001",
            type="incident",
            title="KNOTS canary: synthetic credential theft",
            state="resolved",
            priority="high",
            classification="confidential",
            assignment_group_id="knots-canary",
            created_at=NOW,
        )
    )
    await session.flush()
    await session.execute(
        text(
            "SELECT set_config('vibesoar.system_scope', '', true), "
            "set_config('vibesoar.max_classification', '', true)"
        )
    )
    await add_run(session, flow_id=XDR, version=1, ticket_id="SEC-INC-90001")
    caller.use("admin1")
    [run] = Page[CanaryRun].model_validate((await client.get("/canary/runs")).json()).items
    assert run.ticket_id is None
    caller.use("aweber")
    [run] = Page[CanaryRun].model_validate((await client.get("/canary/runs")).json()).items
    assert run.ticket_id == "SEC-INC-90001"


async def test_the_overview_shows_health_degradation_and_the_rollback(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """A run of the old version is ignored, and a flow whose last run could not run is of
    unknown health."""
    degraded_run = await degraded_flow(session)
    await add_version(
        session,
        XDR,
        2,
        status=FlowVersionStatus.DEGRADED,
        promoted_at=NOW - timedelta(hours=1),
        degraded_run=degraded_run,
    )
    await add_version(
        session,
        "sentinel",
        1,
        status=FlowVersionStatus.IN_PROD,
        promoted_at=NOW - timedelta(days=1),
    )
    await add_run(session, flow_id=XDR, version=1, minutes_ago=200)
    await add_run(session, flow_id=XDR, version=2, minutes_ago=40)
    for minutes in (20, 5):
        await add_run(
            session,
            flow_id=XDR,
            version=2,
            minutes_ago=minutes,
            status=CanaryRunStatus.FAILED,
            failed=CanaryStepName.SIGNAL_STORED,
        )
    await add_run(session, flow_id="sentinel", version=1, status=CanaryRunStatus.ERROR)
    async with AsOwner(session) as s:
        s.add(
            db.AutomationRule(
                id="isolate-critical-edr",
                name="Isolate on critical EDR alerts",
                description="x",
                trigger={"kind": "signal_received", "signalKind": "alert"},
                conditions=[],
                playbook_id="credential-stealer-response",
                input_bindings={},
                enabled=False,
                requires_approval=False,
                created_at=NOW,
                updated_at=NOW,
            )
        )
    caller.use("aweber")
    response = await client.get("/canary/overview")
    assert response.status_code == 200, response.text
    overview = CanaryOverview.model_validate(response.json())
    assert overview.interval_minutes == 15
    items = {(i.subject, i.flow_id or i.automation_id): i for i in overview.items}
    xdr = items[(ContentSubject.FLOW, XDR)]
    assert xdr.version == 2
    assert xdr.status is CanaryHealthStatus.FAILING
    assert xdr.consecutive_failures == 2
    assert xdr.last_failed_step is CanaryStepName.SIGNAL_STORED
    assert xdr.degraded is True
    assert xdr.rollback_version == 1
    sentinel = items[(ContentSubject.FLOW, "sentinel")]
    assert sentinel.status is CanaryHealthStatus.UNKNOWN
    assert sentinel.consecutive_failures == 0
    assert sentinel.degraded is False
    assert sentinel.rollback_version is None
    rule = items[(ContentSubject.AUTOMATION, "isolate-critical-edr")]
    assert rule.status is CanaryHealthStatus.UNKNOWN
    assert rule.last_run_id is None


async def test_any_admin_rolls_a_degraded_version_back_in_one_step(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """admin1 wrote every version and still rolls back, with no second person. A once
    degraded version is never a rollback target, and a healthy PROD has none."""
    run_id = await degraded_flow(session)
    await add_version(
        session,
        XDR,
        2,
        status=FlowVersionStatus.DEGRADED,
        promoted_at=NOW - timedelta(hours=1),
        degraded_run=run_id,
    )
    caller.use("admin1")
    response = await client.post(f"/flows/{XDR}/rollback", json=ROLLBACK)
    assert response.status_code == 200, response.text
    flow = Flow.model_validate(response.json())
    assert flow.prod_version == 1
    assert flow.rollback_version is None
    by_number = {v.version: v for v in flow.versions}
    assert by_number[1].status is FlowVersionStatus.IN_PROD
    assert by_number[1].restored_by == "admin1"
    assert by_number[1].restored_at == NOW
    assert by_number[1].promoted_by == "admin2"
    assert by_number[2].status is FlowVersionStatus.RETIRED
    assert by_number[2].degraded_canary_run_id == str(run_id)
    again = await client.post(
        f"/flows/{XDR}/rollback", json={"fromVersion": 1, "toVersion": 2, "reason": "back"}
    )
    assert again.status_code == 409
    assert again.json()["details"]["reason"] == "not_degraded"
    assert await audit_and_activity(session, AUDIT_FLOW_ROLLED_BACK) == (1, 0)


async def test_rollback_refusals(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    await add_version(
        session, XDR, 1, status=FlowVersionStatus.IN_PROD, promoted_at=NOW - timedelta(days=1)
    )
    refused = await client.post(
        f"/flows/{XDR}/rollback", json={"fromVersion": 1, "toVersion": 2, "reason": "x"}
    )
    assert refused.status_code == 409
    assert refused.json()["details"]["reason"] == "not_degraded"
    for name in ("pfrei", "aweber", "lmeier"):
        caller.use(name)
        assert (await client.post(f"/flows/{XDR}/rollback", json=ROLLBACK)).status_code == 403
    caller.use("admin3")
    assert (await client.post("/flows/no-such-flow/rollback", json=ROLLBACK)).status_code == 404
    same = await client.post(
        f"/flows/{XDR}/rollback", json={"fromVersion": 1, "toVersion": 1, "reason": "x"}
    )
    assert same.status_code == 422


async def test_a_stale_view_rolls_back_nothing(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    run_id = await degraded_flow(session)
    await add_version(
        session,
        XDR,
        2,
        status=FlowVersionStatus.DEGRADED,
        promoted_at=NOW - timedelta(hours=1),
        degraded_run=run_id,
    )
    stale = await client.post(
        f"/flows/{XDR}/rollback", json={"fromVersion": 2, "toVersion": 3, "reason": "x"}
    )
    assert stale.status_code == 409
    assert stale.json()["details"]["reason"] == "version_mismatch"


async def test_nothing_to_return_to(client: httpx.AsyncClient, session: AsyncSession) -> None:
    run_id = await degraded_flow(session)
    async with AsOwner(session) as s:
        await s.execute(delete(db.FlowRun).where(db.FlowRun.flow_id == XDR))
        await s.execute(delete(db.FlowVersion).where(db.FlowVersion.flow_id == XDR))
    await add_version(
        session,
        XDR,
        1,
        status=FlowVersionStatus.DEGRADED,
        promoted_at=NOW - timedelta(hours=1),
        degraded_run=run_id,
    )
    response = await client.post(
        f"/flows/{XDR}/rollback", json={"fromVersion": 1, "toVersion": 2, "reason": "x"}
    )
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "no_previous_version"
