"""KN-033: what platform admins and SOC leads get from the pipeline surfaces (threat model
KT-A1, KT-N2): source statistics are counts that never point at one person, automation
runs never say which work item a rule fired on, and nobody who wrote, contributed to or
deployed a flow version promotes it, at the API and in the database."""

import uuid
from datetime import timedelta
from decimal import Decimal

import httpx
import pytest
from sqlalchemy import text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_db.models import Flow, FlowRun, FlowVersion

from .conftest import AUTOMATION, NOW, SOC_INCIDENT, Caller

SENSITIVE = "report-phishing"


async def test_source_stats_hide_a_single_persons_report(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """One reported mail in the last hour: shown as 0, so the dashboard never points at
    the person who reported it."""
    for who in ("admin1", "pfrei"):
        caller.use(who)
        response = await client.get("/sources/stats", params={"bucket": "hour"})
        assert response.status_code == 200, who
        [stats] = [s for s in response.json()["sources"] if s["sourceId"] == SENSITIVE]
        assert stats["received"] == 0
        assert stats["correlated"] == 0
        assert all(b["received"] == 0 for b in stats["buckets"])
    for who in ("jmeier", "rkeller", "aweber"):
        caller.use(who)
        assert (await client.get("/sources/stats")).status_code == 403, who


async def test_automation_runs_on_a_work_item_are_hidden_from_admins(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("pfrei")
    lead = await client.get(f"/automations/{AUTOMATION}/runs")
    assert [r["ticketId"] for r in lead.json()["items"]] == [SOC_INCIDENT]
    for who in ("admin1", "adminemp"):
        caller.use(who)
        response = await client.get(f"/automations/{AUTOMATION}/runs")
        assert response.status_code == 200
        assert response.json()["items"] == []
        assert SOC_INCIDENT not in response.text
    caller.use("admin1")
    refused = await client.post(f"/automations/{AUTOMATION}/enable", json={"reason": "go"})
    assert refused.status_code == 403


FLOW = "kn033-flow"
COMMIT = "a" * 40
NOTEBOOK = "b" * 64
TEST = "c" * 64


async def _flow_in_test(session: AsyncSession) -> None:
    """admin1 wrote the version, admin2 committed to the flow since PROD, admin3 deployed
    it to TEST; its test report is complete and its last TEST run clean."""
    await session.execute(text("RESET ROLE"))
    session.add(
        Flow(
            id=FLOW,
            name="KN-033 flow",
            stage=FlowStage.NORMALISE,
            source_id="sentinel",
            repository_path=f"flows/{FLOW}/",
        )
    )
    await session.flush()
    session.add(
        FlowVersion(
            flow_id=FLOW,
            version=1,
            commit_sha=COMMIT,
            branch="main",
            notebook_sha256=NOTEBOOK,
            test_sha256=TEST,
            author_id="admin1",
            committed_at=NOW - timedelta(hours=2),
            test_passed=True,
            tests_run=4,
            tests_failed=0,
            coverage_percent=Decimal(100),
            test_ran_at=NOW - timedelta(hours=1),
            environment=FlowEnvironment.TEST,
            status=FlowVersionStatus.IN_TEST,
            deployed_by="admin3",
            deployed_at=NOW - timedelta(minutes=30),
            contributor_ids=["admin1", "admin2"],
        )
    )
    await session.flush()
    session.add(
        FlowRun(
            id=uuid.uuid4(),
            flow_id=FLOW,
            version=1,
            environment=RunEnvironment.TEST,
            started_at=NOW - timedelta(minutes=20),
            ended_at=NOW - timedelta(minutes=19),
            status=FlowRunStatus.SUCCEEDED,
            input_count=10,
            output_count=10,
        )
    )
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))


PROMOTE = {
    "commitSha": COMMIT,
    "notebookSha256": NOTEBOOK,
    "testSha256": TEST,
    "note": "Reviewed the notebook, the test and the report",
}


async def test_no_author_contributor_or_deployer_promotes_a_flow(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A fourth admin passes the policy and is stopped only by the repository check (the
    files are hashed again at the commit; this test has no repository)."""
    await _flow_in_test(session)
    path = f"/flows/{FLOW}/versions/1/promote-prod"
    for who, reason in (
        ("admin1", "own_commit"),
        ("admin2", "own_commit"),
        ("admin3", "own_deployment"),
    ):
        caller.use(who)
        response = await client.post(path, json=PROMOTE)
        assert response.status_code == 403, who
        assert response.json()["details"]["reason"] == reason, who
    for who in ("pfrei", "aweber", "jmeier"):
        caller.use(who)
        assert (await client.post(path, json=PROMOTE)).status_code == 403, who
    fourth_admin = "admin4"
    caller.use(fourth_admin)
    response = await client.post(path, json=PROMOTE)
    assert response.status_code in {409, 503}
    assert response.json()["details"]["reason"] in {"hash_mismatch", "repository_unavailable"}


@pytest.mark.parametrize("promoter", ["admin1", "admin2", "admin3"])
async def test_the_database_refuses_a_promotion_by_a_party_too(
    session: AsyncSession, promoter: str
) -> None:
    """Even a compromised API (``app_rw``) cannot record such a promotion."""
    await _flow_in_test(session)
    with pytest.raises(DBAPIError):
        async with session.begin_nested():
            await session.execute(
                update(FlowVersion)
                .where(FlowVersion.flow_id == FLOW, FlowVersion.version == 1)
                .values(
                    status=FlowVersionStatus.IN_PROD,
                    environment=FlowEnvironment.PROD,
                    promoted_by=promoter,
                    promoted_at=NOW,
                )
            )
