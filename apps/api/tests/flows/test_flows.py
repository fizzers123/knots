"""Flows over HTTP: sync from git, TEST, the four-eyes promotion to PROD, enable and
disable, content, runs. Acceptance criteria of KN-014 for the API."""

import uuid
from datetime import timedelta
from decimal import Decimal

import httpx
import pytest
from knots.notebook import sha256
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.common import Page
from vibesoar_contracts.content_tests import (
    ScenarioEnvironment,
    ScenarioRunStatus,
    ShadowRunStatus,
)
from vibesoar_contracts.flows import (
    Flow,
    FlowRun,
    FlowRunStatus,
    FlowSyncResult,
    FlowVersion,
    FlowVersionContent,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_db.models import FlowRun as FlowRunRow
from vibesoar_db.models import FlowVersion as FlowVersionRow
from vibesoar_db.models import ScenarioRun as ScenarioRunRow
from vibesoar_db.models import ShadowRun as ShadowRunRow

from .conftest import (
    NOW,
    ROOT,
    Caller,
    Repo,
    assert_one_record_each,
    notebook_with,
    outbox_count,
    outbox_since,
)

XDR = "defender-xdr"


async def sync(client: httpx.AsyncClient) -> FlowSyncResult:
    response = await client.post("/flows/sync")
    assert response.status_code == 200, response.text
    return FlowSyncResult.model_validate(response.json())


async def mark_tested(
    session: AsyncSession,
    flow_id: str,
    version: int,
    *,
    coverage: float = 100.0,
    passed: bool = True,
) -> None:
    """What the worker's test job stores (``store_report``)."""
    sufficient = passed and coverage >= 100
    await session.execute(
        update(FlowVersionRow)
        .where(FlowVersionRow.flow_id == flow_id, FlowVersionRow.version == version)
        .values(
            test_passed=passed,
            tests_run=4,
            tests_failed=0 if passed else 1,
            coverage_percent=Decimal(str(coverage)),
            test_ran_at=NOW,
            test_summary="PASSED",
            status=FlowVersionStatus.TESTED if sufficient else FlowVersionStatus.DRAFT,
        )
    )


async def scenarios_passed(session: AsyncSession, version: int, *, minutes: int = 2) -> None:
    """Passing TEST scenario runs of every scenario of the version (what the worker
    records after ``startFlowScenarioRuns``, LV-012): the gate needs them."""
    commit = await session.scalar(
        select(FlowVersionRow.commit_sha).where(
            FlowVersionRow.flow_id == XDR, FlowVersionRow.version == version
        )
    )
    assert commit is not None
    for path in sorted((ROOT / "flows" / XDR / "scenarios").glob("*.yaml")):
        session.add(
            ScenarioRunRow(
                id=uuid.uuid4(),
                flow_id=XDR,
                version=version,
                commit_sha=commit,
                scenario_id=path.stem,
                scenario_sha256=sha256(path.read_bytes()),
                environment=ScenarioEnvironment.TEST,
                status=ScenarioRunStatus.PASSED,
                started_at=NOW - timedelta(minutes=minutes),
                ended_at=NOW - timedelta(minutes=minutes - 1),
                failures=[],
            )
        )
    await session.flush()


async def shadow_reviewed(session: AsyncSession, candidate: int, prod: int) -> str:
    """A completed shadow run of 3 batches, all records the same (LV-012)."""
    commit = await session.scalar(
        select(FlowVersionRow.commit_sha).where(
            FlowVersionRow.flow_id == XDR, FlowVersionRow.version == candidate
        )
    )
    assert commit is not None
    row = ShadowRunRow(
        id=uuid.uuid4(),
        flow_id=XDR,
        candidate_version=candidate,
        candidate_commit_sha=commit,
        prod_version=prod,
        status=ShadowRunStatus.COMPLETED,
        started_at=NOW - timedelta(minutes=30),
        ended_at=NOW - timedelta(minutes=5),
        batches_planned=3,
        batches=3,
        same=120,
        changed=0,
        new=0,
        missing=0,
        changed_fields=[],
    )
    session.add(row)
    await session.flush()
    return str(row.id)


async def clean_run(
    session: AsyncSession,
    version: int,
    *,
    status: FlowRunStatus = FlowRunStatus.SUCCEEDED,
    rejected: int = 0,
    minutes: int = 2,
    scenarios: bool = True,
) -> None:
    """A TEST pipeline run of the version (what the worker records) and, unless
    ``scenarios`` is false, passing scenario runs of it (the gate's TEST evidence)."""
    if scenarios:
        await scenarios_passed(session, version, minutes=minutes)
    session.add(
        FlowRunRow(
            id=uuid.uuid4(),
            flow_id=XDR,
            version=version,
            environment=RunEnvironment.TEST,
            started_at=NOW - timedelta(minutes=minutes),
            ended_at=NOW - timedelta(minutes=minutes - 1),
            status=status,
            input_count=10,
            output_count=10 - rejected,
            rejected_count=rejected,
        )
    )
    await session.flush()


async def flow(client: httpx.AsyncClient, flow_id: str = XDR) -> Flow:
    response = await client.get(f"/flows/{flow_id}")
    assert response.status_code == 200, response.text
    return Flow.model_validate(response.json())


def promote_body(
    version: FlowVersion, *, shadow: tuple[str, ...] = (), **changes: str
) -> dict[str, object]:
    return {
        "commitSha": version.commit_sha,
        "notebookSha256": version.notebook_sha256,
        "testSha256": version.test_sha256,
        "note": "Reviewed the diff, the test and the report",
        "reviewedShadowRunIds": list(shadow),
        **changes,
    }


async def deploy(
    client: httpx.AsyncClient, version: FlowVersion, number: int = 1
) -> httpx.Response:
    return await client.post(
        f"/flows/{XDR}/versions/{number}/deploy-test", json={"commitSha": version.commit_sha}
    )


@pytest.fixture
def xdr(repo: Repo) -> str:
    repo.copy_flow(XDR)
    return repo.commit("Defender XDR flow")


async def test_sync_registers_commits_as_versions_with_both_hashes(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, xdr: str
) -> None:
    before = await outbox_count(session)
    result = await sync(client)
    assert [(r.flow_id, r.version, r.commit_sha) for r in result.registered] == [(XDR, 1, xdr)]
    assert result.head_commit_sha == xdr
    found = await flow(client)
    assert (found.stage.value, found.source_id, found.enabled) == ("normalise", XDR, False)
    assert found.repository_path == "flows/defender-xdr/"
    [version] = found.versions
    assert version.author == "admin1"
    assert version.status is FlowVersionStatus.DRAFT
    assert version.notebook_sha256 == sha256((ROOT / "flows" / XDR / "flow.ipynb").read_bytes())
    assert version.test_sha256 == sha256((ROOT / "flows" / XDR / "test_flow.py").read_bytes())
    jobs = await session.execute(
        text("SELECT task_name, args FROM procrastinate_jobs WHERE queue_name = 'flows'")
    )
    assert [(t, a) for t, a in jobs] == [
        ("vibesoar.flows.test_version", {"flow_id": XDR, "version": 1})
    ]
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == ["flow.versions_synced"]
    await assert_one_record_each(session, events)
    assert (await sync(client)).registered == []


async def test_commits_of_unknown_authors_or_moved_flows_are_not_registered(
    client: httpx.AsyncClient, repo: Repo, xdr: str
) -> None:
    await sync(client)
    repo.write(XDR, "test_flow.py", b"# a stranger's change\n")
    repo.commit("Stranger", email="someone@elsewhere.example")
    moved = (
        (repo.path / "flows" / XDR / "flow.ipynb")
        .read_text()
        .replace('"sourceId": "defender-xdr"', '"sourceId": "sentinel"')
    )
    repo.write(XDR, "flow.ipynb", moved.encode())
    repo.commit("Point the flow at another source")
    assert (await sync(client)).registered == []
    assert [v.version for v in (await flow(client)).versions] == [1]


async def test_only_platform_admins_change_flows_and_soc_leads_read(
    client: httpx.AsyncClient, caller: Caller, xdr: str
) -> None:
    await sync(client)
    for name in ("lmeier", "pfrei", "aweber"):
        caller.use(name)
        assert (await client.post("/flows/sync")).status_code == 403
        body = {"commitSha": xdr}
        assert (
            await client.post(f"/flows/{XDR}/versions/1/deploy-test", json=body)
        ).status_code == 403
        assert (await client.post(f"/flows/{XDR}/enable", json={"reason": "x"})).status_code == 403
    caller.use("lmeier")
    assert (await client.get("/flows")).status_code == 403
    for name in ("pfrei", "aweber", "admin2"):
        caller.use(name)
        assert (await client.get("/flows")).status_code == 200


async def test_a_version_with_a_failing_test_or_below_full_coverage_cannot_be_promoted(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, xdr: str
) -> None:
    """The route refuses the promotion, and the database refuses it too."""
    await sync(client)
    version = (await flow(client)).versions[0]
    assert (await deploy(client, version)).json()["details"]["reason"] == "test_insufficient"
    await mark_tested(session, XDR, 1, coverage=99.5)
    assert (await deploy(client, version)).status_code == 409
    await mark_tested(session, XDR, 1, passed=False)
    assert (await deploy(client, version)).status_code == 409
    caller.use("admin2")
    response = await client.post(
        f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(version)
    )
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "test_insufficient"
    with pytest.raises(DBAPIError):
        async with session.begin_nested():
            await session.execute(
                update(FlowVersionRow)
                .where(FlowVersionRow.flow_id == XDR)
                .values(
                    status=FlowVersionStatus.IN_PROD,
                    environment="PROD",
                    deployed_by="admin1",
                    deployed_at=NOW,
                    promoted_by="admin2",
                    promoted_at=NOW,
                )
            )


async def test_the_author_cannot_promote_and_another_admin_can(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, xdr: str
) -> None:
    await sync(client)
    await mark_tested(session, XDR, 1)
    version = (await flow(client)).versions[0]
    before = await outbox_count(session)
    deployed = await deploy(client, version)
    assert deployed.status_code == 200, deployed.text
    assert FlowVersion.model_validate(deployed.json()).status is FlowVersionStatus.IN_TEST

    response = await client.post(
        f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(version)
    )
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "own_commit"

    await clean_run(session, 1)
    caller.use("admin2")
    wrong = promote_body(version, testSha256="0" * 64)
    assert (await client.post(f"/flows/{XDR}/versions/1/promote-prod", json=wrong)).json()[
        "details"
    ]["reason"] == "hash_mismatch"
    response = await client.post(
        f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(version)
    )
    assert response.status_code == 200, response.text
    promoted = FlowVersion.model_validate(response.json())
    assert (promoted.status, promoted.promoted_by, promoted.author) == (
        FlowVersionStatus.IN_PROD,
        "admin2",
        "admin1",
    )
    found = await flow(client)
    assert (found.prod_version, found.test_version) == (1, None)
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == ["flow.deployed_to_test", "flow.promoted_to_prod"]
    assert events[1].payload["author"] == "admin1"
    assert events[1].actor_id == "admin2"
    await assert_one_record_each(session, events)


async def test_a_commit_of_an_author_without_admin_role_cannot_be_promoted(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.copy_flow(XDR)
    repo.commit("By an analyst", email="lmeier@privatbank.example")
    await sync(client)
    await mark_tested(session, XDR, 1)
    version = (await flow(client)).versions[0]
    assert version.author == "lmeier"
    assert (await deploy(client, version)).status_code == 200
    caller.use("admin2")
    response = await client.post(
        f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(version)
    )
    assert response.json()["details"]["reason"] == "author_not_admin"


async def test_a_changed_notebook_or_test_is_a_new_version_and_prod_keeps_the_promoted_one(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    """The second version, tested, deployed and promoted by another admin, replaces the first in
    PROD."""
    await sync(client)
    await mark_tested(session, XDR, 1)
    first = (await flow(client)).versions[0]
    await deploy(client, first)
    await clean_run(session, 1)
    caller.use("admin2")
    await client.post(f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(first))
    caller.use("admin1")
    repo.write(
        XDR,
        "test_flow.py",
        (repo.path / "flows" / XDR / "test_flow.py").read_bytes() + b"\n# more\n",
    )
    changed = repo.commit("Test change")
    [registered] = (await sync(client)).registered
    assert (registered.version, registered.commit_sha) == (2, changed)
    found = await flow(client)
    assert (found.prod_version, [v.status for v in found.versions]) == (
        1,
        [FlowVersionStatus.IN_PROD, FlowVersionStatus.DRAFT],
    )
    assert found.versions[1].test_sha256 != first.test_sha256
    assert found.versions[1].notebook_sha256 == first.notebook_sha256

    await mark_tested(session, XDR, 2)
    second = (await flow(client)).versions[1]
    assert (await deploy(client, second, 2)).status_code == 200
    await clean_run(session, 2)
    shadow = await shadow_reviewed(session, 2, 1)
    caller.use("admin3")
    assert (
        await client.post(
            f"/flows/{XDR}/versions/2/promote-prod", json=promote_body(second, shadow=(shadow,))
        )
    ).status_code == 200
    found = await flow(client)
    assert (found.prod_version, [v.status for v in found.versions]) == (
        2,
        [FlowVersionStatus.RETIRED, FlowVersionStatus.IN_PROD],
    )


async def test_a_rewritten_repository_refuses_deployment(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, xdr: str
) -> None:
    """Someone swaps what the registered commit resolves to (``git replace``)."""
    await sync(client)
    await mark_tested(session, XDR, 1)
    version = (await flow(client)).versions[0]
    repo.write(XDR, "flow.ipynb", b'{"cells": [], "metadata": {}, "nbformat": 4}')
    other = repo.commit("Something else")
    repo.git("replace", "-f", xdr, other)
    response = await deploy(client, version)
    assert response.json()["details"]["reason"] == "hash_mismatch"
    stale = await client.post(f"/flows/{XDR}/versions/1/deploy-test", json={"commitSha": "a" * 40})
    assert stale.status_code == 409


async def test_registered_hashes_and_authors_cannot_be_changed(
    session: AsyncSession, client: httpx.AsyncClient, xdr: str
) -> None:
    await sync(client)
    for values in (
        {"notebook_sha256": "1" * 64},
        {"author_id": "admin2"},
        {"commit_sha": "b" * 40},
    ):
        with pytest.raises(DBAPIError):
            async with session.begin_nested():
                await session.execute(
                    update(FlowVersionRow).values(**values).where(FlowVersionRow.flow_id == XDR)
                )
    with pytest.raises(DBAPIError):
        async with session.begin_nested():
            await session.execute(text("DELETE FROM flow_versions"))


async def test_enable_needs_a_prod_version_and_both_are_audited(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, xdr: str
) -> None:
    await sync(client)
    reason = {"reason": "Go live with the reviewed flow"}
    response = await client.post(f"/flows/{XDR}/enable", json=reason)
    assert response.json()["details"]["reason"] == "no_prod_version"
    await mark_tested(session, XDR, 1)
    version = (await flow(client)).versions[0]
    await deploy(client, version)
    await clean_run(session, 1)
    caller.use("admin2")
    await client.post(f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(version))
    before = await outbox_count(session)
    assert (await client.post(f"/flows/{XDR}/enable", json=reason)).json()["enabled"] is True
    assert (await client.post(f"/flows/{XDR}/enable", json=reason)).status_code == 409
    assert (await client.post(f"/flows/{XDR}/disable", json=reason)).json()["enabled"] is False
    assert (await client.post(f"/flows/{XDR}/disable", json=reason)).status_code == 409
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == ["flow.enabled", "flow.disabled"]
    assert events[0].payload["reason"] == reason["reason"]
    await assert_one_record_each(session, events)


async def test_the_content_is_the_committed_notebook_sanitized_without_outputs(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    repo.copy_flow(XDR)
    hostile = (
        "# Hi <script>alert(1)</script>\n\n[x](javascript:alert(1)) <img src=x onerror=alert(1)>"
    )
    outputs: list[dict[str, object]] = [
        {
            "output_type": "display_data",
            "data": {"text/html": "<script>alert(1)</script>"},
            "metadata": {},
        },
        {"output_type": "stream", "name": "stdout", "text": "IBAN CH00 record contents"},
    ]
    repo.write(XDR, "flow.ipynb", notebook_with(hostile, outputs))
    repo.commit("With outputs")
    await sync(client)
    caller.use("pfrei")
    response = await client.get(f"/flows/{XDR}/versions/1")
    assert response.status_code == 200, response.text
    content = FlowVersionContent.model_validate(response.json())
    html = " ".join(c.html for c in content.notebook.cells)
    assert "<script" not in html
    assert "<img" not in html
    assert 'href="javascript' not in html
    assert "&lt;script&gt;" in html
    assert all(c.outputs == [] for c in content.notebook.cells)
    assert "IBAN" not in response.text
    assert content.test_source.startswith('"""Defender XDR alerts flow')
    assert (await client.get(f"/flows/{XDR}/versions/9")).status_code == 404
    assert (await client.get(f"/flows/{XDR}/versions/1/test-report")).status_code == 409


async def test_runs_show_counts_per_environment_newest_first(
    client: httpx.AsyncClient, session: AsyncSession, xdr: str
) -> None:
    await sync(client)
    for minutes, environment in (
        (10, RunEnvironment.TEST),
        (5, RunEnvironment.PROD),
        (1, RunEnvironment.PROD),
    ):
        session.add(
            FlowRunRow(
                id=uuid.uuid4(),
                flow_id=XDR,
                version=1,
                environment=environment,
                started_at=NOW - timedelta(minutes=minutes),
                ended_at=NOW - timedelta(minutes=minutes - 1),
                status=FlowRunStatus.SUCCEEDED,
                input_count=10,
                output_count=9,
                rejected_count=1,
            )
        )
    await session.flush()
    first = await client.get(f"/flows/{XDR}/runs", params={"environment": "PROD", "limit": 1})
    page = Page[FlowRun].model_validate(first.json())
    assert [r.started_at for r in page.items] == [NOW - timedelta(minutes=1)]
    assert page.next_cursor is not None
    second = await client.get(
        f"/flows/{XDR}/runs", params={"environment": "PROD", "cursor": page.next_cursor}
    )
    rest = Page[FlowRun].model_validate(second.json())
    assert [(r.input_count, r.output_count, r.rejected_count) for r in rest.items] == [(10, 9, 1)]
    assert rest.next_cursor is None
    assert (await client.get(f"/flows/{XDR}/runs", params={"cursor": "nope"})).status_code == 422
    rows = list(await session.scalars(select(FlowRunRow.id)))
    assert len(rows) == 3


async def test_nobody_who_contributed_since_prod_promotes_nor_the_deployer(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    """Review H1: X commits the flow, Y a typo fix; the version of Y's commit has both as
    contributors, so neither promotes it; a third admin does, unless they deployed it."""
    repo.write(
        XDR, "test_flow.py", (repo.path / "flows" / XDR / "test_flow.py").read_bytes() + b"\n"
    )
    repo.commit("Typo fix", email="admin2@privatbank.example")
    await sync(client)
    found = await flow(client)
    assert [v.author for v in found.versions] == ["admin1", "admin2"]
    contributors = await session.scalar(
        select(FlowVersionRow.contributor_ids).where(FlowVersionRow.version == 2)
    )
    assert contributors == ["admin1", "admin2"]
    await mark_tested(session, XDR, 2)
    typo_fix = (await flow(client)).versions[1]
    caller.use("admin3")
    assert (await deploy(client, typo_fix, 2)).status_code == 200
    await clean_run(session, 2)
    for name, reason in (
        ("admin1", "own_commit"),
        ("admin2", "own_commit"),
        ("admin3", "own_deployment"),
    ):
        caller.use(name)
        response = await client.post(
            f"/flows/{XDR}/versions/2/promote-prod", json=promote_body(typo_fix)
        )
        assert (response.status_code, response.json()["details"]["reason"]) == (403, reason), name


async def test_a_version_from_an_unknown_contributor_cannot_be_promoted(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    """An unregistered stranger's change rides along in the next registered commit."""
    repo.write(
        XDR, "test_flow.py", (repo.path / "flows" / XDR / "test_flow.py").read_bytes() + b"\n"
    )
    repo.commit("Stranger", email="someone@elsewhere.example")
    repo.write(
        XDR, "test_flow.py", (repo.path / "flows" / XDR / "test_flow.py").read_bytes() + b"\n"
    )
    repo.commit("Typo fix")
    await sync(client)
    await mark_tested(session, XDR, 2)
    version = (await flow(client)).versions[1]
    await deploy(client, version, 2)
    await clean_run(session, 2)
    caller.use("admin2")
    response = await client.post(
        f"/flows/{XDR}/versions/2/promote-prod", json=promote_body(version)
    )
    assert response.json()["details"]["reason"] == "author_not_admin"


async def test_promotion_needs_a_clean_test_run(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, xdr: str
) -> None:
    """Review M3: the last TEST pipeline run succeeded without rejections."""
    await sync(client)
    await mark_tested(session, XDR, 1)
    version = (await flow(client)).versions[0]
    await deploy(client, version)
    caller.use("admin2")
    url = f"/flows/{XDR}/versions/1/promote-prod"
    assert (await client.post(url, json=promote_body(version))).json()["details"][
        "reason"
    ] == "test_run_missing"
    await clean_run(session, 1, minutes=5)
    await clean_run(session, 1, rejected=2, minutes=3)
    assert (await client.post(url, json=promote_body(version))).status_code == 409
    await clean_run(session, 1, minutes=1)
    assert (await client.post(url, json=promote_body(version))).status_code == 200
