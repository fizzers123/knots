"""The promotion gate and shadow runs after the security review (LR-2, LR-3, LR-15).

- LR-2: a shadow run's counts are not readable while it runs, and starting one needs a
  platform admin other than the author, contributors and deployer.
- LR-3: one flow per source and stage (sync, enable, promote); no promotion or enabling
  without a canary definition; the first-promotion waiver needs a source without PROD.
- LR-15: removing a scenario the PROD version has refuses the promotion; the promotion
  event records the scenario diff.
"""

import json
import uuid
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from knots.notebook import sha256
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.flows.canaries import canary_flow_ids, has_canary
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_contracts.common import Page
from vibesoar_contracts.content_tests import (
    ScenarioEnvironment,
    ScenarioRunStatus,
    ShadowRun,
    ShadowRunStatus,
)
from vibesoar_contracts.flows import FlowRunStatus, RunEnvironment
from vibesoar_db.models import Flow as FlowRow
from vibesoar_db.models import FlowRun as FlowRunRow
from vibesoar_db.models import FlowVersion as FlowVersionRow
from vibesoar_db.models import ScenarioRun as ScenarioRunRow
from vibesoar_db.models import ShadowRun as ShadowRunRow

from .conftest import NOW, ROOT, Caller, Repo, outbox_count, outbox_since
from .test_content_tests import SCENARIOS, second_in_test
from .test_flows import XDR, clean_run, flow, mark_tested, promote_body, shadow_reviewed, sync

OTHER = "a-defender-xdr"
"""The reviewer's second flow for the Defender XDR source (LR-3 PoC)."""


@pytest.fixture
def xdr(repo: Repo) -> str:
    repo.copy_flow(XDR)
    return repo.commit("Defender XDR flow with scenarios")


def canaries_for(app: FastAPI, repo: Repo, tmp_path: Path, *flow_ids: str) -> None:
    """Point the API at canary definitions for ``flow_ids`` only."""
    path = tmp_path / f"canaries-{uuid.uuid4().hex}.yaml"
    path.write_text(
        json.dumps({"canaries": [{"id": f"flow-{f}", "flowId": f} for f in flow_ids]}),
        encoding="utf-8",
    )
    app.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=repo.path, canary_definitions=path
    )


def test_the_shipped_canary_definitions_name_every_shipped_flow() -> None:
    shipped = {p.parent.name for p in (ROOT / "flows").glob("*/flow.ipynb")}
    assert shipped <= canary_flow_ids()
    assert not has_canary(OTHER)
    assert canary_flow_ids(Path("/nonexistent/definitions.yaml")) == frozenset()


async def test_shadow_counts_are_not_readable_while_the_run_runs(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    """The reviewer read ``CH93`` out of ``ShadowRun.new`` between batches. While a run
    runs (or after it failed) the API shows no counts; a completed one shows what the
    worker published."""
    candidate = await second_in_test(client, session, caller, repo)
    caller.use("admin3")
    started = await client.post(
        f"/flows/{XDR}/versions/2/shadow-runs", json={"commitSha": candidate, "batches": 4}
    )
    assert started.status_code == 202, started.text
    run_id = ShadowRun.model_validate(started.json()).id
    raw = {"batches": 1, "new": ord("C"), "changed": ord("C"), "same": 5}
    fields = [{"field": "severity", "count": ord("C")}]
    await session.execute(
        update(ShadowRunRow)
        .where(ShadowRunRow.id == uuid.UUID(run_id))
        .values(**raw, changed_fields=fields)
    )

    async def listed() -> ShadowRun:
        page = await client.get(f"/flows/{XDR}/versions/2/shadow-runs")
        [found] = Page[ShadowRun].model_validate(page.json()).items
        return found

    running = await listed()
    assert running.batches == 1
    assert (running.same, running.changed, running.new, running.missing) == (0, 0, 0, 0)
    assert running.changed_fields == []
    await session.execute(
        update(ShadowRunRow)
        .where(ShadowRunRow.id == uuid.UUID(run_id))
        .values(status=ShadowRunStatus.COMPLETED, ended_at=NOW, batches=4)
    )
    completed = await listed()
    assert (completed.new, completed.changed_fields[0].field) == (ord("C"), "severity")


async def test_the_author_or_the_deployer_cannot_start_a_shadow_run(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    candidate = await second_in_test(client, session, caller, repo)
    before = await outbox_count(session)
    author_and_deployer_of_version_2 = "admin1"
    caller.use(author_and_deployer_of_version_2)
    own = await client.post(f"/flows/{XDR}/versions/2/shadow-runs", json={"commitSha": candidate})
    assert (own.status_code, own.json()["details"]["reason"]) == (403, "own_commit")
    await session.execute(
        update(FlowVersionRow).where(FlowVersionRow.version == 2).values(deployed_by="admin3")
    )
    caller.use("admin3")
    deployer = await client.post(
        f"/flows/{XDR}/versions/2/shadow-runs", json={"commitSha": candidate}
    )
    assert (deployer.status_code, deployer.json()["details"]["reason"]) == (
        403,
        "own_deployment",
    )
    assert await outbox_since(session, before) == []
    caller.use("admin2")
    other = await client.post(f"/flows/{XDR}/versions/2/shadow-runs", json={"commitSha": candidate})
    assert other.status_code == 202, other.text


def second_flow(repo: Repo, source_id: str = XDR) -> None:
    """``flows/a-defender-xdr``: the Defender XDR flow under another flow id."""
    for name in ("flow.ipynb", "test_flow.py"):
        data = (ROOT / "flows" / XDR / name).read_bytes()
        if name == "flow.ipynb":
            document = json.loads(data)
            document["metadata"]["knots"]["sourceId"] = source_id
            data = json.dumps(document, indent=1).encode()
        repo.write(OTHER, name, data)


async def test_sync_refuses_a_second_flow_for_a_source(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, xdr: str
) -> None:
    await sync(client)
    second_flow(repo)
    repo.commit("A second flow for Defender XDR")
    before = await outbox_count(session)
    refused = await client.post("/flows/sync")
    assert refused.status_code == 409
    details = refused.json()["details"]
    assert (details["reason"], details["flowId"], details["otherFlowId"]) == (
        "source_flow_exists",
        OTHER,
        XDR,
    )
    found = await session.scalar(
        select(func.count()).select_from(FlowRow).where(FlowRow.id == OTHER)
    )
    assert found == 0
    assert await outbox_since(session, before) == []


async def legacy_second_flow(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """Defender XDR v1 in PROD and enabled; ``a-defender-xdr`` v1 in TEST for the same
    source, as a database from before the fix could hold it (registered under another
    source, then moved by hand)."""
    await second_in_test(client, session, caller, repo)
    second_flow(repo, source_id="defender-office")
    repo.commit("A flow for another source, at first")
    caller.use("admin1")
    await sync(client)
    await mark_tested(session, OTHER, 1)
    version = (await flow(client, OTHER)).versions[0]
    deployed = await client.post(
        f"/flows/{OTHER}/versions/1/deploy-test", json={"commitSha": version.commit_sha}
    )
    assert deployed.status_code == 200, deployed.text
    await session.execute(text("RESET ROLE"))
    await session.execute(update(FlowRow).where(FlowRow.id == OTHER).values(source_id=XDR))
    await session.execute(text("SET LOCAL ROLE app_rw"))
    commit = version.commit_sha
    for path in sorted((ROOT / "flows" / XDR / "scenarios").glob("*.yaml")):
        session.add(
            ScenarioRunRow(
                id=uuid.uuid4(),
                flow_id=OTHER,
                version=1,
                commit_sha=commit,
                scenario_id=path.stem,
                scenario_sha256=sha256(path.read_bytes()),
                environment=ScenarioEnvironment.TEST,
                status=ScenarioRunStatus.PASSED,
                started_at=NOW - timedelta(minutes=2),
                ended_at=NOW - timedelta(minutes=1),
                failures=[],
            )
        )
    session.add(
        FlowRunRow(
            id=uuid.uuid4(),
            flow_id=OTHER,
            version=1,
            environment=RunEnvironment.TEST,
            started_at=NOW - timedelta(minutes=2),
            ended_at=NOW - timedelta(minutes=1),
            status=FlowRunStatus.SUCCEEDED,
            input_count=10,
            output_count=10,
            rejected_count=0,
        )
    )
    await session.flush()


async def test_a_second_flow_never_takes_over_a_source_in_prod(
    app: FastAPI,
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    tmp_path: Path,
    xdr: str,
) -> None:
    """The reviewer's case: the newcomer's first promotion waived the shadow check and
    the intake then ran it for all Defender XDR traffic. Without a canary it is refused;
    with one, the source's PROD flow still refuses it (no waiver, no takeover)."""
    await legacy_second_flow(client, session, caller, repo)
    version = (await flow(client, OTHER)).versions[0]
    caller.use("admin2")
    url = f"/flows/{OTHER}/versions/1/promote-prod"
    no_canary = await client.post(url, json=promote_body(version))
    assert (no_canary.status_code, no_canary.json()["details"]["reason"]) == (409, "no_canary")
    canaries_for(app, repo, tmp_path, XDR, OTHER)
    taken = await client.post(url, json=promote_body(version))
    assert (taken.status_code, taken.json()["details"]["reason"]) == (
        409,
        "source_has_prod_flow",
    )
    assert taken.json()["details"]["otherFlowId"] == XDR
    assert (await flow(client, OTHER)).prod_version is None


async def _second_flow_in_prod(session: AsyncSession) -> None:
    """A version of the second flow in PROD, as a hand-written database could hold it."""
    await session.execute(text("RESET ROLE"))
    await session.execute(
        update(FlowVersionRow)
        .where(FlowVersionRow.flow_id == OTHER, FlowVersionRow.version == 1)
        .values(status="in_prod", environment="PROD", promoted_by="admin2", promoted_at=NOW)
    )
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def test_enabling_needs_a_canary_and_the_only_flow_of_its_source(
    app: FastAPI,
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    tmp_path: Path,
    xdr: str,
) -> None:
    """The source's own flow cannot be switched on either without its canary."""
    await legacy_second_flow(client, session, caller, repo)
    await _second_flow_in_prod(session)
    caller.use("admin2")
    url = f"/flows/{OTHER}/enable"
    no_canary = await client.post(url, json={"reason": "go live"})
    assert (no_canary.status_code, no_canary.json()["details"]["reason"]) == (409, "no_canary")
    canaries_for(app, repo, tmp_path, XDR, OTHER)
    taken = await client.post(url, json={"reason": "go live"})
    assert (taken.status_code, taken.json()["details"]["reason"]) == (409, "source_flow_enabled")
    assert (await flow(client, OTHER)).enabled is False
    canaries_for(app, repo, tmp_path, OTHER)
    assert (await client.post(f"/flows/{XDR}/disable", json={"reason": "x"})).status_code == 200
    again = await client.post(f"/flows/{XDR}/enable", json={"reason": "x"})
    assert (again.status_code, again.json()["details"]["reason"]) == (409, "no_canary")


async def test_removing_a_prod_scenario_refuses_the_promotion(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    """The author renames the PROD scenario ``credential-stealer`` away (two scenarios
    still, both passing): the gate alone would pass; the promotion is refused with
    ``scenario_removed`` and the ids."""
    await second_in_test(client, session, caller, repo)
    folder = repo.path / "flows" / XDR / "scenarios"
    raw = (folder / "credential-stealer.yaml").read_bytes()
    (folder / "credential-stealer.yaml").unlink()
    (folder / "weaker-stealer.yaml").write_bytes(raw)
    test_file = repo.path / "flows" / XDR / "test_flow.py"
    test_file.write_bytes(test_file.read_bytes() + b"\n")
    repo.commit("Rename a scenario")
    caller.use("admin1")
    await sync(client)
    await mark_tested(session, XDR, 3)
    third = (await flow(client)).versions[2]
    deployed = await client.post(
        f"/flows/{XDR}/versions/3/deploy-test", json={"commitSha": third.commit_sha}
    )
    assert deployed.status_code == 200, deployed.text
    await clean_run(session, 3, scenarios=False)
    for name, content in (("weaker-stealer", raw), ("medium-alert-stays-in-triage", None)):
        data = content if content is not None else (folder / f"{name}.yaml").read_bytes()
        session.add(
            ScenarioRunRow(
                id=uuid.uuid4(),
                flow_id=XDR,
                version=3,
                commit_sha=third.commit_sha,
                scenario_id=name,
                scenario_sha256=sha256(data),
                environment=ScenarioEnvironment.TEST,
                status=ScenarioRunStatus.PASSED,
                started_at=NOW - timedelta(minutes=2),
                ended_at=NOW - timedelta(minutes=1),
                failures=[],
            )
        )
    await session.flush()
    shadow = await shadow_reviewed(session, 3, 1)
    caller.use("admin3")
    url = f"/flows/{XDR}/versions/3/promote-prod"
    refused = await client.post(url, json=promote_body(third, shadow=(shadow,)))
    assert refused.status_code == 409, refused.text
    details = refused.json()["details"]
    assert (details["reason"], details["removedScenarioIds"]) == (
        "scenario_removed",
        ["credential-stealer"],
    )
    assert (await flow(client)).prod_version == 1


async def test_the_promotion_records_the_scenario_diff(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    await second_in_test(client, session, caller, repo)
    second = (await flow(client)).versions[1]
    shadow = await shadow_reviewed(session, 2, 1)
    caller.use("admin3")
    before = await outbox_count(session)
    promoted = await client.post(
        f"/flows/{XDR}/versions/2/promote-prod", json=promote_body(second, shadow=(shadow,))
    )
    assert promoted.status_code == 200, promoted.text
    [event] = await outbox_since(session, before)
    assert event.payload["scenarioDiff"] == {"added": [], "removed": [], "changed": []}
    assert len(SCENARIOS) >= 2
