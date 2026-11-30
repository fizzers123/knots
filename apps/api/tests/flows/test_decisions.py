"""SM-001: decision flows in the API: sync registers the decision point, one flow per
point (LR-3), the decision points view, and the gate's outcome rule (SIMPLE S3)."""

import httpx
from knots.scenario import FolderSource, load_scenarios
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.content_tests import ScenarioEnvironment, ScenarioRunStatus
from vibesoar_db.models import ScenarioRun

from .conftest import NOW, Caller, Repo

SAMPLE = "simple-sample-score"


def sample(repo: Repo, flow_id: str = SAMPLE) -> None:
    repo.copy_flow(SAMPLE)
    if flow_id != SAMPLE:
        source = repo.path / "flows" / SAMPLE
        target = repo.path / "flows" / flow_id
        source.rename(target)


async def test_sync_registers_a_decision_flow_with_its_point(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    sample(repo)
    repo.commit("KNOTS Simple sample score")
    assert (await client.post("/flows/sync")).status_code == 200
    flow = (await client.get(f"/flows/{SAMPLE}")).json()
    assert (flow["stage"], flow["decisionPoint"], flow["sourceId"]) == (
        "score",
        "sample_score",
        None,
    )
    assert [v["status"] for v in flow["versions"]] == ["draft"]


async def test_a_second_flow_for_one_decision_point_is_refused(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    sample(repo)
    repo.commit("KNOTS Simple sample score")
    assert (await client.post("/flows/sync")).status_code == 200
    sample(repo, "sample-score-copy")
    repo.commit("A second flow for the same decision")
    response = await client.post("/flows/sync")
    assert response.status_code == 409
    body = response.json()
    assert body["details"]["reason"] == "decision_flow_exists"
    assert body["details"]["decisionPoint"] == "sample_score"


async def test_the_decision_points_show_the_flow_and_the_fallback(
    client: httpx.AsyncClient, repo: Repo, caller: Caller
) -> None:
    """A registered flow has nothing in PROD yet."""
    sample(repo)
    repo.commit("KNOTS Simple sample score")
    assert (await client.post("/flows/sync")).status_code == 200
    response = await client.get("/flows/decision-points")
    assert response.status_code == 200
    points = {p["point"]: p for p in response.json()}
    assert len(points) == 9
    assert points["sample_score"]["flowId"] == SAMPLE
    assert points["sample_score"]["prod"] is None
    assert points["firewall_change_risk"]["fallback"] == "fail_closed"
    assert points["firewall_change_risk"]["flowId"] is None
    assert points["ueba_user_risk"]["simpleName"] == "KNOTS Simple UEBA"
    caller.use("aweber")
    assert (await client.get("/flows/decision-points")).status_code == 200
    caller.use("lmeier")
    assert (await client.get("/flows/decision-points")).status_code == 403


async def scenarios_check(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, commit: str
) -> dict[str, object]:
    """The gate's scenarios check after every scenario of the commit passed on TEST."""
    assert (await client.post("/flows/sync")).status_code == 200
    for loaded in load_scenarios(FolderSource(repo.path), "flows", flow_id=SAMPLE):
        session.add(
            ScenarioRun(
                flow_id=SAMPLE,
                version=1,
                commit_sha=commit,
                scenario_id=loaded.scenario.id,
                scenario_sha256=loaded.scenario.sha256,
                environment=ScenarioEnvironment.TEST,
                status=ScenarioRunStatus.PASSED,
                started_at=NOW,
                ended_at=NOW,
                failures=[],
            )
        )
    await session.flush()
    gate = (await client.get(f"/flows/{SAMPLE}/versions/1/promotion-gate")).json()
    [check] = [c for c in gate["checks"] if c["name"] == "scenarios"]
    assert isinstance(check, dict)
    return check


async def test_two_outcomes_open_the_scenarios_check(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    sample(repo)
    commit = repo.commit("KNOTS Simple sample score")
    check = await scenarios_check(client, session, repo, commit)
    assert (check["passed"], check.get("refusal")) == (True, None)


async def test_scenarios_that_expect_one_outcome_only_do_not(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    sample(repo)
    folder = repo.path / "flows" / SAMPLE / "scenarios"
    quiet = (folder / "quiet-user-scores-low.yaml").read_text()
    (folder / "privileged-user-abroad-is-reviewed.yaml").write_text(
        quiet.replace("id: quiet-user\n", "id: quiet-again\n")
    )
    commit = repo.commit("Two scenarios that expect the same")
    check = await scenarios_check(client, session, repo, commit)
    assert (check["passed"], check["refusal"]) == (False, "scenarios_missing")
    assert check["scenarioIdsFailed"] == []
