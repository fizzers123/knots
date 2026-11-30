"""Scenario tests of automation rules over HTTP (LV-012): read from the repository head,
started by a SOC lead, one audit record, the worker queued.

NB-060b: the demo reset commits only ``capabilities/``, where a rule's scenarios are
``capabilities/orchestration/automations/<rule>/scenarios/``; ``flows/automations/`` is read
only where ``capabilities/`` has no folder for the rule, and a broken file there never
falls back to ``flows/`` (fail closed)."""

import hashlib
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.common import Page
from vibesoar_contracts.content_tests import FlowScenario, ScenarioRun, ScenarioRunStatus
from vibesoar_contracts.enums import RiskClass
from vibesoar_db.models import AutomationRule as RuleRow

from .conftest import NOW, ROOT, Caller, Repo, assert_one_record_each, outbox_count, outbox_since

RULE = "isolate-critical-edr"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


MOVED = f"capabilities/orchestration/automations/{RULE}"
LEGACY = f"flows/automations/{RULE}"
SCENARIO = "critical-alert-isolates"


def copy_rule(repo: Repo, folder: str) -> None:
    """The shipped scenarios of the rule (``capabilities/``) into ``folder`` of ``repo``."""
    source = ROOT / MOVED
    for path in sorted(source.rglob("*")):
        if path.is_file():
            target = repo.path / folder / path.relative_to(source)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())


async def add_rule(session: AsyncSession) -> None:
    session.add(
        RuleRow(
            id=RULE,
            name="Isolate on critical EDR alerts",
            trigger={"kind": "signal_received", "signalKind": "alert"},
            conditions=[],
            playbook_id="credential-stealer-response",
            enabled=False,
            requires_approval=True,
            max_risk_class=RiskClass.HIGH,
            created_at=NOW,
            updated_at=NOW,
        )
    )
    await session.flush()


@pytest.fixture
async def head(session: AsyncSession, repo: Repo) -> str:
    await add_rule(session)
    folder = ROOT / "flows" / "automations" / RULE
    for path in sorted(folder.rglob("*")):
        if path.is_file():
            target = repo.path / "flows" / "automations" / RULE / path.relative_to(folder)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
    return repo.commit("Scenarios of the isolation rule")


async def test_a_soc_lead_runs_a_rules_scenarios_from_the_repository_head(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, head: str
) -> None:
    caller.use("pfrei")
    listed = await client.get(f"/automations/{RULE}/scenarios")
    assert listed.status_code == 200, listed.text
    [scenario] = [FlowScenario.model_validate(s) for s in listed.json()]
    assert (scenario.automation_id, scenario.flow_id) == (RULE, None)
    assert scenario.path == f"flows/automations/{RULE}/scenarios/{scenario.id}.yaml"

    stale = await client.post(f"/automations/{RULE}/scenario-runs", json={"commitSha": "b" * 40})
    assert stale.json()["details"]["reason"] == "stale_commit"
    before = await outbox_count(session)
    started = await client.post(f"/automations/{RULE}/scenario-runs", json={"commitSha": head})
    assert started.status_code == 202, started.text
    [run] = [ScenarioRun.model_validate(r) for r in started.json()]
    assert (run.automation_id, run.version, run.commit_sha, run.status) == (
        RULE,
        None,
        head,
        ScenarioRunStatus.RUNNING,
    )
    queued = await session.scalar(
        text("SELECT count(*) FROM procrastinate_jobs WHERE task_name = :task"),
        {"task": "vibesoar.flows.run_scenarios"},
    )
    assert queued == 1
    events = await outbox_since(session, before)
    assert [(e.event_type, e.aggregate_type) for e in events] == [
        ("flow.scenario_runs_started", "automation_rule")
    ]
    await assert_one_record_each(session, events)
    page = await client.get(f"/automations/{RULE}/scenario-runs")
    assert [r.id for r in Page[ScenarioRun].model_validate(page.json()).items] == [run.id]

    for name in ("admin1", "lmeier"):
        caller.use(name)
        denied = await client.post(f"/automations/{RULE}/scenario-runs", json={"commitSha": head})
        assert denied.status_code == 403, name
    caller.use("admin1")
    assert (await client.get(f"/automations/{RULE}/scenarios")).status_code == 200
    assert (await client.get("/automations/no-such-rule/scenarios")).status_code == 404


async def scenario_rows(session: AsyncSession) -> int:
    found = await session.scalar(
        text("SELECT count(*) FROM scenario_runs WHERE automation_id = :rule"), {"rule": RULE}
    )
    return int(found or 0)


async def test_a_repository_with_only_capabilities_lists_and_runs_the_rules_scenarios(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """The demo reset since NB-060: only ``capabilities/`` is committed (empty on main).
    The contract's ScenarioPath names ``flows/``: the path keeps the legacy form, the hash
    is the moved file's."""
    await add_rule(session)
    copy_rule(repo, MOVED)
    head = repo.commit("capabilities/ only")
    assert not (repo.path / "flows").exists()
    caller.use("pfrei")

    listed = await client.get(f"/automations/{RULE}/scenarios")
    assert listed.status_code == 200, listed.text
    [scenario] = [FlowScenario.model_validate(s) for s in listed.json()]
    assert (scenario.id, scenario.automation_id, scenario.flow_id) == (SCENARIO, RULE, None)
    assert scenario.path == f"{LEGACY}/scenarios/{SCENARIO}.yaml"
    assert scenario.sha256 == sha256(repo.path / MOVED / "scenarios" / f"{SCENARIO}.yaml")

    started = await client.post(f"/automations/{RULE}/scenario-runs", json={"commitSha": head})
    assert started.status_code == 202, started.text
    [run] = [ScenarioRun.model_validate(r) for r in started.json()]
    assert (run.automation_id, run.scenario_id, run.scenario_sha256, run.commit_sha) == (
        RULE,
        SCENARIO,
        scenario.sha256,
        head,
    )


async def test_capabilities_wins_over_the_legacy_folder(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    await add_rule(session)
    copy_rule(repo, MOVED)
    copy_rule(repo, LEGACY)
    legacy = repo.path / LEGACY / "scenarios" / f"{SCENARIO}.yaml"
    legacy.write_bytes(legacy.read_bytes().replace(b"name: A critical", b"name: An old critical"))
    (legacy.parent / "legacy-only.yaml").write_bytes(legacy.read_bytes())
    repo.commit("both folders")
    caller.use("pfrei")
    listed = await client.get(f"/automations/{RULE}/scenarios")
    assert listed.status_code == 200, listed.text
    moved = repo.path / MOVED / "scenarios" / f"{SCENARIO}.yaml"
    assert [(s["id"], s["sha256"]) for s in listed.json()] == [(SCENARIO, sha256(moved))]


@pytest.mark.parametrize("broken", ["invalid_yaml", "missing_payload", "payloads_only"])
async def test_a_rule_whose_capabilities_scenarios_cannot_be_read_never_counts_as_tested(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, broken: str
) -> None:
    """Fail closed: a broken or empty ``capabilities/`` folder of the rule is refused (409),
    never answered with the legacy folder's valid scenarios, and no run is started."""
    await add_rule(session)
    copy_rule(repo, LEGACY)
    copy_rule(repo, MOVED)
    scenarios = repo.path / MOVED / "scenarios"
    if broken == "invalid_yaml":
        (scenarios / f"{SCENARIO}.yaml").write_bytes(b"name: [unclosed\n")
    elif broken == "missing_payload":
        for payload in (scenarios / "payloads").iterdir():
            payload.unlink()
        (scenarios / "payloads" / "other.json").write_bytes(b"{}")
    else:
        (scenarios / f"{SCENARIO}.yaml").unlink()
    head = repo.commit(f"broken capabilities/ scenarios: {broken}")
    assert (repo.path / LEGACY / "scenarios" / f"{SCENARIO}.yaml").is_file()
    caller.use("pfrei")

    listed = await client.get(f"/automations/{RULE}/scenarios")
    started = await client.post(f"/automations/{RULE}/scenario-runs", json={"commitSha": head})

    expected = "no_scenarios" if broken == "payloads_only" else "scenario_invalid"
    if broken == "payloads_only":
        assert (listed.status_code, listed.json()) == (200, [])
    else:
        assert listed.status_code == 409, listed.text
        assert listed.json()["details"]["reason"] == "scenario_invalid"
    assert started.status_code == 409, started.text
    assert started.json()["details"]["reason"] == expected
    assert await scenario_rows(session) == 0


async def test_an_unreadable_repository_lists_nothing_as_tested(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """No commit at all (a repository that cannot be read): 409, never an empty list."""
    await add_rule(session)
    caller.use("pfrei")
    listed = await client.get(f"/automations/{RULE}/scenarios")
    assert listed.status_code == 409, listed.text
    assert listed.json()["details"]["reason"] == "repository_unavailable"
