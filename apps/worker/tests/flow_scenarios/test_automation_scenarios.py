"""NB-060b: an automation rule's scenarios in the worker. Since NB-060 the demo reset
commits only ``capabilities/``, where they are
``capabilities/orchestration/automations/<rule>/scenarios/``; the legacy
``flows/automations/<rule>/`` is read only where ``capabilities/`` has no folder for the
rule. Fail closed: a broken file in ``capabilities/`` is an error, never the legacy
folder's valid scenario."""

import uuid
from datetime import UTC, datetime
from pathlib import Path

from knots.scenario import FolderSource, GitSource, ScenarioError, load_scenarios
from pydantic import SecretStr

from vibesoar_contracts.content_tests import ScenarioEnvironment, ScenarioRunStatus
from vibesoar_contracts.enums import RiskClass
from vibesoar_db import models as db
from vibesoar_worker.flows import scenarios
from vibesoar_worker.flows.runner import RepositorySettings
from vibesoar_worker.flows.scenarios import ScenarioSettings, automation_source

from .conftest import ROOT, Repo, Sessions, _server_url

RULE = "isolate-critical-edr"
SCENARIO = "critical-alert-isolates"
MOVED = f"capabilities/orchestration/automations/{RULE}"
LEGACY = f"flows/automations/{RULE}"
NOW = datetime(2026, 10, 31, 9, tzinfo=UTC)


def copy_rule(root: Path, folder: str) -> None:
    """The shipped scenarios of the rule (``capabilities/``) into ``folder`` below ``root``."""
    source = ROOT / MOVED
    for path in sorted(source.rglob("*")):
        if path.is_file():
            target = root / folder / path.relative_to(source)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())


def break_scenario(root: Path) -> None:
    (root / MOVED / "scenarios" / f"{SCENARIO}.yaml").write_bytes(b"name: [unclosed\n")


def sha_at(repo: Repo, commit: str) -> str:
    source = automation_source(GitSource(repo.repository(), commit), "flows", RULE)
    [loaded] = load_scenarios(source, "flows", automation_id=RULE)
    return loaded.scenario.sha256


async def add_rule(owner: Sessions) -> None:
    async with owner() as session, session.begin():
        session.add(
            db.AutomationRule(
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


async def running(owner: Sessions, commit: str, sha: str) -> uuid.UUID:
    row = db.ScenarioRun(
        id=uuid.uuid4(),
        automation_id=RULE,
        commit_sha=commit,
        scenario_id=SCENARIO,
        scenario_sha256=sha,
        environment=ScenarioEnvironment.TEST,
        status=ScenarioRunStatus.RUNNING,
        started_at=NOW,
        failures=[],
    )
    async with owner() as session, session.begin():
        session.add(row)
    return row.id


async def test_the_worker_runs_a_rules_scenarios_from_capabilities_and_fails_closed(
    owner: Sessions, repo: Repo
) -> None:
    """A repository with only ``capabilities/`` passes as the legacy folder did (empty on
    main: the child found no scenario file); the same scenario broken in ``capabilities/``
    next to a valid legacy copy is an error, never a pass."""
    await add_rule(owner)
    copy_rule(repo.path, MOVED)
    moved_only = repo.commit("capabilities/ only")
    assert not (repo.path / "flows").exists()
    sha = sha_at(repo, moved_only)
    copy_rule(repo.path, LEGACY)
    break_scenario(repo.path)
    broken = repo.commit("capabilities/ broken, the legacy copy valid")
    ids = [await running(owner, moved_only, sha), await running(owner, broken, sha)]

    results = await scenarios.execute_runs(
        owner,
        RepositorySettings(repository=repo.path),
        ids,
        settings=ScenarioSettings(server_url=SecretStr(_server_url()), timeout_seconds=240),
    )

    assert [(r.status, r.error_summary, r.failures) for r in results] == [
        (ScenarioRunStatus.PASSED, None, []),
        (ScenarioRunStatus.ERROR, "ScenarioInvalid", []),
    ]


def test_capabilities_wins_and_a_broken_folder_never_falls_back(tmp_path: Path) -> None:
    """The scenario keeps its ``ScenarioPath``; only the rule's own folder is readable
    through the moved source."""
    copy_rule(tmp_path, MOVED)
    copy_rule(tmp_path, LEGACY)
    legacy = tmp_path / LEGACY / "scenarios" / f"{SCENARIO}.yaml"
    legacy.write_bytes(legacy.read_bytes().replace(b"name: A critical", b"name: An old critical"))
    source = automation_source(FolderSource(tmp_path), "flows", RULE)
    [loaded] = load_scenarios(source, "flows", automation_id=RULE)
    assert loaded.scenario.name.startswith("A critical")
    assert loaded.scenario.path == f"{LEGACY}/scenarios/{SCENARIO}.yaml"

    break_scenario(tmp_path)
    source = automation_source(FolderSource(tmp_path), "flows", RULE)
    try:
        load_scenarios(source, "flows", automation_id=RULE)
    except ScenarioError:
        pass
    else:
        raise AssertionError("a broken capabilities/ scenario must not load")

    try:
        source.read("flows/defender-xdr/flow.ipynb")
    except ScenarioError:
        pass
    else:
        raise AssertionError("the moved source reads outside the rule's folder")
    assert source.list("flows/defender-xdr/scenarios") == []


def test_without_a_capabilities_folder_the_legacy_one_is_read(tmp_path: Path) -> None:
    copy_rule(tmp_path, LEGACY)
    plain = FolderSource(tmp_path)
    assert automation_source(plain, "flows", RULE) is plain
    [loaded] = load_scenarios(plain, "flows", automation_id=RULE)
    assert loaded.scenario.id == SCENARIO


def test_make_flows_scenarios_plans_the_rules_of_capabilities(tmp_path: Path) -> None:
    """``make flows-scenarios`` (the working tree): a rule only in ``capabilities/`` is
    planned with its scenarios; ``NoScenarios`` would be a failure."""
    copy_rule(tmp_path, MOVED)
    (tmp_path / "flows").mkdir()
    plans = scenarios._plans(tmp_path, [], "flows")
    assert [(p.label, [s.scenario.id for s in p.scenarios]) for p in plans] == [
        (f"automations/{RULE}", [SCENARIO])
    ]
