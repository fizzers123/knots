"""Scenario runs in the worker (LV-012): a child process per scenario, a scratch database
each, the version's own commit; nothing reaches a PROD table but the ``scenario_runs`` row.

The acceptance criterion: breaking the defender-xdr flow (dropping the IP evidence) fails
its scenario by name (``xdr-alert: mismatch [entityRefs]``), so the gate refuses it."""

import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from knots.scenario import FolderSource, load_scenarios
from pydantic import SecretStr
from sqlalchemy import select, text

from vibesoar_contracts.content_tests import (
    ScenarioEnvironment,
    ScenarioRunStatus,
)
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy import ContentTestFacts, ScenarioFacts, ScenarioRunFacts
from vibesoar_policy.content_tests import scenario_check
from vibesoar_worker.flows import confine, scenarios
from vibesoar_worker.flows.runner import RepositorySettings
from vibesoar_worker.flows.scenarios import ScenarioSettings, Subject, WorkingTreeRepository
from vibesoar_worker.signals import normalisers

from .conftest import ROOT, Repo, Sessions, _server_url, register

XDR = "defender-xdr"
STEALER = "credential-stealer"
NOW = datetime(2026, 10, 31, 9, tzinfo=UTC)
PROD_TABLES = (
    "signals",
    "tickets",
    "context_sections",
    "entities",
    "outbox",
    "flow_runs",
    "automation_runs",
    "signal_flow_origins",
    "ticket_services",
)


def without_ip_evidence(raw: bytes) -> bytes:
    """The defender-xdr flow with the IP evidence dropped (the broken change)."""
    data = json.loads(raw)
    for cell in data["cells"]:
        source = "".join(cell["source"])
        if "elif evidence.odata_type == IP:" in source:
            source = source.replace(
                "        elif evidence.odata_type == IP:\n"
                "            found.append(ip_ref(evidence.ip_address))\n",
                "",
            )
            cell["source"] = source
    return json.dumps(data, indent=1).encode()


def settings() -> ScenarioSettings:
    return ScenarioSettings(server_url=SecretStr(_server_url()), timeout_seconds=240)


async def counts(owner: Sessions) -> dict[str, int]:
    """The rows of every PROD table; the system scope makes forced RLS count every row."""
    found: dict[str, int] = {}
    async with owner() as session, session.begin():
        await apply_system_scope(session)
        for table in PROD_TABLES:
            statement = text(f"SELECT count(*) FROM {table}")  # noqa: S608 - fixed names
            found[table] = int(await session.scalar(statement) or 0)
    return found


async def running(
    owner: Sessions, version: int, commit: str, scenario_id: str, sha: str
) -> uuid.UUID:
    row = db.ScenarioRun(
        id=uuid.uuid4(),
        flow_id=XDR,
        version=version,
        commit_sha=commit,
        scenario_id=scenario_id,
        scenario_sha256=sha,
        environment=ScenarioEnvironment.TEST,
        status=ScenarioRunStatus.RUNNING,
        started_at=NOW,
        failures=[],
    )
    async with owner() as session, session.begin():
        session.add(row)
    return row.id


async def test_a_broken_defender_xdr_flow_fails_its_scenario_by_name(
    owner: Sessions, repo: Repo
) -> None:
    """The counts see the rows there are, and nothing of the runs reaches a PROD table. The
    gate's scenarios check on these rows refuses the broken commit by name."""
    repo.copy_flow(XDR)
    good = repo.commit("Defender XDR flow with scenarios")
    flow = repo.path / "flows" / XDR / "flow.ipynb"
    flow.write_bytes(without_ip_evidence(flow.read_bytes()))
    broken = repo.commit("Drop the IP evidence")
    await register(owner, repo, XDR, good, source_id=XDR, status=FlowVersionStatus.IN_PROD)
    await register(
        owner, repo, XDR, broken, source_id=XDR, status=FlowVersionStatus.IN_TEST, version=2
    )
    [loaded] = [
        s
        for s in load_scenarios(FolderSource(ROOT), "flows", flow_id=XDR)
        if s.scenario.id == STEALER
    ]
    sha = loaded.scenario.sha256
    ids = [
        await running(owner, 1, good, STEALER, sha),
        await running(owner, 2, broken, STEALER, sha),
        await running(owner, 2, broken, STEALER, "0" * 64),
    ]
    before = await counts(owner)
    assert before["flow_runs"] >= 1

    results = await scenarios.execute_runs(
        owner, RepositorySettings(repository=repo.path), ids, settings=settings()
    )

    assert [r.status for r in results] == [
        ScenarioRunStatus.PASSED,
        ScenarioRunStatus.FAILED,
        ScenarioRunStatus.ERROR,
    ]
    assert await counts(owner) == before
    async with owner() as session, session.begin():
        rows = {r.id: r for r in await session.scalars(select(db.ScenarioRun))}
    good_run, broken_run, tampered = (rows[i] for i in ids)
    assert (good_run.status, good_run.failures, good_run.ended_at is not None) == (
        ScenarioRunStatus.PASSED,
        [],
        True,
    )
    assert broken_run.failures == [
        {"expectationId": "xdr-alert", "reason": "mismatch", "fields": ["entityRefs"]}
    ]
    assert "203.0.113" not in json.dumps(broken_run.failures)
    assert tampered.error_summary == "HashMismatch: scenario"
    facts = ContentTestFacts(
        version=2,
        scenarios=(ScenarioFacts(STEALER, sha),),
        scenario_runs=(
            ScenarioRunFacts(
                STEALER, sha, broken, ScenarioEnvironment.TEST, broken_run.status, NOW
            ),
        ),
    )
    check = scenario_check(facts, broken)
    assert (check.refusal and check.refusal.value, check.scenario_ids_failed) == (
        "scenarios_failed",
        (STEALER,),
    )


async def test_lost_runs_end_as_errors(owner: Sessions, repo: Repo) -> None:
    repo.copy_flow(XDR)
    commit = repo.commit("flow")
    await register(owner, repo, XDR, commit, source_id=XDR, status=FlowVersionStatus.IN_TEST)
    old = await running(owner, 1, commit, STEALER, "1" * 64)
    lost = await scenarios.expire_lost_runs(
        owner, NOW + timedelta(days=30), ScenarioSettings(timeout_seconds=1)
    )
    assert lost == 1
    async with owner() as session, session.begin():
        row = await session.get(db.ScenarioRun, old)
        assert row is not None
        assert (row.status, row.error_summary) == (ScenarioRunStatus.ERROR, "Lost")


def test_the_child_never_sees_the_prod_database_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", "postgresql://prod")
    monkeypatch.setenv("VIBESOAR_SECRETS_FILE", "/secret")
    monkeypatch.setenv("VIBESOAR_FLOWS_MEMORY_MB", "512")
    env = scenarios.child_environment()
    assert "VIBESOAR_DATABASE_URL" not in env
    assert "VIBESOAR_SECRETS_FILE" not in env
    assert env["VIBESOAR_FLOWS_MEMORY_MB"] == "512"
    assert set(env) <= {*scenarios.CHILD_ENV, *(k for k in os.environ if k.startswith("VIBESOAR_"))}


def test_the_child_reads_the_shipped_connector_definitions_in_http_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """LY-040: in the image the mock world's client of a scenario child compiles the
    shipped baseline definitions (``VIBESOAR_CONNECTOR_BASELINE_DIR``, ``/app/connectors``);
    without it every flow scenario on the stack ended ``RunnerCrashed:
    BaselineUnavailableError``. The child gets the directory and may read it, nothing more."""
    baseline = tmp_path / "connectors"
    baseline.mkdir()
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "http")
    monkeypatch.setenv("VIBESOAR_CONNECTOR_BASELINE_DIR", str(baseline))
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", "postgresql://prod")
    env = scenarios.child_environment()
    assert env["VIBESOAR_CONNECTOR_BASELINE_DIR"] == str(baseline)
    assert "VIBESOAR_DATABASE_URL" not in env
    policy = confine.child_policy(
        database_url="postgresql://scratch@127.0.0.1:5432/x",
        repository=tmp_path / "repo",
        private=tmp_path / "private",
        env=env,
    )
    assert str(baseline) in policy.read
    assert str(baseline) not in policy.write
    offline = confine.child_policy(
        database_url="postgresql://scratch@127.0.0.1:5432/x",
        repository=tmp_path / "repo",
        private=tmp_path / "private",
        env={**env, "VIBESOAR_DEMO_CONNECTORS": "mock"},
    )
    assert str(baseline) not in offline.read


async def test_an_automation_scenario_fires_only_as_a_dry_run() -> None:
    """In process (this test process has no PROD intake): the isolation rule starts its
    playbook in the preview only; the registered normalisers come back afterwards."""
    before = {s: normalisers.normaliser_for(s) for s in normalisers.sources()}
    loaded = load_scenarios(FolderSource(ROOT), "flows", automation_id="isolate-critical-edr")
    async with scenarios.scratch_database(_server_url(), settings()) as url:
        result = await scenarios.run_scenario(
            Subject(automation_id="isolate-critical-edr"),
            loaded[0],
            database_url=url,
            world=scenarios.InProcessWorld(),
            repository=WorkingTreeRepository(ROOT),
        )
    assert (result.status, result.failures) == (ScenarioRunStatus.PASSED, [])
    assert {s: normalisers.normaliser_for(s) for s in normalisers.sources()} == before


async def test_an_unknown_product_is_an_error() -> None:
    [loaded] = [
        s
        for s in load_scenarios(FolderSource(ROOT), "flows", flow_id=XDR)
        if s.scenario.id == STEALER
    ]
    ref, name = scenarios.version_ref(WorkingTreeRepository(ROOT), XDR, scenarios.WORKING_TREE)
    wrong = loaded.scenario.model_copy(
        update={"inputs": [loaded.scenario.inputs[0].model_copy(update={"product": "nac-unknown"})]}
    )
    async with scenarios.scratch_database(_server_url(), settings()) as url:
        result = await scenarios.run_scenario(
            Subject(ref=ref, name=name),
            type(loaded)(wrong, loaded.payloads),
            database_url=url,
            world=scenarios.InProcessWorld(),
            repository=WorkingTreeRepository(ROOT),
        )
    assert (result.status, result.error_summary) == (ScenarioRunStatus.ERROR, "UnknownProduct")
