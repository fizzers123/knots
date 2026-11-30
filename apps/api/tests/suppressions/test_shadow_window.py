"""FT-092: the ``detection`` shadow evaluation against a real deploy-test window.

ADR 0025 S1 and ADR 0017 C6: a ``detection`` version in TEST is decided against PROD on
every stored PROD signal. Here the window is not written by hand: a platform admin syncs a
``detection`` version from the content repository (the shipped documents plus one standing
rule) and deploys it to TEST over HTTP, which opens the ``running`` window. The worker's
shadow evaluation (``vibesoar_worker.suppressions.shadow.evaluate``, run by the sweep task
every minute) then counts the signals received since the deploy into that window, closes it
``completed`` when it holds its hours and decisions, and opens the next one. Counts only.
"""

import os
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config.activation import ensure_baseline
from vibesoar_api.config.settings import ConfigApiSettings, get_config_settings
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.config import ConfigVersionStatus, ShadowEvaluationStatus
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db import models as db
from vibesoar_worker.suppressions import shadow

from .conftest import NOW, Caller, as_system

ROOT = Path(__file__).resolve().parents[4]
EMAIL = "admin1@privatbank.example"
JUSTIFICATION = "Printer discovery as a standing rule, bank change CHG-50077 (FT-092 test)."
RULE = """  - id: printer-discovery
    reason: The print servers discover their printers every hour; kept for the record.
    sources: [fortianalyzer]
    kinds: [alert]
    severities: [low]
    titlePrefixes: [printer_discovery]
"""


def admin(user_id: str) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset({Role.PLATFORM_ADMIN, Role.EMPLOYEE}),
        group_ids=frozenset(),
        max_classification=Classification.CONFIDENTIAL,
    )


def git(repo: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(repo),
        "GIT_AUTHOR_NAME": "author",
        "GIT_AUTHOR_EMAIL": EMAIL,
        "GIT_COMMITTER_NAME": "author",
        "GIT_COMMITTER_EMAIL": EMAIL,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo), *args],  # noqa: S607 the git of PATH
        capture_output=True,
        env=env,
        check=True,
    )
    return done.stdout.decode().strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """``config/detection/`` of this release, plus the printer rule, in one commit."""
    path = tmp_path / "repo"
    shutil.copytree(ROOT / "config/detection", path / "config/detection")
    standing = path / "config/detection/standing.yaml"
    standing.write_text(standing.read_text() + RULE)
    git(path, "init", "-q", "-b", "main")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "detection v2: printer discovery as a standing rule")
    return path


@pytest.fixture
def wired(app: FastAPI, repo: Path) -> FastAPI:
    app.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(repository=repo)
    app.dependency_overrides[get_config_settings] = lambda: ConfigApiSettings(
        _env_file=None, baseline_on_start=False
    )
    return app


def signal(external_id: str, kind: str, severity: str, title: str, minutes: int) -> db.Signal:
    at = NOW + timedelta(minutes=minutes)
    return db.Signal(
        source_id="fortianalyzer",
        external_id=external_id,
        kind=kind,
        severity=severity,
        title=title,
        observed_at=at,
        received_at=at,
        entity_refs=["ip:198.51.100.110"],
        disposition="new",
        classification="internal",
    )


async def window(
    session: AsyncSession, status: ShadowEvaluationStatus
) -> list[db.ConfigShadowEvaluation]:
    await as_system(session)
    return list(
        await session.scalars(
            select(db.ConfigShadowEvaluation)
            .where(db.ConfigShadowEvaluation.status == status)
            .order_by(db.ConfigShadowEvaluation.started_at)
            .execution_options(populate_existing=True)
        )
    )


async def test_the_shadow_counts_into_the_window_the_deploy_to_test_opened(
    wired: FastAPI, client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Ten minutes after the deploy, the window counts the three signals older than two minutes,
    never the one received before it opened. Denied traffic is hidden by both versions and the
    port scan by neither: ``same``; the printer sweep only by the candidate: newly suppressed. A
    day later the window holds its hours and, with the late sweep, its decisions (a deployment's
    minimums, here 4): it closes ``completed`` and the next one opens. With nothing new since,
    nothing is counted twice."""
    await as_system(session)
    await ensure_baseline(session, NOW - timedelta(days=30))
    caller.principal = admin("admin1")
    synced = await client.post("/config/detection/sync")
    assert synced.status_code == 200, synced.text
    [registered] = synced.json()["registered"]
    assert registered["status"] == "validated", registered
    number = int(registered["version"])
    detail = (await client.get(f"/config/detection/versions/{number}")).json()
    deployed = await client.post(
        f"/config/detection/versions/{number}/deploy-test",
        json={
            "commitSha": detail["version"]["commitSha"],
            "note": "printer rule",
            "justification": JUSTIFICATION,
        },
    )
    assert deployed.status_code == 200, deployed.text
    assert deployed.json()["status"] == ConfigVersionStatus.IN_TEST.value
    [running] = await window(session, ShadowEvaluationStatus.RUNNING)
    assert running.started_at == NOW, "the deploy to TEST opened the window"
    assert (running.same, running.newly_allowed, running.newly_denied) == (0, 0, 0)

    await as_system(session)
    session.add_all(
        [
            signal("fa-before", "alert", "low", "printer_discovery PRT-ZH-01", -5),
            signal("fa-denied", "event", "low", "Denied traffic", 1),
            signal("fa-printer", "alert", "low", "printer_discovery PRT-ZH-01", 2),
            signal("fa-scan", "alert", "medium", "tcp_port_scan", 3),
            signal("fa-late", "alert", "low", "printer_discovery PRT-ZH-01", 9),
        ]
    )
    await session.flush()

    first = await shadow.evaluate(
        session, NOW + timedelta(minutes=10), min_hours=24, min_decisions=1000
    )
    assert (first.same, first.newly_visible, first.newly_suppressed) == (2, 0, 1)
    [running] = await window(session, ShadowEvaluationStatus.RUNNING)
    assert (running.same, running.newly_allowed, running.newly_denied) == (2, 0, 1)

    later = NOW + timedelta(hours=25)
    second = await shadow.evaluate(session, later, min_hours=24, min_decisions=4)
    assert (second.same, second.newly_visible, second.newly_suppressed) == (0, 0, 1)
    [completed] = await window(session, ShadowEvaluationStatus.COMPLETED)
    assert (completed.same, completed.newly_allowed, completed.newly_denied) == (2, 0, 2)
    assert completed.ended_at == later
    [running] = await window(session, ShadowEvaluationStatus.RUNNING)
    assert running.started_at == later
    again = await shadow.evaluate(
        session, later + timedelta(minutes=5), min_hours=24, min_decisions=4
    )
    assert again.decisions == 0
