"""NB-040 (for every Gold notebook of wave J4): a Gold notebook's TEST pipeline. Its inputs'
Silver record notebooks run on a fresh TEST tenant's reads, then the Gold notebook on that
Silver, in a fresh sandboxed kernel (``notebooks.gold_pipeline``); the job records one
``flow_runs`` row (TEST, counts only) for a version in TEST, which the promotion gate's
``test_run`` reads. The shipped ``capabilities/`` and synthetic notebooks only."""

import json
import platform
import shutil
import sys
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest
from knots.sandbox import landlock_abi
from sqlalchemy import delete, select

from vibesoar_connector_sdk.content.capability import CapabilityFolder
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_db import models as db
from vibesoar_worker.connectors.scenarios import in_process_world
from vibesoar_worker.notebooks import jobs
from vibesoar_worker.notebooks.folder import NotebookUnderTest, notebook_of, read_directory
from vibesoar_worker.notebooks.gold_pipeline import (
    NO_SILVER_INPUT,
    home_of,
    input_sources,
    run_gold_pipeline,
)

from .conftest import AUTHOR, Repo, Sessions
from .test_jobs import add_users, context

ROOT: Final = Path(__file__).resolve().parents[4]
SHIPPED: Final = ROOT / "capabilities"
NOW: Final = datetime(2026, 11, 8, 12, tzinfo=UTC)
FLOW_ID: Final = "detection--gold"


def _sandbox() -> bool:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _sandbox(), reason="Gold and Silver notebooks run sandboxed: Linux x86-64, Landlock ABI 6"
)


def capabilities(tmp_path: Path, gold: bytes | None = None) -> Path:
    """The shipped Detection folder (and Identity's, for a cross-folder input); ``gold``
    replaces Detection's ``gold.ipynb``."""
    root = tmp_path / "capabilities"
    ignore = shutil.ignore_patterns("__pycache__", ".pytest_cache")
    for name in ("detection", "identity"):
        shutil.copytree(SHIPPED / name, root / name, ignore=ignore)
    if gold is not None:
        (root / "detection" / "gold/gold.ipynb").parent.mkdir(parents=True, exist_ok=True)
        (root / "detection" / "gold/gold.ipynb").write_bytes(gold)
    return root


def folders_of(root: Path) -> Callable[[Capability], Awaitable[CapabilityFolder]]:
    """The working tree's folders, as ``make notebooks-test`` reads them."""

    async def folders(capability: Capability) -> CapabilityFolder:
        return read_directory(root / capability.value)

    return folders


def gold_of(root: Path) -> NotebookUnderTest:
    return notebook_of(read_directory(root / "detection"), "gold")


def with_code(code: str, inputs: list[dict[str, str]] | None = None) -> bytes:
    """The shipped ``gold.ipynb`` with ``code`` as its only code cell (``inputs``: its
    declared inputs instead of the shipped ones)."""
    document = json.loads((SHIPPED / "detection" / "gold/gold.ipynb").read_bytes())
    document["cells"] = [
        {
            "cell_type": "code",
            "metadata": {},
            "source": code,
            "outputs": [],
            "execution_count": None,
        }
    ]
    if inputs is not None:
        document["metadata"]["knots"]["inputs"] = inputs
    return json.dumps(document, indent=1).encode()


async def test_the_shipped_gold_runs_on_its_inputs_test_tenant_silver(tmp_path: Path) -> None:
    """``taxii-cti`` is an input since AN-032. Identity's Entra ID Silver is read from its
    own home folder (NB2)."""
    root = capabilities(tmp_path)
    notebook = gold_of(root)
    assert set(input_sources(notebook)) == {
        "defender-endpoint",
        "entra-id",
        "taxii-cti",
        "threat-intel",
    }
    result = await run_gold_pipeline(notebook, folders_of(root), in_process_world)
    assert result.passed, result.summary
    assert result.sources == ("defender-endpoint", "entra-id", "taxii-cti", "threat-intel")
    assert result.inputs > 0
    assert result.records > 0
    assert "laptop" not in (result.summary or "").lower(), "counts only, never a value"


async def test_a_refused_gold_record_fails_the_pipeline(tmp_path: Path) -> None:
    code = """import knots

for record in knots.read("silver.endpoint_alerts", source="defender-endpoint"):
    knots.emit("gold.detection.alerts", {"provider": "defender-endpoint"})
"""
    root = capabilities(tmp_path, with_code(code))
    result = await run_gold_pipeline(gold_of(root), folders_of(root), in_process_world)
    assert not result.passed
    assert result.status is FlowRunStatus.FAILED
    assert set(result.refused) == {"gold.detection.alerts:record_invalid"}


async def test_a_failing_tick_fails_the_pipeline_by_type_only(tmp_path: Path) -> None:
    code = (
        'import knots\n\nknots.read("silver.events", source="defender-endpoint")\n'
        'raise ValueError("x")\n'
    )
    root = capabilities(tmp_path, with_code(code))
    result = await run_gold_pipeline(gold_of(root), folders_of(root), in_process_world)
    assert result.status is FlowRunStatus.FAILED
    assert (result.summary or "").startswith("RunFailed: ValueError")


async def test_inputs_without_a_record_notebook_give_no_silver_input(tmp_path: Path) -> None:
    code = 'import knots\n\nknots.read("silver.signals", source="sentinel")\n'
    inputs = [{"dataset": "silver.signals", "source": "sentinel"}]
    root = capabilities(tmp_path, with_code(code, inputs))
    result = await run_gold_pipeline(gold_of(root), folders_of(root), in_process_world)
    assert result.status is FlowRunStatus.FAILED
    assert (result.summary or "").startswith(NO_SILVER_INPUT)


def test_a_source_s_silver_is_read_from_its_home_folder() -> None:
    assert home_of("defender-endpoint") is Capability.DETECTION
    assert home_of("entra-id") is Capability.IDENTITY
    assert home_of("nowhere") is None


async def test_the_job_records_the_test_run_of_a_gold_version_in_test(
    owner: Sessions, sessions: Sessions, repo: Repo, tmp_path: Path
) -> None:
    root = capabilities(tmp_path)
    notebook = gold_of(root)
    target = repo.path / "capabilities"
    shutil.copytree(root, target)
    repo.git("add", "-A")
    repo.git("commit", "-q", "-m", "capabilities: detection gold")
    commit = repo.git("rev-parse", "HEAD")
    await add_users(owner)
    async with owner() as session, session.begin():
        for model in (db.FlowRun, db.FlowVersion, db.Flow):
            await session.execute(delete(model))
        session.add(
            db.Flow(
                id=FLOW_ID,
                name="gold",
                stage=FlowStage.CORRELATE,
                repository_path="capabilities/detection/gold/gold.ipynb",
                enabled=False,
                capability_id=Capability.DETECTION,
                notebook_kind=NotebookKind.GOLD,
                notebook_stem="gold",
            )
        )
        await session.flush()
        session.add(
            db.FlowVersion(
                flow_id=FLOW_ID,
                version=1,
                commit_sha=commit,
                branch="main",
                notebook_sha256=notebook.sha256,
                test_sha256=notebook.test_sha256 or "",
                author_id=AUTHOR,
                committed_at=NOW,
                status=FlowVersionStatus.DRAFT,
                created_at=NOW,
            )
        )
    ctx = context(sessions, repo)
    assert await jobs.run_flow_test_pipeline(ctx, "detection/gold", 1) is None, "not in TEST"
    async with owner() as session, session.begin():
        row = await session.get(db.FlowVersion, (FLOW_ID, 1))
        assert row is not None
        row.status = FlowVersionStatus.TESTED
        await session.flush()
        row.status, row.environment = FlowVersionStatus.IN_TEST, FlowEnvironment.TEST
        row.deployed_by, row.deployed_at = "admin2", NOW
    status = await jobs.run_flow_test_pipeline(ctx, "detection/gold", 1)
    assert status is FlowRunStatus.SUCCEEDED
    async with owner() as session:
        runs = list(await session.scalars(select(db.FlowRun).where(db.FlowRun.flow_id == FLOW_ID)))
    assert [(r.environment, r.status) for r in runs] == [
        (RunEnvironment.TEST, FlowRunStatus.SUCCEEDED)
    ]
    assert runs[0].input_count > 0
    assert runs[0].output_count > 0
    assert runs[0].error_summary is None
