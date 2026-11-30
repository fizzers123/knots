"""Shadow runs (LV-012): PROD batches also go to the candidate, record by record compared,
counts and field names kept, the candidate's output dropped, PROD never held up."""

import json
import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from vibesoar_contracts.content_tests import ShadowRunStatus
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.flows import shadow
from vibesoar_worker.flows.normaliser import directory_parameters
from vibesoar_worker.flows.pipeline import synthetic_batch
from vibesoar_worker.flows.records import RunSink
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.shadow import Snapshot, coarse, compare, merged_fields
from vibesoar_worker.flows.store import VersionRef

from .conftest import Repo, Sessions, register

XDR = "defender-xdr"
NOW = datetime(2026, 10, 31, 9, tzinfo=UTC)


def test_compare_counts_records_and_names_changed_fields_only() -> None:
    prod = Snapshot(
        records={
            "item:a": {"severity": "high", "title": "x"},
            "item:b": {"severity": "low", "title": "y"},
            "item:c": {"severity": "low", "title": "z"},
            "entity:device:x:": {"id": "device:x"},
        },
        outcomes={"item:d": ("ignored", ""), "item:e": ("rejected", "schema")},
    )
    candidate = Snapshot(
        records={
            "item:a": {"severity": "critical", "title": "x"},
            "item:b": {"severity": "low", "title": "y"},
            "item:f": {"severity": "low", "title": "new"},
            "entity:device:x:": {"id": "device:x"},
        },
        outcomes={"item:d": ("ignored", ""), "item:e": ("rejected", "bad_time")},
    )
    diff = compare(prod, candidate)
    assert (diff.same, diff.changed, diff.new, diff.missing) == (3, 2, 1, 1)
    assert dict(diff.fields) == {"severity": 1, "reason": 1}
    assert "critical" not in json.dumps(merged_fields([], diff))
    merged = merged_fields([{"field": "severity", "count": 4}], diff)
    assert merged == [{"field": "severity", "count": 5}, {"field": "reason", "count": 1}]
    odd = compare(Snapshot({"k": {"Odd Key": 1}}, {}), Snapshot({"k": {"Odd Key": 2}}, {}))
    assert dict(odd.fields) == {"other": 1}


def severity_bumped(raw: bytes) -> bytes:
    """A changed severity mapping: medium alerts become high."""
    data = json.loads(raw)
    for cell in data["cells"]:
        source = "".join(cell["source"])
        if '"severity": payload.severity,' in source:
            cell["source"] = source.replace(
                '"severity": payload.severity,',
                '"severity": "high" if payload.severity == "medium" else payload.severity,',
            )
    return json.dumps(data, indent=1).encode()


def raising(raw: bytes) -> bytes:
    data = json.loads(raw)
    data["cells"][-1]["source"] = "raise ValueError('broken candidate')\n"
    return json.dumps(data, indent=1).encode()


async def start(owner: Sessions, candidate: VersionRef, *, batches: int = 3) -> uuid.UUID:
    row = db.ShadowRun(
        id=uuid.uuid4(),
        flow_id=XDR,
        candidate_version=candidate.version,
        candidate_commit_sha=candidate.commit_sha,
        prod_version=1,
        status=ShadowRunStatus.RUNNING,
        started_at=NOW,
        batches_planned=batches,
        batches=0,
        same=0,
        changed=0,
        new=0,
        missing=0,
        changed_fields=[],
    )
    async with owner() as session, session.begin():
        session.add(row)
    return row.id


async def shadow_row(owner: Sessions, run_id: uuid.UUID) -> db.ShadowRun:
    async with owner() as session, session.begin():
        row = await session.get(db.ShadowRun, run_id)
        assert row is not None
        return row


async def prod_batches(runner: FlowRunner, prod: VersionRef, count: int) -> None:
    """PROD has its answer while the candidate still waits: a shadow never holds PROD up."""
    batch = synthetic_batch(prod)
    assert len(batch) > 10
    for _ in range(count):
        outcome = await runner.run(
            prod, RunEnvironment.PROD, batch, parameters=directory_parameters()
        )
        assert outcome.record.status is FlowRunStatus.SUCCEEDED
        assert shadow.TAP.pending >= 1
        await shadow.TAP.drain()


async def candidate_runs(owner: Sessions, version: int) -> int:
    async with owner() as session, session.begin():
        await apply_system_scope(session)
        found = await session.scalar(
            select(func.count()).select_from(db.FlowRun).where(db.FlowRun.version == version)
        )
        return int(found or 0)


async def signal_count(owner: Sessions) -> int:
    async with owner() as session, session.begin():
        await apply_system_scope(session)
        return int(await session.scalar(select(func.count()).select_from(db.Signal)) or 0)


async def test_an_unchanged_flow_is_100_percent_same_and_a_severity_change_is_named(
    owner: Sessions, repo: Repo, runner: FlowRunner
) -> None:
    """100 % same is published as its order of magnitude (LR-2). Then the changed mapping,
    in TEST instead: ``changed: severity`` and nothing else, in every changed record
    (coarse counts, LR-2). The candidates write nothing: no run of theirs, no signal."""
    shadow.TAP.refreshed_at = None
    repo.copy_flow(XDR)
    first = repo.commit("Defender XDR flow")
    test_file = repo.path / "flows" / XDR / "test_flow.py"
    test_file.write_bytes(test_file.read_bytes() + b"\n# unchanged notebook\n")
    same_notebook = repo.commit("Only the test changed")
    notebook = repo.path / "flows" / XDR / "flow.ipynb"
    notebook.write_bytes(severity_bumped(notebook.read_bytes()))
    bumped = repo.commit("Medium alerts as high")
    prod = await register(owner, repo, XDR, first, source_id=XDR, status=FlowVersionStatus.IN_PROD)
    unchanged = await register(
        owner, repo, XDR, same_notebook, source_id=XDR, status=FlowVersionStatus.IN_TEST, version=2
    )
    run_id = await start(owner, unchanged)
    await prod_batches(runner, prod, 3)
    row = await shadow_row(owner, run_id)
    assert (row.status, row.batches, row.changed, row.new, row.missing) == (
        ShadowRunStatus.COMPLETED,
        3,
        0,
        0,
        0,
    )
    assert row.same == coarse(3 * len(synthetic_batch(prod)))
    assert row.changed_fields == []

    async with owner() as session, session.begin():
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.version == 2)
            .values(
                status=FlowVersionStatus.TESTED,
                environment=FlowEnvironment.NONE,
                deployed_by=None,
                deployed_at=None,
            )
        )
    candidate = await register(
        owner, repo, XDR, bumped, source_id=XDR, status=FlowVersionStatus.IN_TEST, version=3
    )
    shadow.TAP.refreshed_at = None
    bumped_run = await start(owner, candidate, batches=1)
    await prod_batches(runner, prod, 1)
    row = await shadow_row(owner, bumped_run)
    assert row.status is ShadowRunStatus.COMPLETED
    assert row.changed > 0
    assert row.changed_fields == [{"field": "severity", "count": row.changed}]
    assert (row.new, row.missing) == (0, 0)
    assert row.same in {coarse(n) for n in range(len(synthetic_batch(prod)) + 1)}
    assert (await candidate_runs(owner, 2), await candidate_runs(owner, 3)) == (0, 0)
    assert await signal_count(owner) == 0


async def test_a_failing_candidate_fails_its_shadow_run_never_prod(
    owner: Sessions, repo: Repo, runner: FlowRunner
) -> None:
    """LR-2: the summary names neither the exception the candidate chose nor its cell and
    line."""
    shadow.TAP.refreshed_at = None
    repo.copy_flow(XDR)
    first = repo.commit("Defender XDR flow")
    notebook = repo.path / "flows" / XDR / "flow.ipynb"
    notebook.write_bytes(raising(notebook.read_bytes()))
    broken = repo.commit("Broken candidate")
    prod = await register(owner, repo, XDR, first, source_id=XDR, status=FlowVersionStatus.IN_PROD)
    candidate = await register(
        owner, repo, XDR, broken, source_id=XDR, status=FlowVersionStatus.IN_TEST, version=2
    )
    run_id = await start(owner, candidate)
    await prod_batches(runner, prod, 1)
    row = await shadow_row(owner, run_id)
    assert row.status is ShadowRunStatus.FAILED
    assert row.error_summary is not None
    assert row.error_summary.startswith("CandidateFailed: ")
    assert "broken candidate" not in row.error_summary
    assert row.error_summary == "CandidateFailed: failed"
    assert (row.same, row.changed, row.new, row.missing, row.changed_fields) == (0, 0, 0, 0, [])


async def test_the_tap_never_raises_and_expires_quiet_runs(owner: Sessions, repo: Repo) -> None:
    engine = async_engine("postgresql://nobody@127.0.0.1:9/nowhere")
    down = FlowRunner(async_sessionmaker(engine), repo.repository(), SandboxSettings())
    ref = VersionRef(
        XDR, 1, "a" * 40, "b" * 64, "c" * 64, FlowStage.NORMALISE, XDR, FlowVersionStatus.IN_PROD
    )
    tap = shadow.ShadowTap()
    await tap.offer(
        down, ref, [], RunSink.for_batch([]), parameters=None, cap=Classification.INTERNAL
    )
    assert (tap.pending, tap.active) == (0, {})
    await engine.dispose()
    repo.copy_flow(XDR)
    commit = repo.commit("flow")
    test_file = repo.path / "flows" / XDR / "test_flow.py"
    test_file.write_bytes(test_file.read_bytes() + b"\n")
    second = repo.commit("candidate")
    await register(owner, repo, XDR, commit, source_id=XDR, status=FlowVersionStatus.IN_PROD)
    candidate = await register(
        owner, repo, XDR, second, source_id=XDR, status=FlowVersionStatus.IN_TEST, version=2
    )
    run_id = await start(owner, candidate)
    assert await shadow.expire(owner, datetime(2026, 11, 30, tzinfo=UTC)) == 1
    row = await shadow_row(owner, run_id)
    assert (row.status, row.error_summary) == (ShadowRunStatus.FAILED, "NotEnoughBatches")
