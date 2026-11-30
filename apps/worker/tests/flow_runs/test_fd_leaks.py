"""No flow run leaks a file descriptor (bf-flow-fd-leak, NFR-12).

The worker runs every source's PROD flow once per intake batch, each run in a fresh
sandboxed kernel. Before the fix every run left about 13 descriptors open (the kernel
client's zmq context, its five sockets and its heartbeat thread with an event loop of
its own), so a worker ran out of descriptors after a few hundred runs. These tests run
flows many times through the real intake, runner and sandbox (and the enrichment, the
shadow tap, the test runner and the scenario child) and check that the process's open
descriptors stay flat, also for runs that fail or time out; and that running out of
descriptors degrades one batch only.

Each test first warms up (the database pool, the zmq context, imports) before it counts
the descriptors.
"""

import asyncio
import errno
import platform
import resource
import sys
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from knots.sandbox import Limits
from pydantic import SecretStr
from sqlalchemy import select

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.content_tests import ShadowRunStatus
from vibesoar_contracts.flows import FlowRunStatus, FlowStage, FlowVersionStatus, RunEnvironment
from vibesoar_db import models as db
from vibesoar_worker.flows import shadow
from vibesoar_worker.flows.channel import Channel
from vibesoar_worker.flows.enrichment import CMDB_SOURCE, FlowServiceLinker
from vibesoar_worker.flows.metrics import FD_BUDGET, OPEN_FDS, open_fds
from vibesoar_worker.flows.normaliser import SyncRuntime, directory_parameters, install
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.scenarios import ChildJob, run_in_child
from vibesoar_worker.flows.store import VersionRef
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake, SourceReport

from .conftest import Repo, Sessions, app_rw_sessions, notebook, register

NOW = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
XDR = "defender-xdr"
RUNS = 30
SLACK = 4
"""Descriptors a long run of flows may add after the warm-up (a database connection the
pool opens late, say); a leak adds about 13 per run."""


def _sandbox_available() -> bool:
    lsm = Path("/sys/kernel/security/lsm")
    try:
        landlock = "landlock" in lsm.read_text()
    except OSError:
        landlock = False
    return (
        sys.platform == "linux"
        and platform.machine() in ("x86_64", "AMD64")
        and landlock
        and open_fds() is not None
    )


pytestmark = pytest.mark.skipif(
    not _sandbox_available(), reason="the flow sandbox needs Linux x86-64 with Landlock"
)


def fds() -> int:
    found = open_fds()
    assert found is not None
    return found


def xdr_event(index: int) -> ConnectorEvent:
    return ConnectorEvent.model_validate(
        {
            "id": f"defender-xdr-fd-{index:04d}",
            "kind": "alert",
            "occurredAt": (NOW - timedelta(minutes=5)).isoformat(),
            "payload": {
                "id": f"da-fd-{index:04d}",
                "title": "Suspicious credential access",
                "severity": "high",
                "firstActivityDateTime": (NOW - timedelta(minutes=10)).isoformat(),
                "evidence": [
                    {
                        "@odata.type": "#microsoft.graph.security.deviceEvidence",
                        "deviceDnsName": f"laptop-zh-{index:04d}",
                    }
                ],
            },
        }
    )


def make_runtime(
    database_url: str, repo: Repo, settings: SandboxSettings | None = None
) -> SyncRuntime:
    use = settings or SandboxSettings()
    runtime = SyncRuntime(
        lambda: FlowRunner(app_rw_sessions(database_url), repo.repository(), use, shadow=False)
    )
    install(runtime)
    return runtime


@pytest.fixture
def runtime_factory(database_url: str, repo: Repo) -> Iterator[list[SyncRuntime]]:
    """Runtimes the test builds; each one closed (its loop too) and the registry reset."""
    made: list[SyncRuntime] = []
    yield made
    for runtime in made:
        runtime.close()
    normalisers.reset()


@pytest.fixture
def intake(sessions: Sessions) -> SignalIntake:
    return SignalIntake(sessions, {}, settings=IntakeSettings(), now=lambda: NOW)


async def ingest(intake: SignalIntake, index: int) -> SourceReport:
    return await intake.ingest(XDR, [xdr_event(index)], received_at=lambda _e: NOW)


async def prod_runs(owner: Sessions) -> list[db.FlowRun]:
    async with owner() as session:
        return list(
            await session.scalars(
                select(db.FlowRun)
                .where(db.FlowRun.environment == RunEnvironment.PROD)
                .order_by(db.FlowRun.started_at)
            )
        )


@pytest.fixture
def soft_limit() -> Iterator[None]:
    """Whatever a test does to the soft descriptor limit, it is put back afterwards."""
    original = resource.getrlimit(resource.RLIMIT_NOFILE)
    yield
    resource.setrlimit(resource.RLIMIT_NOFILE, original)


def lower_soft_limit(to: int) -> tuple[int, int]:
    """Set the soft descriptor limit to ``to``; returns the limits to put back."""
    original = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (to, original[1]))
    return original


async def test_prod_runs_through_the_intake_leak_no_descriptor(
    owner: Sessions,
    repo: Repo,
    database_url: str,
    runtime_factory: list[SyncRuntime],
    intake: SignalIntake,
) -> None:
    """No heartbeat thread is left per run either."""
    repo.copy_flow(XDR)
    await register(owner, repo, XDR, repo.commit("Defender XDR flow"), source_id=XDR)
    runtime_factory.append(make_runtime(database_url, repo))
    for index in range(2):
        assert (await ingest(intake, index)).stored == 1
    before, threads = fds(), threading.active_count()
    for index in range(2, 2 + RUNS):
        report = await ingest(intake, index)
        assert (report.stored, report.rejected) == (1, 0)
    after = fds()
    assert after - before <= SLACK, f"{after - before} descriptors leaked over {RUNS} runs"
    assert threading.active_count() - threads <= SLACK
    assert len(await prod_runs(owner)) == RUNS + 2
    [metric] = OPEN_FDS.collect()
    assert metric.samples[0].value > 0


async def test_failing_and_timed_out_runs_leak_no_descriptor(
    owner: Sessions, sessions: Sessions, repo: Repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run timeout cancels the run from outside, in the middle of a cell. A launcher that
    refuses to confine itself fails closed. A kernel-alive poll nbclient leaves behind ends
    by itself within the final wait."""
    repo.write(XDR, "flow.ipynb", notebook("raise RuntimeError('broken')\n"))
    repo.write(XDR, "test_flow.py", b"def test_nothing() -> None:\n    pass\n")
    broken = await register(owner, repo, XDR, repo.commit("A broken flow"), source_id=XDR)
    repo.write(XDR, "flow.ipynb", notebook("while True:\n    pass\n"))
    looping = await register(
        owner,
        repo,
        XDR,
        repo.commit("A flow that never ends"),
        source_id=XDR,
        status=FlowVersionStatus.TESTED,
        version=2,
    )
    batch = [xdr_event(1).model_dump(mode="json", by_alias=True)]
    runner = FlowRunner(sessions, repo.repository(), SandboxSettings(), shadow=False)
    cell_timeout = FlowRunner(
        sessions, repo.repository(), SandboxSettings(cell_timeout_seconds=1), shadow=False
    )
    run_timeout = FlowRunner(
        sessions, repo.repository(), SandboxSettings(run_timeout_seconds=4), shadow=False
    )
    await runner.run(broken, RunEnvironment.PROD, batch)
    before, tasks = fds(), len(asyncio.all_tasks())
    for _ in range(6):
        outcome = await runner.run(broken, RunEnvironment.PROD, batch)
        assert outcome.record.error_summary == "RuntimeError in cell 1, line 1"
    for _ in range(2):
        outcome = await cell_timeout.run(looping, RunEnvironment.PROD, batch)
        assert outcome.record.status is FlowRunStatus.TIMED_OUT
    for _ in range(2):
        outcome = await run_timeout.run(looping, RunEnvironment.PROD, batch)
        assert outcome.record.status is FlowRunStatus.TIMED_OUT
    monkeypatch.setattr(SandboxSettings, "limits", lambda _self, _wall: Limits(open_files=10**9))
    for _ in range(3):
        outcome = await runner.run(broken, RunEnvironment.PROD, batch)
        assert outcome.record.error_summary == "SandboxUnavailable: limits"
    after = fds()
    assert after - before <= SLACK, f"{after - before} descriptors leaked over 13 failed runs"
    await asyncio.sleep(1.5)
    assert len(asyncio.all_tasks()) <= tasks


async def test_enrichment_runs_leak_no_descriptor(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    """Without inventory nothing is linked."""
    repo.copy_flow("cmdb-service-context")
    commit = repo.commit("CMDB flow")
    await register(
        owner, repo, "cmdb-service-context", commit, stage=FlowStage.ENRICH, source_id=CMDB_SOURCE
    )
    linker = FlowServiceLinker(FlowRunner(sessions, repo.repository(), SandboxSettings()))
    hosts = ["device:srv-pay-01", "device:laptop-zh-0412"]
    assert await linker("SEC-INC-0001", hosts) == []
    before = fds()
    for _ in range(8):
        assert await linker("SEC-INC-0001", hosts) == []
    after = fds()
    assert after - before <= SLACK
    assert {r.status for r in await prod_runs(owner)} == {FlowRunStatus.SUCCEEDED}


async def test_the_shadow_tap_leaks_no_descriptor(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    repo.copy_flow(XDR)
    first = repo.commit("Defender XDR flow")
    test_file = repo.path / "flows" / XDR / "test_flow.py"
    test_file.write_bytes(test_file.read_bytes() + b"\n# unchanged notebook\n")
    second = repo.commit("Only the test changed")
    prod = await register(owner, repo, XDR, first, source_id=XDR)
    candidate = await register(
        owner, repo, XDR, second, source_id=XDR, status=FlowVersionStatus.IN_TEST, version=2
    )
    run_id = await start_shadow(owner, candidate)
    shadow.TAP.refreshed_at = None
    runner = FlowRunner(sessions, repo.repository(), SandboxSettings())
    batch = [xdr_event(i).model_dump(mode="json", by_alias=True) for i in range(3)]

    async def prod_batch() -> None:
        outcome = await runner.run(
            prod, RunEnvironment.PROD, batch, parameters=directory_parameters()
        )
        assert outcome.record.status is FlowRunStatus.SUCCEEDED
        await shadow.TAP.drain()

    await prod_batch()
    before = fds()
    for _ in range(5):
        await prod_batch()
    after = fds()
    assert after - before <= SLACK
    async with owner() as session:
        row = await session.get(db.ShadowRun, run_id)
        assert row is not None
        assert (row.status, row.batches, row.changed, row.new, row.missing) == (
            ShadowRunStatus.RUNNING,
            6,
            0,
            0,
            0,
        )


async def start_shadow(owner: Sessions, candidate: VersionRef) -> uuid.UUID:
    row = db.ShadowRun(
        id=uuid.uuid4(),
        flow_id=XDR,
        candidate_version=candidate.version,
        candidate_commit_sha=candidate.commit_sha,
        prod_version=1,
        status=ShadowRunStatus.RUNNING,
        started_at=NOW,
        batches_planned=50,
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


async def test_version_tests_leak_no_descriptor(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    repo.copy_flow(XDR)
    ref = await register(owner, repo, XDR, repo.commit("Defender XDR flow"), source_id=XDR)
    runner = FlowRunner(sessions, repo.repository(), SandboxSettings())
    assert (await runner.test(ref)).passed
    before = fds()
    for _ in range(4):
        assert (await runner.test(ref)).passed
    assert fds() - before <= SLACK


async def test_scenario_children_leak_no_descriptor(tmp_path: Path) -> None:
    """The parent's end of a scenario run: a child that fails, a child that is killed."""
    job = ChildJob(
        database_url=SecretStr("postgresql://scenario@127.0.0.1:1/none"),
        repository=str(tmp_path / "no-repository"),
        commit_sha="0" * 40,
        flow_id=XDR,
        version=1,
        scenario_id="credential-stealer",
        scenario_sha256="0" * 64,
        result_path=str(tmp_path / "unused.json"),
    )
    await run_in_child(job, 60)
    before = fds()
    for _ in range(3):
        assert (await run_in_child(job, 60)).error_summary is not None
    for _ in range(2):
        assert (await run_in_child(job, 0.01)).error_summary == "Timeout"
    assert fds() - before <= SLACK


async def test_a_run_near_the_descriptor_limit_is_refused_and_counted(
    owner: Sessions,
    repo: Repo,
    database_url: str,
    runtime_factory: list[SyncRuntime],
    intake: SignalIntake,
    soft_limit: None,
) -> None:
    """The guard refuses the run before anything opens (``SandboxUnavailable:
    fd_budget``); the batch is rejected as ``normaliser_error``, counted, and the worker
    goes on. With descriptors back, the next batch runs."""
    repo.copy_flow(XDR)
    await register(owner, repo, XDR, repo.commit("Defender XDR flow"), source_id=XDR)
    runtime_factory.append(make_runtime(database_url, repo, SandboxSettings(fd_reserve=128)))
    assert (await ingest(intake, 0)).stored == 1
    original = lower_soft_limit(fds() + 64)
    report = await ingest(intake, 1)
    resource.setrlimit(resource.RLIMIT_NOFILE, original)
    assert (report.stored, report.rejected, report.rejections) == (0, 1, {"normaliser_error": 1})
    assert (await ingest(intake, 2)).stored == 1
    summaries = [r.error_summary for r in await prod_runs(owner)]
    assert summaries == [None, FD_BUDGET, None]


async def test_running_out_of_descriptors_degrades_only_that_batch(
    owner: Sessions,
    repo: Repo,
    database_url: str,
    runtime_factory: list[SyncRuntime],
    intake: SignalIntake,
    soft_limit: None,
) -> None:
    """NFR-12: a run that really gets ``EMFILE`` (the guard is off) rejects its batch as
    ``normaliser_error``; it leaks nothing, and the next run works once descriptors are
    available again. Before the fix this crashed the worker (libzmq aborts when a new
    context cannot create its epoll descriptor)."""
    repo.copy_flow(XDR)
    await register(owner, repo, XDR, repo.commit("Defender XDR flow"), source_id=XDR)
    runtime_factory.append(make_runtime(database_url, repo, SandboxSettings(fd_reserve=0)))
    assert (await ingest(intake, 0)).stored == 1
    assert (await ingest(intake, 1)).stored == 1
    before = fds()
    original = lower_soft_limit(before + 6)
    try:
        report = await ingest(intake, 2)
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, original)
    assert (report.stored, report.rejected, report.rejections) == (0, 1, {"normaliser_error": 1})
    assert fds() - before <= SLACK
    for index in (3, 4):
        assert (await ingest(intake, index)).stored == 1
    assert fds() - before <= SLACK


async def test_an_emfile_inside_the_sandbox_is_recorded_as_sandbox_unavailable(
    owner: Sessions,
    repo: Repo,
    database_url: str,
    runtime_factory: list[SyncRuntime],
    intake: SignalIntake,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo.copy_flow(XDR)
    await register(owner, repo, XDR, repo.commit("Defender XDR flow"), source_id=XDR)
    runtime_factory.append(make_runtime(database_url, repo))
    real = Channel.__aenter__
    calls = {"n": 0}

    async def once_out_of_descriptors(self: Channel) -> Channel:
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError(errno.EMFILE, "Too many open files")
        return await real(self)

    monkeypatch.setattr(Channel, "__aenter__", once_out_of_descriptors)
    report = await ingest(intake, 1)
    assert (report.stored, report.rejections) == (0, {"normaliser_error": 1})
    assert (await ingest(intake, 2)).stored == 1
    summaries = [r.error_summary for r in await prod_runs(owner)]
    assert summaries == ["SandboxUnavailable: EMFILE", None]
