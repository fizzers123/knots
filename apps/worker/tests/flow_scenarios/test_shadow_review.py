"""Shadow runs after the security review (LR-2, LR-7): the candidate reads nothing more
than PROD may, keeps nothing readable while it runs, publishes coarse counts once, and
never runs at PROD's expense."""

import json
import uuid
from datetime import UTC, datetime

import pytest
from prometheus_client import REGISTRY

from vibesoar_contracts.content_tests import ShadowRunStatus
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.flows import FlowRunStatus, FlowVersionStatus, RunEnvironment
from vibesoar_db import models as db
from vibesoar_worker.flows import shadow
from vibesoar_worker.flows.lookups import LookupHandler, LookupScope, no_lookups
from vibesoar_worker.flows.records import JsonObject, RunSink
from vibesoar_worker.flows.runner import PROD_IN_FLIGHT, FlowRunner, RunOutcome
from vibesoar_worker.flows.shadow import (
    ActiveShadow,
    Diff,
    ShadowSettings,
    ShadowTap,
    Snapshot,
    coarse,
    record_batch,
)
from vibesoar_worker.flows.store import RunRecord, VersionRef

from .conftest import Repo, Sessions, notebook, register

XDR = "defender-xdr"
NOW = datetime(2026, 10, 31, 9, tzinfo=UTC)
LEAKED = "CH93"
"""What the reviewer's candidate read out of PROD, one character per batch (LR-2 PoC)."""


async def running_row(owner: Sessions, candidate: VersionRef, batches: int) -> uuid.UUID:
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


async def get_row(owner: Sessions, run_id: uuid.UUID) -> db.ShadowRun:
    async with owner() as session, session.begin():
        row = await session.get(db.ShadowRun, run_id)
        assert row is not None
        return row


async def versions(owner: Sessions, repo: Repo) -> tuple[VersionRef, VersionRef]:
    repo.copy_flow(XDR)
    first = repo.commit("Defender XDR flow")
    test_file = repo.path / "flows" / XDR / "test_flow.py"
    test_file.write_bytes(test_file.read_bytes() + b"\n# candidate\n")
    second = repo.commit("Candidate")
    prod = await register(owner, repo, XDR, first, source_id=XDR)
    candidate = await register(
        owner, repo, XDR, second, source_id=XDR, status=FlowVersionStatus.IN_TEST, version=2
    )
    return prod, candidate


def test_coarse_keeps_the_order_of_magnitude_only() -> None:
    assert [coarse(n) for n in (0, 1, 9, 10, 67, 99, 100, 247, 4999)] == [
        0,
        1,
        1,
        10,
        10,
        10,
        100,
        100,
        1000,
    ]


async def test_counts_chosen_by_a_candidate_are_published_once_and_coarse(
    owner: Sessions, repo: Repo
) -> None:
    """The reviewer's PoC: one character per batch in ``new``. Before the fix the row held
    ``ord(ch)`` after each batch for anyone to read; now the run publishes, once, the
    order of magnitude of the total (and the API shows nothing while it runs)."""
    _prod, candidate = await versions(owner, repo)
    run_id = await running_row(owner, candidate, batches=len(LEAKED))
    for ch in LEAKED:
        diff = Diff(new=ord(ch), changed=ord(ch))
        diff.fields.update({"severity": ord(ch)})
        await record_batch(owner, run_id, diff, NOW)
    row = await get_row(owner, run_id)
    assert row.status is ShadowRunStatus.COMPLETED
    total = sum(ord(ch) for ch in LEAKED)
    assert (row.new, row.changed) == (coarse(total), coarse(total)) == (100, 100)
    assert row.changed_fields == [{"field": "severity", "count": 100}]
    leaked = "".join(chr(row.new) for _ in LEAKED)
    assert leaked != LEAKED


async def test_a_failed_shadow_run_keeps_no_counts(owner: Sessions, repo: Repo) -> None:
    _prod, candidate = await versions(owner, repo)
    run_id = await running_row(owner, candidate, batches=3)
    await record_batch(owner, run_id, Diff(new=67, same=5), NOW)
    await shadow.fail(owner, run_id, "Timeout", NOW)
    row = await get_row(owner, run_id)
    assert (row.status, row.same, row.new, row.changed_fields) == (
        ShadowRunStatus.FAILED,
        0,
        0,
        [],
    )


def _failed_outcome(ref: VersionRef, batch: list[JsonObject]) -> RunOutcome:
    record = RunRecord(
        flow_id=ref.flow_id,
        version=ref.version,
        environment=RunEnvironment.PROD,
        started_at=NOW,
        ended_at=NOW,
        status=FlowRunStatus.FAILED,
        input_count=len(batch),
        output_count=0,
        rejected_count=0,
        error_summary="ValueError in cell 3, line 17",
    )
    return RunOutcome(record, RunSink.for_batch(batch), executed=True)


async def test_the_candidate_gets_no_lookups_and_the_prod_cap(
    owner: Sessions, repo: Repo, runner: FlowRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LR-2: whatever the candidate's notebook declares, it runs with no lookups, at most
    the PROD run's classification cap, with its own (stricter) limits; its failure is
    reported without the exception, cell and line it could choose."""
    _prod, candidate = await versions(owner, repo)
    run_id = await running_row(owner, candidate, batches=3)
    seen: list[dict[str, object]] = []

    async def fake_run(
        ref: VersionRef, environment: RunEnvironment, batch: list[JsonObject], **kwargs: object
    ) -> RunOutcome:
        seen.append({"ref": ref, "environment": environment, **kwargs})
        return _failed_outcome(ref, batch)

    monkeypatch.setattr(runner, "run", fake_run)
    tap = ShadowTap(ShadowSettings(memory_mb=512, fd_reserve=600))
    batch: list[JsonObject] = [{"id": "e1"}]
    await tap._compare(
        runner,
        ActiveShadow(run_id, candidate, 1),
        batch,
        ["e1"],
        Snapshot({}, {}),
        None,
        Classification.INTERNAL,
    )
    [call] = seen
    assert call["lookups"] is None
    assert call["cap"] is Classification.INTERNAL
    assert call["record"] is False
    limits = call["sandbox"]
    assert getattr(limits, "memory_mb", None) == 512
    assert getattr(limits, "fd_reserve", None) == 600
    row = await get_row(owner, run_id)
    assert (row.status, row.error_summary) == (ShadowRunStatus.FAILED, "CandidateFailed: failed")


def _dropped(reason: str) -> float:
    found = REGISTRY.get_sample_value("vibesoar_flows_shadow_dropped_total", {"reason": reason})
    return found or 0.0


async def test_candidates_are_dropped_while_prod_is_busy(
    owner: Sessions, repo: Repo, runner: FlowRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LR-7: a candidate never competes with PROD; under pressure its batch is dropped
    (counted, not compared) and the shadow run simply waits for later batches. A process
    close to its descriptor limit drops candidates long before PROD's reserve."""
    _prod, candidate = await versions(owner, repo)
    run_id = await running_row(owner, candidate, batches=3)
    called: list[VersionRef] = []

    async def fake_run(
        ref: VersionRef, environment: RunEnvironment, batch: list[JsonObject], **kwargs: object
    ) -> RunOutcome:
        called.append(ref)
        return _failed_outcome(ref, batch)

    monkeypatch.setattr(runner, "run", fake_run)
    tap = ShadowTap(ShadowSettings(max_prod_runs=1))
    before = _dropped("prod_busy")
    with PROD_IN_FLIGHT:
        await tap._compare(
            runner,
            ActiveShadow(run_id, candidate, 1),
            [{"id": "e1"}],
            ["e1"],
            Snapshot({}, {}),
            None,
            Classification.INTERNAL,
        )
    assert called == []
    assert _dropped("prod_busy") == before + 1
    row = await get_row(owner, run_id)
    assert (row.status, row.batches) == (ShadowRunStatus.RUNNING, 0)
    monkeypatch.setattr(shadow, "fd_soft_limit", lambda: 1000)
    monkeypatch.setattr(shadow, "open_fds", lambda: 600)
    assert ShadowTap(ShadowSettings(fd_reserve=512)).pressure() == "fd_budget"
    assert ShadowTap(ShadowSettings(fd_reserve=128)).pressure() is None


def _with_cap(raw: bytes, cap: str) -> bytes:
    data = json.loads(raw)
    data["metadata"]["knots"]["maxClassification"] = cap
    return json.dumps(data).encode()


async def test_a_lower_cap_wins_over_the_notebooks_own(
    owner: Sessions, repo: Repo, runner: FlowRunner
) -> None:
    """LR-2: ``FlowRunner.run(cap=...)`` lowers the lookup cap a notebook declares; it
    never raises it."""
    code = "import knots\nfor item in knots.batch():\n    knots.skip(item['id'], 'schema')\n"
    repo.write(XDR, "flow.ipynb", _with_cap(notebook(code), "cid"))
    repo.write(XDR, "test_flow.py", b"def test_nothing() -> None:\n    pass\n")
    ref = await register(owner, repo, XDR, repo.commit("A cid flow"), source_id=XDR)
    caps: list[Classification] = []

    def source(scope: LookupScope) -> LookupHandler:
        caps.append(scope.cap)
        return no_lookups()(scope)

    batch: list[JsonObject] = [{"id": "e1", "kind": "alert", "payload": {}}]
    for given in (Classification.INTERNAL, None, Classification.CID):
        await runner.run(ref, RunEnvironment.PROD, batch, lookups=source, record=False, cap=given)
    assert caps == [Classification.INTERNAL, Classification.CID, Classification.CID]
