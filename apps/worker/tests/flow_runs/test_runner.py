"""Running versions: PROD runs only the promoted commit, hashes are checked before every
run, broken records are rejected and counted, and runs keep counts only."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text, update

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.flows import (
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_db import models as db
from vibesoar_worker.flows.normaliser import FlowNormaliser, SyncRuntime, install
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake
from vibesoar_worker.signals.normalisers import Status

from .conftest import Repo, Sessions, app_rw_sessions, notebook, register

NOW = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)


def xdr_event(index: int, severity: str = "high") -> ConnectorEvent:
    return ConnectorEvent.model_validate(
        {
            "id": f"defender-xdr-test-{index:04d}",
            "kind": "alert",
            "occurredAt": (NOW - timedelta(minutes=5)).isoformat(),
            "payload": {
                "id": f"da-test-{index:04d}",
                "title": "Suspicious credential access",
                "severity": severity,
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


def changed_notebook(repo: Repo) -> bytes:
    """The Defender XDR flow with a different title prefix: a new commit."""
    original = json.loads((repo.path / "flows/defender-xdr/flow.ipynb").read_text())
    for cell in original["cells"]:
        source = "".join(cell["source"]) if isinstance(cell["source"], list) else cell["source"]
        cell["source"] = source.replace(
            '"title": title(payload.title, on)', '"title": title("CHANGED", payload.title, on)'
        )
    return json.dumps(original).encode()


@pytest.fixture
def flow_normalisers(database_url: str, owner: Sessions, repo: Repo) -> Iterator[SyncRuntime]:
    runtime = SyncRuntime(
        lambda: FlowRunner(app_rw_sessions(database_url), repo.repository(), SandboxSettings())
    )
    install(runtime)
    yield runtime
    runtime.close()
    normalisers.reset()


def flow_normaliser() -> FlowNormaliser:
    found = normalisers.normaliser_for("defender-xdr")
    assert isinstance(found, FlowNormaliser)
    return found


async def runs(owner: Sessions) -> list[db.FlowRun]:
    async with owner() as session:
        return list(
            await session.scalars(
                select(db.FlowRun)
                .where(db.FlowRun.environment == RunEnvironment.PROD)
                .order_by(db.FlowRun.started_at)
            )
        )


async def test_prod_runs_only_the_promoted_commit(
    owner: Sessions, repo: Repo, flow_normalisers: SyncRuntime
) -> None:
    """Promoting the changed commit (the first is retired) changes what PROD runs."""
    repo.copy_flow("defender-xdr")
    first = repo.commit("Defender XDR flow")
    repo.write("defender-xdr", "flow.ipynb", changed_notebook(repo))
    second = repo.commit("Defender XDR flow: a changed title")
    await register(owner, repo, "defender-xdr", first, source_id="defender-xdr")
    await register(
        owner,
        repo,
        "defender-xdr",
        second,
        source_id="defender-xdr",
        status=FlowVersionStatus.TESTED,
        version=2,
    )
    outcomes = flow_normaliser().normalise([xdr_event(1)])
    assert [o.status for o in outcomes] == [Status.EMITTED]
    assert outcomes[0].record is not None
    assert outcomes[0].record["title"] == "Suspicious credential access on LAPTOP-ZH-0001"
    [run] = await runs(owner)
    assert (run.version, run.environment, run.status) == (
        1,
        RunEnvironment.PROD,
        FlowRunStatus.SUCCEEDED,
    )
    assert (run.input_count, run.output_count, run.rejected_count, run.error_summary) == (
        1,
        1,
        0,
        None,
    )

    async with owner() as session, session.begin():
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.version == 1)
            .values(status=FlowVersionStatus.RETIRED, environment="none")
        )
        session.add(
            db.FlowRun(
                flow_id="defender-xdr",
                version=2,
                environment=RunEnvironment.TEST,
                started_at=NOW,
                ended_at=NOW,
                status=FlowRunStatus.SUCCEEDED,
                input_count=1,
                output_count=1,
                rejected_count=0,
            )
        )
        await session.flush()
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.version == 2)
            .values(
                status=FlowVersionStatus.IN_PROD,
                environment="PROD",
                deployed_by="admin1",
                deployed_at=NOW,
                promoted_by="admin2",
                promoted_at=NOW,
            )
        )
    flow_normalisers.forget()
    [changed] = flow_normaliser().normalise([xdr_event(2)])
    assert changed.record is not None
    assert str(changed.record["title"]).startswith("CHANGED ")


async def test_a_file_that_no_longer_matches_its_hash_does_not_run(
    owner: Sessions, repo: Repo, runner: FlowRunner
) -> None:
    repo.copy_flow("defender-xdr")
    commit = repo.commit("Defender XDR flow")
    ref = await register(owner, repo, "defender-xdr", commit, source_id="defender-xdr")
    async with owner() as session, session.begin():
        await session.execute(text("UPDATE flow_versions SET test_sha256 = repeat('0', 64)"))
    tampered = ref.__class__(**{**ref.__dict__, "test_sha256": "0" * 64})
    batch = [xdr_event(1).model_dump(mode="json", by_alias=True)]
    outcome = await runner.run(tampered, RunEnvironment.PROD, batch)
    assert not outcome.executed
    assert (outcome.record.status, outcome.record.error_summary) == (
        FlowRunStatus.FAILED,
        "HashMismatch",
    )


async def test_a_broken_record_is_rejected_counted_and_never_stored(
    owner: Sessions, sessions: Sessions, repo: Repo, flow_normalisers: SyncRuntime
) -> None:
    repo.write(
        "defender-xdr",
        "flow.ipynb",
        notebook(
            "import knots\n"
            "for item in knots.batch():\n"
            "    knots.emit_signal({'externalId': item['id'], 'kind': 'alert', 'severity':"
            " 'urgent', 'title': 'x', 'observedAt': item['occurredAt']}, item=item['id'])\n"
        ),
    )
    repo.write("defender-xdr", "test_flow.py", b"def test_nothing() -> None:\n    pass\n")
    commit = repo.commit("A flow that breaks the schema")
    await register(owner, repo, "defender-xdr", commit, source_id="defender-xdr")
    intake = SignalIntake(sessions, {}, settings=IntakeSettings(), now=lambda: NOW)
    report = await intake.ingest(
        "defender-xdr", [xdr_event(1), xdr_event(2)], received_at=lambda _e: NOW
    )
    assert (report.stored, report.rejected) == (0, 2)
    assert report.rejections == {"record_schema": 2}
    [run] = await runs(owner)
    assert (run.output_count, run.rejected_count) == (0, 2)
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        assert list(await session.scalars(select(db.Signal.id))) == []


async def test_a_failing_flow_rejects_the_batch_and_never_falls_back(
    owner: Sessions, repo: Repo, flow_normalisers: SyncRuntime
) -> None:
    repo.write("defender-xdr", "flow.ipynb", notebook("raise RuntimeError('broken')\n"))
    repo.write("defender-xdr", "test_flow.py", b"def test_nothing() -> None:\n    pass\n")
    commit = repo.commit("A broken flow")
    await register(owner, repo, "defender-xdr", commit, source_id="defender-xdr")
    outcomes = flow_normaliser().normalise([xdr_event(1)])
    assert [(o.status, o.reason) for o in outcomes] == [(Status.REJECTED, "normaliser_error")]
    [run] = await runs(owner)
    assert (run.status, run.error_summary) == (
        FlowRunStatus.FAILED,
        "RuntimeError in cell 1, line 1",
    )


async def test_without_an_enabled_promoted_flow_the_builtin_normaliser_runs(
    owner: Sessions, repo: Repo, flow_normalisers: SyncRuntime
) -> None:
    repo.copy_flow("defender-xdr")
    commit = repo.commit("Defender XDR flow")
    await register(owner, repo, "defender-xdr", commit, source_id="defender-xdr", enabled=False)
    [outcome] = flow_normaliser().normalise([xdr_event(1)])
    assert outcome.status is Status.EMITTED
    assert await runs(owner) == []


async def test_a_test_pipeline_run_uses_synthetic_items_only(
    owner: Sessions, repo: Repo, runner: FlowRunner
) -> None:
    from vibesoar_worker.flows.pipeline import run_test_pipeline

    repo.copy_flow("sentinel")
    commit = repo.commit("Sentinel flow")
    await register(
        owner,
        repo,
        "sentinel",
        commit,
        source_id="sentinel",
        status=FlowVersionStatus.IN_TEST,
        stage=FlowStage.NORMALISE,
        enabled=False,
    )
    [outcome] = await run_test_pipeline(runner)
    record = outcome.record
    assert record.environment is RunEnvironment.TEST
    assert record.status is FlowRunStatus.SUCCEEDED
    assert record.input_count > 0
    assert record.output_count + record.rejected_count <= record.input_count


async def test_prod_records_which_flow_version_produced_each_signal(
    owner: Sessions, repo: Repo, flow_normalisers: SyncRuntime
) -> None:
    """Review M4: the origin of a flow signal is kept (automations and approvals use it)."""
    from vibesoar_worker.detection.store import signal_id

    repo.copy_flow("defender-xdr")
    commit = repo.commit("Defender XDR flow")
    await register(owner, repo, "defender-xdr", commit, source_id="defender-xdr")
    flow_normaliser().normalise([xdr_event(1), xdr_event(2, severity="urgent")])
    async with owner() as session:
        origins = list(await session.scalars(select(db.SignalFlowOrigin)))
    [run] = await runs(owner)
    assert [(o.signal_id, o.flow_id, o.version, o.run_id) for o in origins] == [
        (signal_id("defender-xdr", xdr_event(1).id), "defender-xdr", 1, run.id)
    ]


async def test_the_test_pipeline_gives_the_cmdb_flow_a_synthetic_inventory(
    owner: Sessions, repo: Repo, runner: FlowRunner
) -> None:
    """Review H2: TEST never reads the database inventory (it is empty here)."""
    from vibesoar_worker.flows.pipeline import run_test_pipeline

    repo.copy_flow("cmdb-service-context")
    commit = repo.commit("CMDB flow")
    await register(
        owner,
        repo,
        "cmdb-service-context",
        commit,
        source_id="servicenow-cmdb",
        status=FlowVersionStatus.IN_TEST,
        stage=FlowStage.ENRICH,
        enabled=False,
    )
    [outcome] = await run_test_pipeline(runner)
    assert outcome.record.status is FlowRunStatus.SUCCEEDED
    assert [e.id for e, _ in outcome.sink.entities] == [
        "device:laptop-zh-0412",
        "device:srv-pay-01",
    ]
