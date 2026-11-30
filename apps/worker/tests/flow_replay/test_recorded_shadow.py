"""Recorded shadow runs (LY-020, LAYERS L8, LG9): batches from Bronze, re-hashed and
checked against their seals, both versions run in the sandbox, counts and field names
kept, nothing written to PROD, a tampered row stops the replay."""

from datetime import timedelta

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.content_tests import ShadowRunStatus
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_layers.bronze import hour_of
from vibesoar_worker.flows import replay, shadow
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.shadow import active_shadows, coarse
from vibesoar_worker.flows.store import VersionRef

from .conftest import (
    XDR,
    Repo,
    Sessions,
    hours_ago,
    now,
    outbox,
    prod_rows,
    recorded_run,
    register,
    retire,
    seal,
    severity_bumped,
    shadow_row,
    tamper,
    write_bronze,
    xdr_event,
)


def demo_batch(index: int) -> list[ConnectorEvent]:
    """The demo simulation's Defender XDR items of one hour, plus one medium alert so the
    severity change always has something to change."""
    hour = hours_ago(30 + index)
    suite = build_sources(now=lambda: hour + timedelta(hours=2))
    events = suite.get(XDR).hour_events(hour_of(hour))[:20]
    return [*events, xdr_event(f"medium-{index}", hour, severity="medium")]


async def recorded_world(
    owner: Sessions, sessions: Sessions, repo: Repo, *, bumped: bool
) -> tuple[FlowRunner, VersionRef, list[list[ConnectorEvent]]]:
    """PROD version 1, a candidate version 2 and three hours of Bronze; the first hour is
    sealed, so it is checked against its seal."""
    repo.copy_flow()
    first = repo.commit("Defender XDR flow")
    if bumped:
        repo.notebook.write_bytes(severity_bumped(repo.notebook.read_bytes()))
    else:
        repo.touch_test("only the test changed")
    second = repo.commit("Candidate")
    await register(owner, repo, first, version=1, status=FlowVersionStatus.IN_PROD)
    candidate = await register(owner, repo, second, version=2, status=FlowVersionStatus.IN_TEST)
    batches: list[list[ConnectorEvent]] = []
    for index, received in enumerate((hours_ago(5), hours_ago(4), hours_ago(3))):
        events = demo_batch(index)
        await write_bronze(sessions, events, received)
        batches.append(events)
    await seal(sessions, hours_ago(5))
    runner = FlowRunner(sessions, repo.repository(), SandboxSettings(), shadow=False)
    return runner, candidate, batches


async def test_an_unchanged_candidate_replays_100_percent_same_and_writes_nothing(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    """100 % same, published coarse; a second job for the same run does nothing."""
    runner, candidate, batches = await recorded_world(owner, sessions, repo, bumped=False)
    started = now()
    run_id = await recorded_run(
        owner, candidate, prod_version=1, window=(hours_ago(6), started), started_at=started
    )
    async with sessions() as session, session.begin():
        assert await active_shadows(session) == {}, "the live tap never takes a recorded run"
    before = await prod_rows(owner)

    status = await replay.replay_shadow(runner, run_id)

    assert status is ShadowRunStatus.COMPLETED
    row = await shadow_row(owner, run_id)
    assert (row.batches, row.changed, row.new, row.missing, row.changed_fields) == (3, 0, 0, 0, [])
    assert row.same == coarse(sum(len(b) for b in batches))
    assert await prod_rows(owner) == before, "no signal, entity, work item or flow run"
    [finished] = await outbox(owner, "flow.replay_finished")
    assert finished["status"] == "completed"
    assert (finished["batchesRead"], finished["batchesCompared"]) == (3, 3)
    assert finished["itemsReplayed"] == sum(len(b) for b in batches)
    assert "Credential" not in str(finished), "counts and ids only"
    assert await replay.replay_shadow(runner, run_id) is None
    assert len(await outbox(owner, "flow.replay_finished")) == 1


async def test_a_severity_threshold_change_reports_changed_with_the_field_name(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    runner, candidate, _ = await recorded_world(owner, sessions, repo, bumped=True)
    started = now()
    run_id = await recorded_run(
        owner,
        candidate,
        prod_version=1,
        window=(hours_ago(6), started),
        started_at=started,
        batches=2,
    )
    status = await replay.replay_shadow(runner, run_id)
    assert status is ShadowRunStatus.COMPLETED
    row = await shadow_row(owner, run_id)
    assert row.batches == 2, "at most batches_planned batches are read"
    assert row.changed > 0
    assert [c["field"] for c in row.changed_fields] == ["severity"]
    assert (row.new, row.missing) == (0, 0)


async def test_a_tampered_bronze_row_stops_the_replay_with_bronze_integrity(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    runner, candidate, batches = await recorded_world(owner, sessions, repo, bumped=False)
    crafted_alert = batches[1][-1]
    await tamper(owner, crafted_alert.id)
    started = now()
    run_id = await recorded_run(
        owner,
        candidate,
        prod_version=1,
        window=(hours_ago(6), started),
        started_at=started,
    )
    before = await prod_rows(owner)
    status = await replay.replay_shadow(runner, run_id)
    assert status is ShadowRunStatus.FAILED
    row = await shadow_row(owner, run_id)
    assert (row.error_summary, row.batches, row.same, row.changed) == ("bronze_integrity", 0, 0, 0)
    [failed] = await outbox(owner, "bronze.integrity_failed")
    assert (failed["sourceId"], failed["check"]) == (XDR, "payload_hash")
    [finished] = await outbox(owner, "flow.replay_finished")
    assert (finished["status"], finished["errorSummary"]) == ("failed", "bronze_integrity")
    assert finished["batchesRead"] == 0, "nothing ran before the check"
    assert await prod_rows(owner) == before


async def test_an_empty_window_or_a_changed_prod_version_fails_the_run(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    """Retiring version 1 changes PROD's version (here: to none) after the run started."""
    runner, candidate, _ = await recorded_world(owner, sessions, repo, bumped=False)
    started = now()
    empty = await recorded_run(
        owner,
        candidate,
        prod_version=1,
        window=(hours_ago(2), started),
        started_at=started,
    )
    assert await replay.replay_shadow(runner, empty) is ShadowRunStatus.FAILED
    assert (await shadow_row(owner, empty)).error_summary == "NoRecordedBatches"
    [finished] = await outbox(owner, "flow.replay_finished")
    assert (finished["status"], finished["batchesRead"]) == ("failed", 0)

    stale = await recorded_run(
        owner, candidate, prod_version=1, window=(hours_ago(6), started), started_at=started
    )
    await retire(owner, 1)
    assert await replay.replay_shadow(runner, stale) is ShadowRunStatus.FAILED
    assert (await shadow_row(owner, stale)).error_summary == "ProdVersionChanged"
    assert shadow.TAP.pending == 0, "the live tap was never involved"
