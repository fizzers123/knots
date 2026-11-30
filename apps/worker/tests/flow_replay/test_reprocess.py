"""Reprocessing (LY-020, LAYERS L9, LG10): the items a PROD version rejected, sent through
the intake again with the fixed PROD version, once; nothing outside the window or the
retention, never a second copy, never Bronze again, a tampered row stops it."""

import uuid
from collections.abc import Mapping
from datetime import datetime

import pytest
from sqlalchemy import func, select, text, update

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.layers import BronzeOutcome, ReprocessReason, ReprocessStatus
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.flows import reprocess
from vibesoar_worker.flows.normaliser import SyncRuntime, install
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake
from vibesoar_worker.signals.runtime import FLOORS

from .conftest import (
    ON,
    XDR,
    Repo,
    Sessions,
    app_rw_sessions,
    hours_ago,
    medium_rejected,
    now,
    outbox,
    register,
    retire,
    tamper,
    write_bronze,
    xdr_event,
)

JUSTIFICATION = "Defender XDR v1 rejected medium alerts after the vendor's schema change"


def flows(database_url: str, repo: Repo, runtimes: list[SyncRuntime]) -> SyncRuntime:
    runtime = SyncRuntime(
        lambda: FlowRunner(
            app_rw_sessions(database_url), repo.repository(), SandboxSettings(), shadow=False
        )
    )
    install(runtime)
    runtimes.append(runtime)
    return runtime


async def approved_run(
    owner: Sessions, *, version: int, window: tuple[datetime, datetime]
) -> uuid.UUID:
    """A request by a platform admin, approved by a SOC lead (as the API stores it)."""
    row = db.ReprocessRun(
        id=uuid.uuid4(),
        flow_id=XDR,
        flow_version=version,
        window_from=window[0],
        window_to=window[1],
        reason_code=ReprocessReason.VENDOR_SCHEMA_CHANGE,
        justification=JUSTIFICATION,
        requested_by="admin1",
        requested_at=now(),
        status=ReprocessStatus.APPROVED,
        decided_by="lead1",
        decided_at=now(),
    )
    async with owner() as session, session.begin():
        session.add(row)
    return row.id


async def run_row(owner: Sessions, run_id: uuid.UUID) -> db.ReprocessRun:
    async with owner() as session, session.begin():
        row = await session.get(db.ReprocessRun, run_id)
        assert row is not None
        return row


async def stored(owner: Sessions) -> dict[str, tuple[int | None, bool | None]]:
    """Every stored signal's external id, with its origin's version and ``reprocessed``."""
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await apply_system_scope(session)
        rows = await session.execute(
            select(
                db.Signal.external_id, db.SignalFlowOrigin.version, db.SignalFlowOrigin.reprocessed
            )
            .outerjoin(db.SignalFlowOrigin, db.SignalFlowOrigin.signal_id == db.Signal.id)
            .order_by(db.Signal.external_id)
        )
        return {external: (version, late) for external, version, late in rows}


async def bronze_count(owner: Sessions) -> int:
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await apply_system_scope(session)
        return int(await session.scalar(select(func.count()).select_from(db.BronzeEvent)) or 0)


def alerts(prefix: str, count: int, observed: datetime) -> list[ConnectorEvent]:
    """Every other alert is medium: the broken version rejects those."""
    return [
        xdr_event(f"{prefix}-{i}", observed, severity="medium" if i % 2 else "high")
        for i in range(count)
    ]


async def test_reprocessing_stores_exactly_the_rejected_items_once(
    owner: Sessions,
    sessions: Sessions,
    repo: Repo,
    database_url: str,
    runtimes: list[SyncRuntime],
) -> None:
    """Version 1 rejects the medium alerts; the fix is promoted, then reprocessing of the
    last two hours is approved. The same run again does nothing, and a second request for
    the window stores nothing."""
    repo.copy_flow()
    original = repo.notebook.read_bytes()
    repo.notebook.write_bytes(medium_rejected(original))
    broken = repo.commit("v1: the vendor renamed a severity, medium alerts fail")
    repo.notebook.write_bytes(original)
    fixed = repo.commit("v2: medium alerts again")
    await register(owner, repo, broken, version=1, status=FlowVersionStatus.IN_PROD)
    runtime = flows(database_url, repo, runtimes)
    intake = SignalIntake(sessions, {}, settings=IntakeSettings(), floors=FLOORS, bronze=ON)

    outside, inside = alerts("out", 2, hours_ago(4)), alerts("in", 6, hours_ago(2))
    before_window = await intake.ingest(XDR, outside, received_at=lambda _e: hours_ago(3))
    in_window = await intake.ingest(XDR, inside, received_at=lambda _e: hours_ago(1))
    assert (before_window.stored, before_window.rejected) == (1, 1)
    assert (in_window.stored, in_window.rejected) == (3, 3)
    rejected = {f"da-in-{i}" for i in (1, 3, 5)}
    assert not rejected & set(await stored(owner))
    bronze = await bronze_count(owner)
    assert bronze == 8

    await retire(owner, 1)
    await register(owner, repo, fixed, version=2, status=FlowVersionStatus.IN_PROD)
    runtime.forget()
    first = await approved_run(owner, version=2, window=(hours_ago(2), now()))

    assert await reprocess.execute(sessions, intake, first) is ReprocessStatus.FINISHED

    row = await run_row(owner, first)
    assert (
        row.items_selected,
        row.signals_stored,
        row.duplicates,
        row.rejected_again,
        row.batches,
    ) == (3, 3, 0, 0, 1)
    assert row.started_at is not None
    assert row.ended_at is not None
    signals = await stored(owner)
    assert {k: signals[k] for k in rejected} == dict.fromkeys(rejected, (2, True))
    assert "da-out-1" not in signals, "the medium alert before the window is not touched"
    assert signals["da-in-0"] == (1, False), "a stored signal is never rewritten"
    assert await bronze_count(owner) == bronze, "reprocessing never writes Bronze"
    [finished] = await outbox(owner, "flow.reprocess_finished")
    assert finished["justification"] == JUSTIFICATION
    assert (finished["status"], finished["signalsStored"]) == ("finished", 3)

    assert await reprocess.execute(sessions, intake, first) is None
    second = await approved_run(owner, version=2, window=(hours_ago(2), now()))
    assert await reprocess.execute(sessions, intake, second) is ReprocessStatus.FINISHED
    again = await run_row(owner, second)
    assert (again.items_selected, again.signals_stored, again.duplicates) == (3, 0, 3)
    assert await stored(owner) == signals


async def test_nothing_is_touched_outside_retention_or_after_prod_changed(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    repo.copy_flow()
    await register(owner, repo, repo.commit("v1"), version=1, status=FlowVersionStatus.IN_PROD)
    await write_bronze(
        sessions, alerts("old", 2, hours_ago(31)), hours_ago(30), outcome=BronzeOutcome.REJECTED
    )
    intake = SignalIntake(sessions, {}, settings=IntakeSettings(), floors=FLOORS, bronze=ON)

    old = await approved_run(owner, version=1, window=(hours_ago(32), hours_ago(28)))
    status = await reprocess.execute(sessions, intake, old, retention_days=1)
    assert status is ReprocessStatus.FAILED
    row = await run_row(owner, old)
    assert (row.error_summary, row.items_selected) == ("window_outside_retention", 0)

    stale = await approved_run(owner, version=3, window=(hours_ago(32), hours_ago(28)))
    assert await reprocess.execute(sessions, intake, stale) is ReprocessStatus.FAILED
    assert (await run_row(owner, stale)).error_summary == "prod_changed"
    assert await stored(owner) == {}
    finished = await outbox(owner, "flow.reprocess_finished")
    assert [f["errorSummary"] for f in finished] == ["window_outside_retention", "prod_changed"]


async def test_a_tampered_bronze_row_stops_reprocessing_with_bronze_integrity(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    repo.copy_flow()
    first = repo.commit("v1")
    repo.touch_test("v2")
    second = repo.commit("v2")
    await register(owner, repo, first, version=1, status=FlowVersionStatus.IN_PROD)
    await retire(owner, 1)
    await register(owner, repo, second, version=2, status=FlowVersionStatus.IN_PROD)
    items = alerts("t", 2, hours_ago(2))
    await write_bronze(sessions, items, hours_ago(1), outcome=BronzeOutcome.REJECTED)
    await tamper(owner, items[0].id)
    intake = SignalIntake(sessions, {}, settings=IntakeSettings(), floors=FLOORS, bronze=ON)
    run = await approved_run(owner, version=2, window=(hours_ago(2), now()))

    assert await reprocess.execute(sessions, intake, run) is ReprocessStatus.FAILED
    row = await run_row(owner, run)
    assert (row.error_summary, row.items_selected, row.signals_stored) == ("bronze_integrity", 0, 0)
    [failed] = await outbox(owner, "bronze.integrity_failed")
    assert (failed["sourceId"], failed["check"]) == (XDR, "payload_hash")
    assert await stored(owner) == {}, "nothing of the window was reprocessed"


@pytest.mark.parametrize("change", ["disabled", "rolled_back", "promoted"])
async def test_a_flow_disabled_or_changed_mid_run_stops_reprocessing_with_prod_changed(
    owner: Sessions,
    sessions: Sessions,
    repo: Repo,
    database_url: str,
    runtimes: list[SyncRuntime],
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    """ADR 0019 3.7: every chunk is decided by the approved PROD version. When PROD changes
    after the first chunk, the rest is decided by the built-in normaliser or by a version
    nobody approved for this run: the run stops with ``prod_changed`` before storing it."""
    repo.copy_flow()
    first = repo.commit("v1")
    repo.touch_test("v2")
    second = repo.commit("v2")
    await register(owner, repo, first, version=1, status=FlowVersionStatus.IN_PROD)
    runtime = flows(database_url, repo, runtimes)
    items = alerts("mid", 3, hours_ago(2))
    await write_bronze(sessions, items, hours_ago(1), outcome=BronzeOutcome.REJECTED)
    intake = SignalIntake(
        sessions, {}, settings=IntakeSettings(max_batch=1), floors=FLOORS, bronze=ON
    )
    run = await approved_run(owner, version=1, window=(hours_ago(2), now()))

    ingest_one_chunk = reprocess._ingest
    calls: list[int] = []

    async def ingest_then_change(
        intake: SignalIntake,
        claimed: reprocess.ClaimedRun,
        source: str,
        events: list[ConnectorEvent],
        received: Mapping[str, datetime],
        counts: reprocess.ReprocessCounts,
    ) -> None:
        await ingest_one_chunk(intake, claimed, source, events, received, counts)
        calls.append(len(events))
        if len(calls) > 1:
            return
        if change == "disabled":
            async with owner() as session, session.begin():
                await session.execute(
                    update(db.Flow).where(db.Flow.id == XDR).values(enabled=False)
                )
        else:
            await retire(owner, 1)
            if change == "promoted":
                await register(owner, repo, second, version=2, status=FlowVersionStatus.IN_PROD)
        runtime.forget()

    monkeypatch.setattr(reprocess, "_ingest", ingest_then_change)

    assert await reprocess.execute(sessions, intake, run) is ReprocessStatus.FAILED

    row = await run_row(owner, run)
    assert row.error_summary == "prod_changed"
    assert (row.items_selected, row.signals_stored, row.batches) == (1, 1, 1)
    signals = await stored(owner)
    assert len(signals) == 1, "the chunk after the change is not stored"
    assert set(signals.values()) == {(1, True)}, "every stored signal: the approved version, late"
    [finished] = await outbox(owner, "flow.reprocess_finished")
    assert (finished["status"], finished["errorSummary"]) == ("failed", "prod_changed")
    assert (finished["signalsStored"], finished["batches"]) == (1, 1)
