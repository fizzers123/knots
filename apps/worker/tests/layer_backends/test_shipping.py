"""``ship`` and ``reconcile``: nothing for builtin; only rows at or below the cap leave;
``shipped_at`` and the counters after success only; an outage leaves the spool and never
reaches the intake; a tampered row is never shipped; a mismatch is one audit record.
Broker seals (NB-026): an intake seal ships with its recorded outcome, waits without one
and holds back what follows; request and shadow seals, transport rejects and seals never
decided by their deadline never leave."""

import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from pydantic import JsonValue
from sqlalchemy import func, select, text

from vibesoar_connector_sdk.broker.seal import (
    SealCandidate,
    SealContext,
    SealReceipt,
    SealState,
    TransportReject,
)
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import AUDIT_RECONCILIATION_MISMATCH, BronzeOutcome, BronzeStep
from vibesoar_db.models import BronzeCounter, BronzeEvent, OutboxEvent
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.backend import Reconciliation
from vibesoar_layers.bronze import (
    BronzeItem,
    BronzeWriter,
    HourDigest,
    canonical,
    hour_digest,
    hour_of,
    root_hash,
)
from vibesoar_layers.conformance.adapters import BackendAdapter
from vibesoar_layers.export import export_row, exported_hour_digest
from vibesoar_layers.sealing import BronzeSealWriter, ItemOutcome, record_outcomes
from vibesoar_layers.seals import seal_hour
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.layers.loader import NOTHING, BackendLoader, LoadState
from vibesoar_worker.layers.shipping import reconcile_once, ship_once, unshipped

from .conftest import REPORT_KEY, RecordingAdapter, Sessions, activate, items

CONFIDENTIAL_SOURCE = "sentinel"
"""A declared ``confidential`` source: shipped to a ``confidential`` backend."""
CID_SOURCE = "dlp-gateway"
"""A ``cid`` source: never leaves (LG8)."""


async def _write(sessions: Sessions, batch: Sequence[BronzeItem]) -> None:
    async with sessions() as session, session.begin():
        await BronzeWriter().write(session, batch)


async def _loaded(sessions: Sessions, owner: Sessions, adapter: RecordingAdapter) -> LoadState:
    await activate(owner, adapter)

    def find(backend_id: str) -> BackendAdapter | None:
        return adapter if backend_id == "fakelake" else None

    async def key() -> bytes | None:
        return REPORT_KEY

    state = await BackendLoader(sessions, adapters=find, report_key=key).refresh()
    assert state.backend is adapter.backend_
    return state


async def _shipped_counter(owner: Sessions, source: str) -> int:
    async with owner() as session:
        total = await session.scalar(
            select(func.coalesce(func.sum(BronzeCounter.shipped), 0)).where(
                BronzeCounter.source_id == source
            )
        )
    return int(total or 0)


async def test_builtin_ships_and_reconciles_nothing(sessions: Sessions) -> None:
    await _write(sessions, items(CONFIDENTIAL_SOURCE, 3))
    assert (await ship_once(sessions, NOTHING)).backend_id is None
    assert (await reconcile_once(sessions, NOTHING)).backend_id is None
    assert await unshipped(sessions, Classification.CONFIDENTIAL) == 3


async def test_ships_rows_within_the_cap_once_and_counts_them(
    sessions: Sessions, owner: Sessions
) -> None:
    """The cid rows are never shipped, never in the spool of a confidential backend."""
    adapter = RecordingAdapter()
    state = await _loaded(sessions, owner, adapter)
    await _write(sessions, items(CONFIDENTIAL_SOURCE, 3))
    await _write(sessions, items(CID_SOURCE, 2))

    outcome = await ship_once(sessions, state)
    assert (outcome.rows, outcome.failed, outcome.sources) == (3, 0, 1)
    assert {r.source_id for r in adapter.backend_.shipped} == {CONFIDENTIAL_SOURCE}
    assert all(r.classification is Classification.CONFIDENTIAL for r in adapter.backend_.shipped)
    assert await unshipped(sessions, Classification.CONFIDENTIAL) == 0
    assert await _shipped_counter(owner, CONFIDENTIAL_SOURCE) == 3

    again = await ship_once(sessions, state)
    assert again.rows == 0
    assert len(adapter.backend_.shipped) == 3
    async with owner() as session:
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        cid_waiting = await session.scalar(
            select(func.count())
            .select_from(BronzeEvent)
            .where(BronzeEvent.source_id == CID_SOURCE, BronzeEvent.shipped_at.is_(None))
        )
    assert cid_waiting == 2


async def test_an_outage_leaves_the_spool_and_the_intake_writes_on(
    sessions: Sessions, owner: Sessions
) -> None:
    adapter = RecordingAdapter()
    state = await _loaded(sessions, owner, adapter)
    adapter.backend_.down = True
    await _write(sessions, items(CONFIDENTIAL_SOURCE, 4))
    outcome = await ship_once(sessions, state)
    assert (outcome.rows, outcome.failed) == (0, 1)
    intake_never_notices = items(CONFIDENTIAL_SOURCE, 2)
    await _write(sessions, intake_never_notices)
    assert await unshipped(sessions, Classification.CONFIDENTIAL) == 6
    assert await _shipped_counter(owner, CONFIDENTIAL_SOURCE) == 0

    adapter.backend_.down = False
    assert (await ship_once(sessions, state)).rows == 6
    assert await unshipped(sessions, Classification.CONFIDENTIAL) == 0


async def test_a_tampered_row_is_never_shipped(sessions: Sessions, owner: Sessions) -> None:
    adapter = RecordingAdapter()
    state = await _loaded(sessions, owner, adapter)
    batch = items(CONFIDENTIAL_SOURCE, 2)
    await _write(sessions, batch)
    forged = canonical({"title": "something else"}).decode()
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        await session.execute(
            text("UPDATE bronze_events SET payload = :p, payload_bytes = :n WHERE id = :i"),
            {"p": forged, "n": len(forged.encode()), "i": batch[0].id},
        )
    outcome = await ship_once(sessions, state)
    assert (outcome.rows, outcome.integrity) == (1, 1)
    assert [r.id for r in adapter.backend_.shipped] == [batch[1].id]


async def test_reconcile_writes_one_audit_record_per_mismatched_hour(
    sessions: Sessions, owner: Sessions
) -> None:
    """The cid source never left, so only the confidential one is reconciled."""
    adapter = RecordingAdapter()
    state = await _loaded(sessions, owner, adapter)
    now = datetime.now(UTC)
    hour = hour_of(now) - timedelta(hours=2)
    for source in (CONFIDENTIAL_SOURCE, CID_SOURCE):
        await _write(sessions, items(source, 2, at=hour + timedelta(minutes=10)))
        async with sessions() as session, session.begin():
            await apply_system_scope(session)
            await seal_hour(session, source, hour)

    clean = await reconcile_once(sessions, state, now=now)
    assert (clean.matched, clean.mismatched) == (1, 0)
    assert adapter.backend_.reconciled == [CONFIDENTIAL_SOURCE]

    adapter.backend_.reconciliation = Reconciliation(
        "fakelake", CONFIDENTIAL_SOURCE, hour, 2, "a" * 64, 1, "b" * 64
    )
    found = await reconcile_once(sessions, state, now=now)
    assert (found.matched, found.mismatched) == (0, 1)
    async with owner() as session:
        events = (
            await session.scalars(
                select(OutboxEvent).where(OutboxEvent.event_type == AUDIT_RECONCILIATION_MISMATCH)
            )
        ).all()
    assert len(events) == 1
    assert events[0].aggregate_type == "layer_backend"
    assert events[0].payload == {
        "backendId": "fakelake",
        "sourceId": CONFIDENTIAL_SOURCE,
        "hour": hour.isoformat(),
        "sealCount": 2,
        "sealRootSha256": "a" * 64,
        "backendCount": 1,
        "backendRootSha256": "b" * 64,
    }


SEALED_SOURCE = "sentinel"
"""The source of the broker seals (ADR 0021 ND3, NB-026), whose outcome comes from
``bronze_outcomes``."""


def _candidates(count: int, *, start: int = 0) -> list[SealCandidate]:
    return [
        SealCandidate(
            event_kind="alert",
            occurred_at=datetime(2026, 11, 6, 8, 0, tzinfo=UTC) + timedelta(minutes=n),
            size=20,
            transport_id=f"nb026-alert-{n:04d}",
            entity_ids=("device:laptop-zh-0412",),
            payload={"severity": "high", "n": n},
        )
        for n in range(start, start + count)
    ]


def _oversize() -> SealCandidate:
    payload: dict[str, JsonValue] = {"blob": "x" * (70 * 1024)}
    return SealCandidate(
        event_kind="alert",
        occurred_at=datetime(2026, 11, 6, 8, 30, tzinfo=UTC),
        size=len(json.dumps(payload)),
        transport_id="nb026-alert-oversize",
        payload=payload,
        reject=TransportReject.OVERSIZE,
    )


def _writer(sessions: Sessions, at: datetime | None = None) -> BronzeSealWriter:
    clock = (lambda: at) if at is not None else None
    return BronzeSealWriter(
        sessions, item_id=signal_id, settings=BronzeSettings(enabled=True), clock=clock
    )


async def _seal(
    writer: BronzeSealWriter,
    items: Sequence[SealCandidate],
    step: BronzeStep = BronzeStep.INTAKE,
    request: str = "alerts",
) -> list[SealReceipt]:
    return await writer.seal(SealContext(SEALED_SOURCE, request, step, connector_version=2), items)


async def _decide(sessions: Sessions, receipts: Sequence[SealReceipt]) -> None:
    """The intake's outcomes: the first item rejected by the flow, the others emitted."""
    outcomes = [
        ItemOutcome(r.received_at, r.item_id, BronzeOutcome.EMITTED, BronzeStep.BUILTIN)
        if n
        else ItemOutcome(
            r.received_at,
            r.item_id,
            BronzeOutcome.REJECTED,
            BronzeStep.FLOW,
            reason="missing_title",
            flow_id="defender-xdr",
            flow_version=3,
        )
        for n, r in enumerate(receipts)
        if r.state is not SealState.REJECTED
    ]
    async with sessions() as session, session.begin():
        await record_outcomes(session, outcomes)


async def _db_now(owner: Sessions) -> datetime:
    async with owner() as session:
        found: datetime = (await session.execute(text("SELECT now()"))).scalar_one()
    return found


async def test_an_intake_seal_ships_with_the_outcome_the_intake_recorded(
    sessions: Sessions, owner: Sessions
) -> None:
    """What the lakehouse adapter makes of the rows: every row passes the export schema."""
    adapter = RecordingAdapter()
    state = await _loaded(sessions, owner, adapter)
    receipts = await _seal(_writer(sessions), _candidates(3))
    await _decide(sessions, receipts)

    outcome = await ship_once(sessions, state)
    assert (outcome.rows, outcome.waiting) == (3, 0)
    shipped = {r.id: r for r in adapter.backend_.shipped}
    assert set(shipped) == {r.item_id for r in receipts}
    first = shipped[receipts[0].item_id]
    assert (first.outcome, first.step, first.reason) == (
        BronzeOutcome.REJECTED,
        BronzeStep.FLOW,
        "missing_title",
    )
    assert (first.flow_id, first.flow_version) == ("defender-xdr", 3)
    assert {shipped[r.item_id].outcome for r in receipts[1:]} == {BronzeOutcome.EMITTED}
    exported = [export_row(r) for r in adapter.backend_.shipped]
    assert {e.outcome for e in exported} == {BronzeOutcome.EMITTED, BronzeOutcome.REJECTED}
    assert {e.connector_version for e in exported} == {2}
    assert await unshipped(sessions, Classification.CONFIDENTIAL) == 0


async def test_a_seal_awaiting_its_outcome_waits_and_holds_back_what_follows(
    sessions: Sessions, owner: Sessions
) -> None:
    """The pending batch is still running; a row never ships without its outcome."""
    adapter = RecordingAdapter()
    state = await _loaded(sessions, owner, adapter)
    writer = _writer(sessions)
    first = await _seal(writer, _candidates(2))
    await _decide(sessions, first)
    pending = await _seal(writer, _candidates(2, start=10))
    later = await _seal(writer, _candidates(2, start=20))
    await _decide(sessions, later)

    outcome = await ship_once(sessions, state)
    assert (outcome.rows, outcome.waiting) == (2, 1)
    assert {r.id for r in adapter.backend_.shipped} == {r.item_id for r in first}
    assert all(r.outcome is not None for r in adapter.backend_.shipped)
    assert await unshipped(sessions, Classification.CONFIDENTIAL) == 4

    await _decide(sessions, pending)
    outcome = await ship_once(sessions, state)
    assert (outcome.rows, outcome.waiting) == (4, 0)
    assert [r.id for r in adapter.backend_.shipped[2:]] == [
        r.id for r in sorted(adapter.backend_.shipped[2:], key=lambda r: (r.received_at, r.id))
    ]
    assert {r.id for r in adapter.backend_.shipped[2:]} == {r.item_id for r in (*pending, *later)}
    assert max(r.received_at for r in pending) < min(r.received_at for r in later)
    assert await unshipped(sessions, Classification.CONFIDENTIAL) == 0


async def test_request_and_shadow_seals_and_transport_rejects_never_leave(
    sessions: Sessions, owner: Sessions
) -> None:
    """The rows that stay hold nothing back; they are never marked shipped and stay in the
    built-in store only."""
    adapter = RecordingAdapter()
    state = await _loaded(sessions, owner, adapter)
    writer = _writer(sessions)
    answers = await _seal(writer, _candidates(2, start=30), BronzeStep.REQUEST, "alert_by_id")
    shadow = await _seal(writer, _candidates(2, start=40), BronzeStep.SHADOW)
    intake = await _seal(writer, [*_candidates(2, start=50), _oversize()])
    assert [r.state for r in intake].count(SealState.REJECTED) == 1
    await _decide(sessions, intake)

    outcome = await ship_once(sessions, state)
    assert (outcome.rows, outcome.waiting) == (2, 0)
    kept = {r.item_id for r in (*answers, *shadow)} | {
        r.item_id for r in intake if r.state is SealState.REJECTED
    }
    assert {r.id for r in adapter.backend_.shipped}.isdisjoint(kept)
    assert await unshipped(sessions, Classification.CONFIDENTIAL) == 0
    async with owner() as session:
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        home = await session.scalar(
            select(func.count())
            .select_from(BronzeEvent)
            .where(BronzeEvent.id.in_(kept), BronzeEvent.shipped_at.is_(None))
        )
    assert home == len(kept)
    assert (await ship_once(sessions, state)).rows == 0


async def test_a_seal_not_decided_by_the_end_of_its_day_never_leaves(
    sessions: Sessions, owner: Sessions
) -> None:
    """The orphan is held past midnight and read anew; the late one is decided now, after
    its deadline. The orphans hold nothing back."""
    adapter = RecordingAdapter()
    state = await _loaded(sessions, owner, adapter)
    two_days_ago = await _db_now(owner) - timedelta(days=2)
    old = _writer(sessions, two_days_ago)
    orphan = await _seal(old, _candidates(1, start=60))
    decided_late = await _seal(old, _candidates(1, start=70))
    fresh = await _seal(_writer(sessions), _candidates(2, start=80))
    await _decide(sessions, decided_late)
    await _decide(sessions, fresh)

    outcome = await ship_once(sessions, state)
    assert (outcome.rows, outcome.waiting) == (2, 0)
    assert {r.id for r in adapter.backend_.shipped} == {r.item_id for r in fresh}
    assert orphan[0].item_id not in {r.id for r in adapter.backend_.shipped}
    assert await unshipped(sessions, Classification.CONFIDENTIAL) == 0


async def test_the_exported_digest_of_an_hour_is_what_the_backend_holds_once_shipped(
    sessions: Sessions, owner: Sessions
) -> None:
    """``exported_hour_digest``: what a reconciliation compares the backend with when an
    hour holds rows that never leave; without broker seals it is the hour's own digest.
    The exported rows are the 3 decided intake seals and 2 legacy rows; the stored ones
    add the 2 request seals and the transport reject."""
    adapter = RecordingAdapter()
    state = await _loaded(sessions, owner, adapter)
    writer = _writer(sessions)
    await _seal(writer, _candidates(2, start=90), BronzeStep.REQUEST, "alert_by_id")
    intake = await _seal(writer, [*_candidates(3, start=95), _oversize()])
    await _decide(sessions, intake)
    legacy_rows = items(SEALED_SOURCE, 2, at=intake[0].received_at)
    await _write(sessions, legacy_rows)
    await ship_once(sessions, state)

    hour = hour_of(intake[0].received_at)
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        exported = await exported_hour_digest(session, SEALED_SOURCE, hour, datetime.now(UTC))
        stored = await hour_digest(session, SEALED_SOURCE, hour)
    shipped = [(r.id, r.payload_sha256) for r in adapter.backend_.shipped]
    assert exported == HourDigest(len(shipped), root_hash(shipped))
    assert exported.row_count == 5
    assert stored.row_count == 8


async def test_without_broker_seals_the_exported_digest_is_the_hours_own(
    sessions: Sessions,
) -> None:
    at = datetime.now(UTC) - timedelta(minutes=5)
    await _write(sessions, items(CONFIDENTIAL_SOURCE, 3, at=at))
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        exported = await exported_hour_digest(
            session, CONFIDENTIAL_SOURCE, hour_of(at), datetime.now(UTC)
        )
        assert exported == await hour_digest(session, CONFIDENTIAL_SOURCE, hour_of(at))
