"""The broker's seals in Bronze (ND3, NB-012), as ``app_rw`` under row level security:
``BronzeSealWriter`` behind the SDK's ``Sealer``, and the outcomes written later.

Every candidate is built by the SDK's own transport checks (``event_candidate``) from
records with marker values; the autouse log fixture fails a test that logs one.
"""

import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

import pytest
from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from vibesoar_connector_sdk.broker import (
    Collected,
    SealCandidate,
    SealContext,
    Sealer,
    SealFailedError,
    SealReceipt,
    SealState,
    TransportReject,
)
from vibesoar_connector_sdk.broker.seal import MAX_DEPTH, event_candidate, raw_candidate
from vibesoar_connector_sdk.plan import FromMapping, PointerMapping, RecordMapping, RecordTarget
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import (
    AUDIT_BRONZE_BUDGET_EXCEEDED,
    MAX_ITEM_BYTES,
    BronzeOutcome,
    BronzeStep,
)
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import apply_system_scope, system_sessions
from vibesoar_layers import retention
from vibesoar_layers.backend import Window
from vibesoar_layers.bronze import canonical, hour_of, payload_sha256, read_batches
from vibesoar_layers.sealing import (
    STAND_IN,
    BronzeSealWriter,
    ItemOutcome,
    SealWriteError,
    record_outcomes,
)
from vibesoar_layers.seals import seal_hour, verify
from vibesoar_layers.settings import BronzeSettings

from .conftest import MARKERS, Sessions, hours_ago, payload
from .test_store import events

NAMESPACE: Final = uuid.UUID("0f6e9a52-2f0c-4c4b-9d0e-6a2c1b7e5d11")
EVENT_RECORD: Final = RecordMapping(
    target=RecordTarget.EVENT,
    fields={
        "id": PointerMapping(pointer="/@knots.event/id"),
        "kind": PointerMapping(pointer="/@knots.event/kind"),
        "occurredAt": PointerMapping(pointer="/@knots.event/occurredAt"),
        "entityIds": PointerMapping(pointer="/@knots.event/entityIds"),
        "payload": FromMapping(pointer="", drop=("/@knots.event",)),
    },
)
OCCURRED: Final = datetime(2026, 11, 6, 8, 0, tzinfo=UTC)
MIB: Final = 1024**2


def item_id(source_id: str, transport_id: str) -> uuid.UUID:
    """As ``vibesoar_worker.detection.store.signal_id``, in a namespace of these tests."""
    return uuid.uuid5(NAMESPACE, f"{source_id}\n{transport_id}")


def record(
    number: int, transport_id: str | None = None, **extra: JsonValue
) -> dict[str, JsonValue]:
    return {
        **payload(),
        **extra,
        "@knots.event": {
            "id": transport_id or f"MARKER-TRANSPORT-{number}",
            "kind": "alert",
            "occurredAt": OCCURRED.isoformat(),
            "entityIds": ["user:marker.person@corp.example"],
        },
    }


def candidate(number: int, **extra: JsonValue) -> SealCandidate:
    built, _ = event_candidate(EVENT_RECORD, record(number, None, **extra))
    return built


def writer(
    sessions: Sessions,
    *,
    enabled: bool = True,
    budget: int = 2 * 1024**3,
    clock: Callable[[], datetime] | None = None,
) -> BronzeSealWriter:
    settings = BronzeSettings(enabled=enabled, max_bytes_per_source_day=budget)
    return BronzeSealWriter(sessions, item_id=item_id, settings=settings, clock=clock)


def context(
    source: str, step: BronzeStep = BronzeStep.INTAKE, *, testing: bool = False
) -> SealContext:
    return SealContext(source, "alerts", step, connector_version=4, testing=testing)


@dataclass(frozen=True)
class Row:
    id: uuid.UUID
    received_at: datetime
    step: str
    outcome: str | None
    request_name: str | None
    connector_version: int | None
    transport_id: str
    event_kind: str
    occurred_at: datetime
    entity_ids: list[str]
    payload: str | None
    payload_bytes: int
    payload_sha256: str
    payload_dropped: str | None
    reason: str | None
    classification: str
    testing: bool


async def rows(owner: Sessions, source: str) -> list[Row]:
    async with owner() as session:
        found = await session.execute(
            text(
                "SELECT id, received_at, step, outcome, request_name, connector_version, "
                "transport_id, event_kind, occurred_at, entity_ids, payload, payload_bytes, "
                "payload_sha256, payload_dropped, reason, classification, testing "
                "FROM bronze_events WHERE source_id = :s ORDER BY received_at, id"
            ),
            {"s": source},
        )
        return [Row(*r) for r in found]


async def seal(
    sink: BronzeSealWriter, ctx: SealContext, candidates: Sequence[SealCandidate]
) -> tuple[SealReceipt, ...]:
    """Through the SDK's ``Sealer``: every receipt checked against its candidate."""
    return await Sealer(sink).seal(ctx, candidates)


def no_markers(found: Sequence[Row]) -> None:
    """A metadata-only seal holds no value: neither its payload nor anything of it."""
    shown = repr([(r.payload, r.event_kind, r.reason) for r in found])
    assert not [m for m in MARKERS if m in shown]


async def test_every_item_is_stored_with_its_hash_and_no_outcome(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """The source is undeclared, so the seal carries the highest ceiling. The stored payload is
    the event's, and both seals of the batch share one commit."""
    receipts = await seal(writer(sessions), context(source), [candidate(1), candidate(2)])
    stored = {r.transport_id: r for r in await rows(owner, source)}
    assert [r.state for r in receipts] == [SealState.STORED, SealState.STORED]
    first = stored["MARKER-TRANSPORT-1"]
    assert first.id == item_id(source, "MARKER-TRANSPORT-1") == receipts[0].item_id
    assert first.received_at == receipts[0].received_at
    assert (first.step, first.outcome, first.request_name) == ("intake", None, "alerts")
    assert first.connector_version == 4
    assert first.classification == Classification.CID.value
    assert (first.event_kind, first.occurred_at) == ("alert", OCCURRED)
    assert first.entity_ids == ["user:marker.person@corp.example"]
    assert first.payload == canonical(payload()).decode()
    assert first.payload_sha256 == payload_sha256(payload()) == receipts[0].sha256
    assert first.payload_bytes == len(canonical(payload())) == receipts[0].size
    assert (first.payload_dropped, first.reason, first.testing) == (None, None, False)
    assert stored["MARKER-TRANSPORT-2"].received_at == first.received_at


async def test_the_seal_is_committed_before_the_receipt(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """Another connection sees what was sealed."""
    (receipt,) = await seal(writer(sessions), context(source), [candidate(1)])
    async with owner() as session:
        found = await session.scalar(
            text("SELECT count(*) FROM bronze_events WHERE id = :i AND received_at = :r"),
            {"i": receipt.item_id, "r": receipt.received_at},
        )
    assert found == 1


async def test_transport_rejects_are_sealed_with_hash_size_and_reason_only(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """A receipt names the true size; the schema stand-in is keyed by its hash."""
    deep: JsonValue = "MARKER-PAYLOAD"
    for _ in range(MAX_DEPTH):
        deep = {"n": deep}
    unmapped, _ = event_candidate(EVENT_RECORD, {"title": "MARKER-TITLE"})
    candidates = [
        candidate(1, pad="x" * MAX_ITEM_BYTES),
        candidate(2, deep=deep),
        unmapped,
    ]
    assert [c.reject for c in candidates] == [
        TransportReject.OVERSIZE,
        TransportReject.TOO_DEEP,
        TransportReject.TRANSPORT_SCHEMA,
    ]
    receipts = await seal(writer(sessions), context(source), candidates)
    assert [r.state for r in receipts] == [SealState.REJECTED] * 3
    assert receipts[0].size == candidates[0].size > MAX_ITEM_BYTES
    stored = {r.reason: r for r in await rows(owner, source)}
    assert set(stored) == {"oversize", "too_deep", "transport_schema"}
    for row, cand, rec in zip(
        (stored["oversize"], stored["too_deep"], stored["transport_schema"]),
        candidates,
        receipts,
        strict=True,
    ):
        assert row.payload is None
        assert row.payload_dropped is None
        assert row.outcome is None
        assert row.payload_sha256 == payload_sha256(cand.payload) == rec.sha256
        assert row.payload_bytes == min(cand.size, MAX_ITEM_BYTES)
    schema = stored["transport_schema"]
    assert schema.transport_id == STAND_IN + receipts[2].sha256
    assert schema.event_kind == "unmapped"
    assert schema.id == item_id(source, schema.transport_id)
    no_markers(list(stored.values()))


async def test_with_bronze_off_every_item_still_gets_a_metadata_only_seal(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    candidates = [candidate(1), candidate(2), candidate(3, pad="x" * MAX_ITEM_BYTES)]
    sink = writer(sessions, enabled=False)
    assert not sink.enabled
    receipts = await seal(sink, context(source), candidates)
    assert [r.state for r in receipts] == [
        SealState.METADATA_ONLY,
        SealState.METADATA_ONLY,
        SealState.REJECTED,
    ]
    stored = await rows(owner, source)
    assert len(stored) == 3
    assert all(r.payload is None and r.payload_dropped is None for r in stored)
    assert {r.payload_sha256 for r in stored} == {r.sha256 for r in receipts}
    assert all(r.payload_bytes > 0 for r in stored)
    no_markers(stored)


async def test_an_item_no_row_can_hold_is_a_metadata_only_seal(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """The row keeps the exact item id."""
    long_id = "MARKER-TRANSPORT-" + "9" * 230
    oversized, _ = event_candidate(EVENT_RECORD, record(1, transport_id=long_id))
    (receipt,) = await seal(writer(sessions), context(source), [oversized])
    (row,) = await rows(owner, source)
    assert receipt.state is SealState.METADATA_ONLY
    assert row.id == item_id(source, long_id)
    assert row.transport_id.startswith(STAND_IN)
    assert row.payload is None


async def test_a_reread_is_sealed_once_per_day_and_hash_and_step(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """The same id with another payload is stored again; a candidate's read is its own row."""
    sink = writer(sessions)
    first = await seal(sink, context(source), [candidate(1), candidate(2)])
    again = await seal(sink, context(source), [candidate(1), candidate(2, score=12)])
    assert again[0].state is SealState.DUPLICATE
    assert (again[0].item_id, again[0].received_at) == (first[0].item_id, first[0].received_at)
    assert again[1].state is SealState.STORED
    assert again[1].item_id == first[1].item_id
    assert again[1].received_at > first[1].received_at
    shadow = await seal(sink, context(source, BronzeStep.SHADOW), [candidate(1)])
    assert shadow[0].state is SealState.STORED
    stored = await rows(owner, source)
    assert len(stored) == 4
    assert sorted(r.step for r in stored) == ["intake", "intake", "intake", "shadow"]


async def test_one_call_seals_every_item_even_an_id_twice(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    candidates = [candidate(1), candidate(1), candidate(1, score=3)]
    receipts = await seal(writer(sessions), context(source), candidates)
    assert [r.state for r in receipts] == [
        SealState.STORED,
        SealState.DUPLICATE,
        SealState.STORED,
    ]
    assert receipts[1].received_at == receipts[0].received_at
    assert receipts[2].received_at == receipts[0].received_at + timedelta(microseconds=1)
    assert len(await rows(owner, source)) == 2


async def test_a_real_read_after_a_testing_copy_is_sealed_again_and_outlives_the_copy(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """NB-037b: a canary's testing tick seals a real event first (a ``testing`` copy, kept
    2 days), then the scheduled read reads it. The read is a real seal of its own, never a
    duplicate of the copy, and stays when ``bronze_purge`` drops the copy."""
    three = datetime.now(UTC) - timedelta(days=3)
    sink = writer(sessions, clock=lambda: three)
    copy = await seal(sink, context(source, testing=True), [candidate(1)])
    later = writer(sessions, clock=lambda: three + timedelta(minutes=5))
    real = await seal(later, context(source), [candidate(1)])
    assert copy[0].state is SealState.STORED
    assert real[0].state is SealState.STORED, "not a duplicate of the testing copy"
    assert real[0].item_id == copy[0].item_id
    assert real[0].received_at > copy[0].received_at
    stored = await rows(owner, source)
    assert [(r.testing, r.received_at) for r in stored] == [
        (True, copy[0].received_at),
        (False, real[0].received_at),
    ]
    async with sessions() as session, session.begin():
        report = await retention.purge(session, settings=BronzeSettings())
    assert [(d.purged, d.testing) for d in report.days if d.source_id == source] == [(0, 1)]
    [kept] = await rows(owner, source)
    assert (kept.id, kept.received_at, kept.testing) == (
        real[0].item_id,
        real[0].received_at,
        False,
    )
    assert kept.payload_sha256 == real[0].sha256


async def test_a_testing_copy_after_a_real_read_is_its_own_row(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """The reverse order: the real read first, then the canary's testing tick. Both rows
    are written; a second read of each kind is still a duplicate of its own row."""
    sink = writer(sessions)
    real = await seal(sink, context(source), [candidate(1)])
    copy = await seal(sink, context(source, testing=True), [candidate(1)])
    assert (real[0].state, copy[0].state) == (SealState.STORED, SealState.STORED)
    assert copy[0].item_id == real[0].item_id
    assert copy[0].received_at > real[0].received_at
    real_again = await seal(sink, context(source), [candidate(1)])
    copy_again = await seal(sink, context(source, testing=True), [candidate(1)])
    assert (real_again[0].state, real_again[0].received_at) == (
        SealState.DUPLICATE,
        real[0].received_at,
    )
    assert (copy_again[0].state, copy_again[0].received_at) == (
        SealState.DUPLICATE,
        copy[0].received_at,
    )
    assert [r.testing for r in await rows(owner, source)] == [False, True]


async def test_the_byte_budget_applies_unchanged(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """Twenty candidates of 60 kB: about 1.2 MiB."""
    big = [candidate(n, pad="x" * 60_000) for n in range(20)]
    receipts = await seal(writer(sessions, budget=MIB), context(source), big)
    states = [r.state for r in receipts]
    assert SealState.STORED in states
    assert SealState.BUDGET in states
    stored = await rows(owner, source)
    dropped = [r for r in stored if r.payload_dropped == "budget"]
    assert len(dropped) == states.count(SealState.BUDGET)
    assert all(r.payload is None and r.payload_sha256 for r in dropped)
    assert sum(r.payload_bytes for r in stored if r.payload is not None) <= MIB
    (event,) = await events(owner, AUDIT_BRONZE_BUDGET_EXCEEDED, f"{source}:")
    assert event["dropped"] == len(dropped)
    async with owner() as session:
        counted = await session.scalar(
            text("SELECT sum(stored) FROM bronze_counters WHERE source_id = :s"), {"s": source}
        )
    assert counted == 20


async def test_a_requests_item_without_an_id_is_keyed_by_its_hash(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    raw, _ = raw_candidate("device", {"osPlatform": "Windows", "note": "MARKER-PAYLOAD"})
    ctx = SealContext(source, "query", BronzeStep.REQUEST)
    (receipt,) = await seal(writer(sessions), ctx, [raw])
    (row,) = await rows(owner, source)
    assert (row.step, row.request_name, row.event_kind) == ("request", "query", "device")
    assert row.transport_id == STAND_IN + receipt.sha256
    assert row.occurred_at == row.received_at


async def test_an_excluded_source_is_never_sealed(sessions: Sessions) -> None:
    with pytest.raises(SealWriteError, match="excluded_source"):
        await writer(sessions).seal(context("portal"), [candidate(1)])
    with pytest.raises(SealFailedError, match="portal: alerts: seal_failed"):
        await seal(writer(sessions), context("portal"), [candidate(1)])


async def test_a_seal_into_a_sealed_hour_fails_and_writes_nothing(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    moment = hours_ago(3)
    await seal(writer(sessions, clock=lambda: moment), context(source), [candidate(1)])
    async with sessions() as session, session.begin():
        await seal_hour(session, source, hour_of(moment))
    late = writer(sessions, clock=lambda: moment + timedelta(minutes=1))
    with pytest.raises(SealWriteError, match="hour_sealed"):
        await late.seal(context(source), [candidate(2)])
    assert len(await rows(owner, source)) == 1


async def test_a_database_failure_fails_the_call_with_seal_failed(database_url: str) -> None:
    engine = async_engine(database_url.replace("vibesoar_test_", "vibesoar_absent_"))
    try:
        sink = writer(system_sessions(engine))
        with pytest.raises(SealFailedError):
            await seal(sink, context("defender-xdr"), [candidate(1)])
    finally:
        await engine.dispose()


async def test_the_sealer_delivers_only_what_the_sink_sealed(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """The broker's path after paging: a collected page, sealed, then returned."""
    collected = Collected(
        items=[record(1), record(2, pad="x" * MAX_ITEM_BYTES), record(3)], pages=1
    )
    read = await Sealer(writer(sessions)).seal_collected(
        context(source), collected, Sealer(writer(sessions)).events(EVENT_RECORD)
    )
    assert [e.id for e in read.value] == ["MARKER-TRANSPORT-1", "MARKER-TRANSPORT-3"]
    assert read.sealed.rejects() == {"oversize": 1}
    stored = await rows(owner, source)
    assert {r.id for r in stored} == read.sealed.ids()
    assert {(e.item_id, e.received_at) for e in read.sealed.delivered()} <= {
        (r.id, r.received_at) for r in stored
    }


async def test_the_intake_writes_each_outcome_once(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    emitted, ignored = await seal(writer(sessions), context(source), [candidate(1), candidate(2)])
    outcomes = [
        ItemOutcome(
            emitted.received_at, emitted.item_id, BronzeOutcome.EMITTED, BronzeStep.BUILTIN
        ),
        ItemOutcome(
            ignored.received_at,
            ignored.item_id,
            BronzeOutcome.REJECTED,
            BronzeStep.FLOW,
            reason="schema",
            flow_id="defender-xdr",
            flow_version=2,
        ),
    ]
    async with sessions() as session, session.begin():
        assert await record_outcomes(session, outcomes) == 2
    async with owner() as session:
        found = (
            await session.execute(
                text(
                    "SELECT item_id, outcome, reason, step, flow_id, flow_version "
                    "FROM bronze_outcomes WHERE item_id = ANY(:ids) ORDER BY outcome"
                ),
                {"ids": [emitted.item_id, ignored.item_id]},
            )
        ).all()
    assert [tuple(r) for r in found] == [
        (emitted.item_id, "emitted", None, "builtin", None, None),
        (ignored.item_id, "rejected", "schema", "flow", "defender-xdr", 2),
    ]
    with pytest.raises(DBAPIError):
        async with sessions() as session, session.begin():
            await record_outcomes(session, outcomes[:1])


async def test_only_a_sealed_intake_item_takes_an_outcome(sessions: Sessions, source: str) -> None:
    ctx = SealContext(source, "query", BronzeStep.REQUEST)
    (answer,) = await seal(writer(sessions), ctx, [candidate(1)])
    outcome = ItemOutcome(
        answer.received_at, answer.item_id, BronzeOutcome.EMITTED, BronzeStep.BUILTIN
    )
    with pytest.raises(DBAPIError):
        async with sessions() as session, session.begin():
            await record_outcomes(session, [outcome])


def test_an_outcome_is_decided_by_a_decider() -> None:
    at = datetime.now(UTC)
    with pytest.raises(ValueError, match="decided by"):
        ItemOutcome(at, uuid.uuid4(), BronzeOutcome.EMITTED, BronzeStep.INTAKE)
    with pytest.raises(ValueError, match="transport reject"):
        ItemOutcome(at, uuid.uuid4(), BronzeOutcome.REJECTED, BronzeStep.BUILTIN, reason="oversize")


async def test_broker_rows_are_in_the_hourly_seal(sessions: Sessions, source: str) -> None:
    moment = hours_ago(3)
    sink = writer(sessions, clock=lambda: moment)
    await seal(sink, context(source), [candidate(1), candidate(2, pad="x" * MAX_ITEM_BYTES)])
    async with sessions() as session, session.begin():
        result = await seal_hour(session, source, hour_of(moment))
    assert result.row_count == 2
    async with sessions() as session, session.begin():
        report = await verify(
            session, hour_of(moment), hour_of(moment) + timedelta(hours=1), sources=[source]
        )
    assert (report.intact, report.failed) == (1, 0)


async def test_read_back_gives_intake_seals_with_their_outcomes_and_nothing_else(
    sessions: Sessions, source: str
) -> None:
    """A replay or a reprocess reads the batches of the intake, as on the legacy path: an
    intake seal with the outcome the intake recorded; never a request or shadow seal, never
    a transport reject. The later request and shadow seals make no batch."""
    moment = hours_ago(1)
    sink = writer(sessions, clock=lambda: moment)
    rejected, emitted = await seal(sink, context(source), [candidate(1), candidate(2)])
    await seal(sink, context(source), [candidate(3, blob="x" * (MAX_ITEM_BYTES + 1))])
    later = hours_ago(1) + timedelta(seconds=5)
    await seal(
        writer(sessions, clock=lambda: later), context(source, BronzeStep.REQUEST), [candidate(4)]
    )
    await seal(
        writer(sessions, clock=lambda: later), context(source, BronzeStep.SHADOW), [candidate(5)]
    )
    outcomes = [
        ItemOutcome(
            rejected.received_at,
            rejected.item_id,
            BronzeOutcome.REJECTED,
            BronzeStep.FLOW,
            reason="schema",
            flow_id="defender-xdr",
            flow_version=2,
        ),
        ItemOutcome(
            emitted.received_at, emitted.item_id, BronzeOutcome.EMITTED, BronzeStep.BUILTIN
        ),
    ]
    async with sessions() as session, session.begin():
        await record_outcomes(session, outcomes)
    window = Window(moment - timedelta(minutes=1), later + timedelta(minutes=1))
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        batches = [b async for b in read_batches(session, source, window, 10)]
    found = {r.id: r for b in batches for r in b.rows}
    assert set(found) == {rejected.item_id, emitted.item_id}
    first = found[rejected.item_id]
    assert (first.outcome, first.step, first.reason) == (
        BronzeOutcome.REJECTED,
        BronzeStep.FLOW,
        "schema",
    )
    assert (first.flow_id, first.flow_version, first.connector_version) == ("defender-xdr", 2, 4)
    assert found[emitted.item_id].outcome is BronzeOutcome.EMITTED
    assert len(batches) == 1


async def test_read_back_keeps_an_intake_seal_still_awaiting_its_outcome(
    sessions: Sessions, source: str
) -> None:
    moment = hours_ago(1)
    (waiting,) = await seal(writer(sessions, clock=lambda: moment), context(source), [candidate(1)])
    window = Window(moment - timedelta(minutes=1), moment + timedelta(minutes=1))
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        [batch] = [b async for b in read_batches(session, source, window, 10)]
    [row] = batch.rows
    assert (row.id, row.outcome, row.step) == (waiting.item_id, None, BronzeStep.INTAKE)
