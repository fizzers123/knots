"""Sealing stays within LY-011's budget (NB-012): the broker's seal of a tick plus the
outcome write the intake makes later add at most 50 ms (p95) to a batch of 500 items of
3 KiB, and at most 200 ms to one of 2,000, against Bronze off (no Bronze write at all).

What is timed, per batch of fresh items:

- the seal: ``Sealer.seal`` over ``BronzeSealWriter.seal``, its whole transaction (system
  scope, the database clock, the day's de-duplication lookup, the insert, the counters)
  **and its commit**, since the seal must be durable before an item is delivered;
- the outcomes: ``record_outcomes`` for every item, the statement only, as it runs in the
  intake's batch transaction, whose commit the batch pays anyway.

Building the candidates (the record mapping and ``ConnectorEvent`` validation) is not
timed: the declarative read does it today too. The day's partition is in its steady
state (a busy source's morning, 20,000 items, analysed), as in
``apps/worker/tests/signal_intake/test_bronze_latency.py``. Metadata-only seals (Bronze
off on the notebook path) are measured and printed too (``-s``). A measurement stalled by
other work on the shared server is taken again, at most ``ATTEMPTS`` times in all.
"""

import gc
import math
import os
import secrets
import time
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import JsonValue
from sqlalchemy import text

from vibesoar_connector_sdk.broker import SealCandidate, SealContext, Sealer
from vibesoar_connector_sdk.broker.seal import event_candidate, payload_size
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_layers.sealing import BronzeSealWriter, ItemOutcome, record_outcomes
from vibesoar_layers.settings import BronzeSettings

from .conftest import Sessions
from .test_sealing import EVENT_RECORD, item_id

pytestmark = pytest.mark.benchmark

ITEM_BYTES = 3 * 1024
PREFILL = 20_000
ATTEMPTS = 3


def batch(size: int) -> list[SealCandidate]:
    at = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=1)
    built: list[SealCandidate] = []
    for _ in range(size):
        body: dict[str, JsonValue] = {
            "title": "credential stealer on LAPTOP-ZH-0412",
            "severity": "high",
            "device": {"name": "laptop-zh-0412", "ip": "198.51.100.12"},
            "pad": "",
        }
        body["pad"] = "x" * max(0, ITEM_BYTES - payload_size(body))
        record: dict[str, JsonValue] = {
            **body,
            "@knots.event": {
                "id": f"da{secrets.token_hex(16)}",
                "kind": "alert",
                "occurredAt": at.isoformat(),
                "entityIds": ["device:laptop-zh-0412"],
            },
        }
        candidate, event = event_candidate(EVENT_RECORD, record)
        assert event is not None
        built.append(candidate)
    return built


async def timed(sealer: Sealer, sessions: Sessions, context: SealContext, size: int) -> float:
    """The seal (committed) plus the outcome statement, in seconds."""
    candidates = batch(size)
    gc.disable()
    try:
        started = time.perf_counter()
        receipts = await sealer.seal(context, candidates)
        sealed = time.perf_counter() - started
        outcomes = [
            ItemOutcome(r.received_at, r.item_id, BronzeOutcome.EMITTED, BronzeStep.BUILTIN)
            for r in receipts
        ]
        async with sessions() as session, session.begin():
            started = time.perf_counter()
            await record_outcomes(session, outcomes)
            decided = time.perf_counter() - started
    finally:
        gc.enable()
    assert len(receipts) == size
    return sealed + decided


def p95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def ms(value: float) -> str:
    return f"{value * 1000:.1f} ms"


def sealers(sessions: Sessions) -> dict[bool, Sealer]:
    return {
        enabled: Sealer(
            BronzeSealWriter(sessions, item_id=item_id, settings=BronzeSettings(enabled=enabled))
        )
        for enabled in (True, False)
    }


async def prepare(owner: Sessions, sessions: Sessions, context: SealContext) -> dict[bool, Sealer]:
    """Ten batches stand for the day so far; ``ANALYZE`` does what autovacuum does."""
    found = sealers(sessions)
    for _ in range(10):
        await timed(found[True], sessions, context, PREFILL // 10)
    async with owner() as session, session.begin():
        await session.execute(text("ANALYZE bronze_events"))
        await session.execute(text("ANALYZE bronze_outcomes"))
    return found


@pytest.mark.parametrize(("size", "rounds", "budget"), [(500, 30, 0.050), (2000, 12, 0.200)])
async def test_sealing_and_the_outcomes_stay_within_ly011s_budget(
    owner: Sessions, sessions: Sessions, source: str, size: int, rounds: int, budget: float
) -> None:
    """The first two rounds warm up connections and caches."""
    context = SealContext(source, "alerts", BronzeStep.INTAKE, connector_version=1)
    found = await prepare(owner, sessions, context)
    for enabled in (True, False, True, False):
        await timed(found[enabled], sessions, context, size)
    measured: list[float] = []
    for attempt in range(1, ATTEMPTS + 1):
        added: list[float] = []
        metadata: list[float] = []
        for index in range(rounds):
            order = (True, False) if index % 2 == 0 else (False, True)
            for enabled in order:
                (added if enabled else metadata).append(
                    await timed(found[enabled], sessions, context, size)
                )
        median = sorted(added)[len(added) // 2]
        print(  # noqa: T201 - the benchmark's figures
            f"\nseal latency, {size} items of 3 KiB, attempt {attempt}: seal plus outcomes "
            f"p95 {ms(p95(added))} (median {ms(median)}, budget {ms(budget)}); "
            f"metadata-only seals p95 {ms(p95(metadata))}"
        )
        measured.append(p95(added))
        if measured[-1] <= budget:
            break
    load = f"load {os.getloadavg()[0]:.1f} on {os.cpu_count()} CPUs"
    assert min(measured) <= budget, ([ms(m) for m in measured], load)
    async with owner() as session:
        stored = await session.scalar(
            text("SELECT count(*) FROM bronze_events WHERE source_id = :s AND payload IS NOT NULL"),
            {"s": source},
        )
    assert stored == PREFILL + size * (2 + rounds * len(measured))
