"""A kernel call's round trip stays below 20 ms p95 on the scratch database (NB-013):
submit (insert and commit, ``NOTIFY``), the server's claim, a trivial answer (its update
and commit, ``NOTIFY``) and the client's read-back, with both listeners up, as one worker
calling another. A measurement stalled by other work on the shared server is taken
again, at most ``ATTEMPTS`` times in all."""

import asyncio
import math
import secrets
from typing import Final

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_layers.calls import (
    ANSWERS_CHANNEL,
    CALLS_CHANNEL,
    Answer,
    CallClient,
    CallServer,
    CallStatus,
    Notifications,
    PendingCall,
    listen_connect,
)

from .conftest import Sessions

pytestmark = pytest.mark.benchmark

ROUNDS: Final = 200
WARMUP: Final = 20
BUDGET_MS: Final = 20.0
ATTEMPTS: Final = 3
HOLDER: Final = "worker:knots-worker-1:7"


async def answer(call: PendingCall) -> Answer:
    return Answer(answer={"items": [call.params]}, refs=["sha256:ab"])


def p95(samples: list[float]) -> float:
    ordered = sorted(samples)
    return ordered[math.ceil(0.95 * len(ordered)) - 1]


async def test_a_call_round_trip_stays_below_20_ms_p95(
    engine: AsyncEngine, system: Sessions
) -> None:
    kernel_id = f"requests:bench-{secrets.token_hex(4)}"
    async with system() as session, session.begin():
        await session.execute(
            text("INSERT INTO kernel_leases (kernel_id, holder) VALUES (:k, :h)"),
            {"k": kernel_id, "h": HOLDER},
        )
    connect = listen_connect(engine)
    async with (
        Notifications(connect, CALLS_CHANNEL) as calls,
        Notifications(connect, ANSWERS_CHANNEL) as answers,
    ):
        assert await calls.wait_connected(5)
        assert await answers.wait_connected(5)
        server = CallServer(system, holder=HOLDER, calls=calls)
        client = CallClient(system, process="worker:knots-worker-2:9", answers=answers)
        stop = asyncio.Event()
        serving = asyncio.create_task(server.serve(kernel_id, answer, stop=stop))
        loop = asyncio.get_running_loop()
        measured = math.inf
        try:
            for _ in range(WARMUP):
                await client.submit(kernel_id, "query.user", {"userId": "user:a@corp.example"}, 5)
            for _ in range(ATTEMPTS):
                samples: list[float] = []
                for _ in range(ROUNDS):
                    started = loop.time()
                    result = await client.submit(
                        kernel_id, "query.user", {"userId": "user:a@corp.example"}, 5
                    )
                    samples.append((loop.time() - started) * 1000)
                    assert result.status is CallStatus.ANSWERED
                measured = min(measured, p95(samples))
                print(f"kernel call round trip p95 {p95(samples):.2f} ms")  # noqa: T201 - the benchmark figure
                if measured < BUDGET_MS:
                    break
        finally:
            stop.set()
            await asyncio.wait_for(serving, 5)
    assert measured < BUDGET_MS
