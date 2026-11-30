"""The reconciler loop retries transient errors and never exits on an error.

The pass itself is replaced by a stub: these tests are about the loop, the pass has its
own tests. The engine never connects (a session without statements opens no connection).
"""

import asyncio
from collections.abc import AsyncIterator
from contextlib import suppress
from datetime import datetime

import psycopg
import pytest
from prometheus_client import REGISTRY
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine

from vibesoar_api.activity.resilience import RetryPolicy
from vibesoar_api.identity import reconciler
from vibesoar_api.identity.reconciler import ReconcileReport, run_forever, run_once

FAST = RetryPolicy(attempts=3, base_seconds=0.001, cap_seconds=0.002)


def _db_error(error: psycopg.Error) -> DBAPIError:
    wrapped = DBAPIError.instance("SELECT 1", {}, error, psycopg.Error)
    assert isinstance(wrapped, DBAPIError)
    return wrapped


def _sample(name: str, labels: dict[str, str] | None = None) -> float:
    return REGISTRY.get_sample_value(name, labels or {}) or 0.0


@pytest.fixture
async def engine() -> AsyncIterator[AsyncEngine]:
    engine = create_async_engine("postgresql+psycopg://nobody@127.0.0.1:9/never")
    yield engine
    await engine.dispose()


def _stub(monkeypatch: pytest.MonkeyPatch, errors: list[BaseException]) -> list[int]:
    """Each pass raises the next error, then passes report ``implemented: 1``."""
    calls: list[int] = []

    async def fake(_session: AsyncSession, _now: datetime) -> ReconcileReport:
        calls.append(1)
        if errors:
            raise errors.pop(0)
        report = ReconcileReport()
        report.add("implemented")
        return report

    monkeypatch.setattr(reconciler, "reconcile", fake)
    return calls


async def test_deadlock_runs_the_pass_again(
    engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _stub(monkeypatch, [_db_error(psycopg.errors.DeadlockDetected("injected"))])
    name = "vibesoar_identity_reconciler_retries_total"
    before = _sample(name, {"reason": "deadlock"})
    report = await run_once(engine, retry=FAST)
    assert report.counts == {"implemented": 1}
    assert len(calls) == 2
    assert _sample(name, {"reason": "deadlock"}) == before + 1


async def test_other_errors_are_not_retried(
    engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _stub(monkeypatch, [_db_error(psycopg.errors.CheckViolation("injected"))])
    with pytest.raises(DBAPIError):
        await run_once(engine, retry=FAST)
    assert len(calls) == 1


async def test_loop_survives_failed_passes(
    engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lost connections beyond the retries and a bug: the loop logs, backs off, goes on.
    It calls at least 3 attempts, the bug, then healthy passes."""
    lost = [_db_error(psycopg.OperationalError("the connection is closed")) for _ in range(3)]
    calls = _stub(monkeypatch, [*lost, RuntimeError("bug")])
    name = "vibesoar_identity_reconciler_failed_passes_total"
    before = _sample(name)
    task = asyncio.create_task(run_forever(engine, interval_seconds=0.001, retry=FAST))
    try:
        for _ in range(400):
            if len(calls) >= 6:
                break
            assert not task.done(), "the reconciler exited"
            await asyncio.sleep(0.01)
        assert not task.done()
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
    assert len(calls) >= 6
    assert _sample(name) == before + 2
