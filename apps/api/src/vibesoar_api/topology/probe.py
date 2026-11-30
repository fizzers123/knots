"""Live health of the API's connectors (GP-011).

Nothing else in the API calls ``health()``: ``GET /connectors`` reports only what the
circuit breaker saw. The topology page needs the live state, so a read of it starts a
health check of every connector whose last check is older than ``PROBE_TTL_SECONDS``,
in parallel, and waits at most ``PROBE_WAIT_SECONDS`` for them. A check still running
then finishes in the background and the next read shows it. However often the page
polls, each connector is checked at most once per TTL and per API process.

The checks go through the runner, so they use its timeout, its circuit breaker and its
redactor: a failing product is ``down``, five failures in a row open the circuit, and a
health message never carries a credential.
"""

import asyncio
import time
import weakref
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from vibesoar_connector_sdk import ConnectorRegistry, ConnectorRunner, HealthReport
from vibesoar_contracts.enums import ConnectorState

PROBE_TTL_SECONDS = 15.0
PROBE_WAIT_SECONDS = 2.0

Clock = Callable[[], float]


@dataclass
class _ProbeState:
    started: dict[str, float] = field(default_factory=dict)
    running: dict[str, asyncio.Task[HealthReport]] = field(default_factory=dict)
    finished: dict[str, datetime] = field(default_factory=dict)
    """When the last check of each connector finished."""
    answered: dict[str, datetime] = field(default_factory=dict)
    """When the last check that the product answered ``ok`` finished."""


_states: "weakref.WeakKeyDictionary[ConnectorRegistry, _ProbeState]" = weakref.WeakKeyDictionary()


def _forget_when_done(
    state: _ProbeState, connector_id: str
) -> Callable[["asyncio.Task[HealthReport]"], None]:
    def done(task: "asyncio.Task[HealthReport]") -> None:
        state.running.pop(connector_id, None)
        answered = (
            not task.cancelled()
            and task.exception() is None
            and task.result().state is ConnectorState.OK
        )
        at = datetime.now(UTC)
        state.finished[connector_id] = at
        if answered:
            state.answered[connector_id] = at

    return done


async def _check(runner: ConnectorRunner) -> HealthReport:
    return await runner.health()


async def refresh(
    registry: ConnectorRegistry,
    *,
    ttl: float = PROBE_TTL_SECONDS,
    wait: float = PROBE_WAIT_SECONDS,
    clock: Clock = time.monotonic,
) -> None:
    """Start the due health checks of ``registry`` and wait up to ``wait`` seconds."""
    state = _states.setdefault(registry, _ProbeState())
    now = clock()
    for runner in registry.runners():
        connector_id = runner.connector_id
        if connector_id in state.running:
            continue
        if now - state.started.get(connector_id, float("-inf")) < ttl:
            continue
        state.started[connector_id] = now
        task: asyncio.Task[HealthReport] = asyncio.create_task(_check(runner))
        state.running[connector_id] = task
        task.add_done_callback(_forget_when_done(state, connector_id))
    pending = list(state.running.values())
    if pending:
        await asyncio.wait(pending, timeout=wait)


@dataclass(frozen=True)
class Check:
    finished_at: datetime
    """When the last health check finished, whatever its result."""
    answered_at: datetime | None
    """When the last check that the product answered ``ok`` finished."""


def last_check(registry: ConnectorRegistry, connector_id: str) -> Check | None:
    state = _states.get(registry)
    if state is None or connector_id not in state.finished:
        return None
    return Check(state.finished[connector_id], state.answered.get(connector_id))


def forget(registry: ConnectorRegistry) -> None:
    """Tests: check every connector again on the next read (the results so far stay)."""
    state = _states.get(registry)
    if state is not None:
        state.started.clear()
