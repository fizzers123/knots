from datetime import UTC, datetime

import pytest

from vibesoar_connector_sdk import BreakerState, CircuitBreaker
from vibesoar_contracts.enums import Capability, ConnectorState
from vibesoar_contracts.platform import ConnectorStatus


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def state(cb: CircuitBreaker) -> BreakerState:
    """Read through a function so mypy does not narrow the property between calls."""
    return cb.state


def breaker(clock: FakeClock) -> CircuitBreaker:
    return CircuitBreaker(failure_threshold=3, reset_timeout_seconds=30, clock=clock)


def test_opens_after_threshold_and_half_opens_after_timeout() -> None:
    clock = FakeClock()
    cb = breaker(clock)
    for _ in range(2):
        cb.record_failure("boom")
    assert state(cb) is BreakerState.CLOSED
    assert cb.connector_state() is ConnectorState.DEGRADED
    cb.record_failure("boom")
    assert state(cb) is BreakerState.OPEN
    assert not cb.allow()
    assert cb.connector_state() is ConnectorState.CIRCUIT_OPEN

    clock.now += 30
    assert state(cb) is BreakerState.HALF_OPEN
    assert cb.allow()
    assert not cb.allow(), "only one trial call in half-open"
    cb.record_success()
    assert state(cb) is BreakerState.CLOSED
    assert cb.connector_state() is ConnectorState.OK


def test_failed_trial_opens_again() -> None:
    clock = FakeClock()
    cb = breaker(clock)
    for _ in range(3):
        cb.record_failure("boom")
    clock.now += 31
    assert cb.allow()
    cb.record_failure("still down")
    assert state(cb) is BreakerState.OPEN
    assert cb.last_failure == "still down"


def test_success_resets_the_count() -> None:
    cb = breaker(FakeClock())
    cb.record_failure("x")
    cb.record_failure("x")
    cb.record_success()
    cb.record_failure("x")
    assert state(cb) is BreakerState.CLOSED
    assert cb.consecutive_failures == 1


def test_status_matches_the_contract() -> None:
    clock = FakeClock()
    cb = breaker(clock)
    now = datetime(2026, 10, 27, 8, 0, tzinfo=UTC)

    def status(health: ConnectorState | None = None, message: str | None = None) -> ConnectorStatus:
        return cb.status(
            connector_id="fake-edr",
            product="Fake",
            capabilities=[Capability.DETECTION],
            health=health,
            health_message=message,
            now=now,
        )

    ok = status()
    assert ok.state is ConnectorState.OK
    assert ok.model_dump(mode="json")["checkedAt"].startswith("2026-10-27T08:00")

    down = status(ConnectorState.DOWN, "no route")
    assert (down.state, down.message) == (ConnectorState.DOWN, "no route")

    for _ in range(3):
        cb.record_failure("timeout")
    opened = status(ConnectorState.DOWN)
    assert (opened.state, opened.message) == (ConnectorState.CIRCUIT_OPEN, "timeout")


@pytest.mark.parametrize(("threshold", "timeout"), [(0, 1.0), (1, 0.0)])
def test_invalid_configuration(threshold: int, timeout: float) -> None:
    with pytest.raises(ValueError, match="failure_threshold"):
        CircuitBreaker(failure_threshold=threshold, reset_timeout_seconds=timeout)
