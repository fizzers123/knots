"""Circuit breaker per connector (NFR-12).

closed     calls pass; consecutive failures are counted
open       after ``failure_threshold`` consecutive failures; calls fail fast with
           ``CircuitOpenError`` until ``reset_timeout_seconds`` have passed
half_open  one trial call is let through; success closes, failure opens again
"""

import time
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum

from vibesoar_contracts.enums import Capability, ConnectorState
from vibesoar_contracts.platform import ConnectorStatus

Clock = Callable[[], float]
"""Monotonic seconds. Injected in tests."""


class BreakerState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        reset_timeout_seconds: float = 30.0,
        clock: Clock = time.monotonic,
    ) -> None:
        if failure_threshold < 1 or reset_timeout_seconds <= 0:
            msg = "failure_threshold must be >= 1 and reset_timeout_seconds > 0"
            raise ValueError(msg)
        self._threshold = failure_threshold
        self._reset_timeout = reset_timeout_seconds
        self._clock = clock
        self._failures = 0
        self._opened_at: float | None = None
        self._trial_running = False
        self.last_failure: str | None = None

    @property
    def state(self) -> BreakerState:
        if self._opened_at is None:
            return BreakerState.CLOSED
        if self._clock() - self._opened_at >= self._reset_timeout:
            return BreakerState.HALF_OPEN
        return BreakerState.OPEN

    @property
    def consecutive_failures(self) -> int:
        return self._failures

    def allow(self) -> bool:
        """Whether a call may go out now. In half-open, only one trial at a time."""
        state = self.state
        if state is BreakerState.CLOSED:
            return True
        if state is BreakerState.HALF_OPEN and not self._trial_running:
            self._trial_running = True
            return True
        return False

    def record_success(self) -> None:
        self._failures = 0
        self._opened_at = None
        self._trial_running = False
        self.last_failure = None

    def record_failure(self, reason: str) -> None:
        """``reason`` is shown in the UI; pass a redacted, short text."""
        self._failures += 1
        self.last_failure = reason[:200]
        if self._trial_running or self._failures >= self._threshold:
            self._opened_at = self._clock()
        self._trial_running = False

    def connector_state(self) -> ConnectorState:
        state = self.state
        if state is BreakerState.OPEN:
            return ConnectorState.CIRCUIT_OPEN
        if state is BreakerState.HALF_OPEN or self._failures:
            return ConnectorState.DEGRADED
        return ConnectorState.OK

    def status(
        self,
        *,
        connector_id: str,
        product: str,
        capabilities: list[Capability],
        health: ConnectorState | None = None,
        health_message: str | None = None,
        now: datetime | None = None,
    ) -> ConnectorStatus:
        """The ``ConnectorStatus`` contract for ``GET /connectors``.

        An open circuit wins over the last health check; otherwise the worse of the two.
        """
        state = self.connector_state()
        message = self.last_failure
        if (
            state is not ConnectorState.CIRCUIT_OPEN
            and health is not None
            and _SEVERITY[health] > _SEVERITY[state]
        ):
            state, message = health, health_message
        return ConnectorStatus(
            id=connector_id,
            product=product,
            capabilities=capabilities,
            state=state,
            checked_at=now if now is not None else datetime.now(UTC),
            message=message,
        )


_SEVERITY: dict[ConnectorState, int] = {
    ConnectorState.OK: 0,
    ConnectorState.DEGRADED: 1,
    ConnectorState.DOWN: 2,
    ConnectorState.CIRCUIT_OPEN: 3,
}
