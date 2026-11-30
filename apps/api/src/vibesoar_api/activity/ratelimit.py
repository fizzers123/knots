"""Per-user rate limits for comment creation and markdown preview (NFR-11, review M5).

In memory, per API process: enough for the demo. A sliding window per (user, action);
VS-040 may replace it with a shared store behind the same dependency.

A comment with files counts as one comment; its files' decoded bytes also count against a
byte budget per user and hour (200 MiB, ADR 0023): ``charge_bytes``.
"""

import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from threading import Lock

from fastapi import FastAPI, Request

from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.enums import ErrorCode

COMMENT = "comment"
PREVIEW = "preview"
DEFAULT_LIMITS: dict[str, int] = {COMMENT: 30, PREVIEW: 120}
"""Requests per user and window."""
WINDOW_SECONDS = 60.0
BYTE_BUDGET = 200 * 1024 * 1024
"""Decoded attachment bytes per user and byte window."""
BYTE_WINDOW_SECONDS = 3600.0


@dataclass
class RateLimiter:
    limits: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_LIMITS))
    window_seconds: float = WINDOW_SECONDS
    clock: Callable[[], float] = time.monotonic
    _hits: defaultdict[tuple[str, str], deque[float]] = field(
        default_factory=lambda: defaultdict(deque)
    )
    byte_budget: int = BYTE_BUDGET
    byte_window_seconds: float = BYTE_WINDOW_SECONDS
    _bytes: defaultdict[str, deque[tuple[float, int]]] = field(
        default_factory=lambda: defaultdict(deque)
    )
    _lock: Lock = field(default_factory=Lock)

    def check(self, user_id: str, action: str) -> None:
        """Count one request, or raise ``429 rate_limited`` when the window is full."""
        now = self.clock()
        with self._lock:
            hits = self._hits[(user_id, action)]
            while hits and hits[0] <= now - self.window_seconds:
                hits.popleft()
            if len(hits) >= self.limits[action]:
                retry = max(1, int(hits[0] + self.window_seconds - now) + 1)
                raise ApiError(
                    429,
                    ErrorCode.RATE_LIMITED,
                    "Too many requests, try again shortly",
                    {"retryAfterSeconds": retry},
                )
            hits.append(now)

    def charge_bytes(self, user_id: str, size: int) -> None:
        """Count ``size`` attachment bytes, or raise ``429 rate_limited`` when they would
        exceed the user's budget in the byte window. Nothing to charge is always allowed."""
        if size <= 0:
            return
        now = self.clock()
        with self._lock:
            spent = self._bytes[user_id]
            while spent and spent[0][0] <= now - self.byte_window_seconds:
                spent.popleft()
            if sum(n for _, n in spent) + size > self.byte_budget:
                oldest = spent[0][0] if spent else now
                retry = max(1, int(oldest + self.byte_window_seconds - now) + 1)
                raise ApiError(
                    429,
                    ErrorCode.RATE_LIMITED,
                    "Too many attachment bytes this hour, try again later",
                    {"retryAfterSeconds": retry},
                )
            spent.append((now, size))


STATE_KEY = "activity_rate_limiter"


def install(app: FastAPI) -> None:
    setattr(app.state, STATE_KEY, RateLimiter())


def get_rate_limiter(request: Request) -> RateLimiter:
    """FastAPI dependency: the limiter of this app instance."""
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = RateLimiter()
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter
