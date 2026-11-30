"""Per-user limits and the body size cap of the staff portal (NFR-11, ADR 0012).

The whole bank uses the portal, so on top of the API-wide limits (``vibesoar_api.security``:
every mutation per address and per user) each person gets a small budget:

- ``create``: new portal items (reports and requests together), 10 per 10 minutes.
- ``read``: catalog and own-request reads, 120 per minute, which also slows probing of
  work item ids through ``getMyRequest``.

The limiter runs as a dependency before the body is validated, so invalid requests count
too. Counting goes through ``RateStore`` with self-describing keys
(``portal:<bucket>:user:<user id>``), so a scaled API can put a shared store (for example
PostgreSQL or Redis) behind the same interface. The demo keeps the in-memory store
(``MemoryRateStore``: bounded LRU buckets per API process).

``BodyLimitMiddleware`` refuses portal bodies above ``MAX_BODY_BYTES`` before any JSON is
parsed, whatever ``Content-Length`` claims (the body is counted as it arrives).
"""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from math import ceil
from typing import Protocol

from fastapi import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.security.ratelimit import SlidingWindowLimiter
from vibesoar_api.security.responses import error_asgi
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.routes import API_PREFIX

CREATE = "create"
READ = "read"
LIMITS: dict[str, tuple[int, float]] = {CREATE: (10, 600.0), READ: (120, 60.0)}
"""Requests per user and window (seconds)."""
MAX_KEYS = 50_000
STATE_KEY = "portal_rate_limiter"
PORTAL_PREFIX = f"{API_PREFIX}/portal/"
MAX_BODY_BYTES = 16 * 1024


def rate_key(bucket: str, user_id: str) -> str:
    return f"portal:{bucket}:user:{user_id}"


class RateStore(Protocol):
    def hit(self, key: str, limit: int, window_seconds: float) -> float | None:
        """Count one request under ``key``: ``None`` if allowed, else seconds to wait."""
        ...


@dataclass
class MemoryRateStore:
    clock: Callable[[], float] = time.monotonic
    max_keys: int = MAX_KEYS
    _windows: dict[tuple[int, float], SlidingWindowLimiter] = field(default_factory=dict)

    def hit(self, key: str, limit: int, window_seconds: float) -> float | None:
        window = self._windows.get((limit, window_seconds))
        if window is None:
            window = SlidingWindowLimiter(limit, window_seconds, self.max_keys, self.clock)
            self._windows[(limit, window_seconds)] = window
        return window.hit(key)


@dataclass
class PortalLimiter:
    limits: dict[str, tuple[int, float]] = field(default_factory=lambda: dict(LIMITS))
    store: RateStore = field(default_factory=MemoryRateStore)

    def check(self, user_id: str, bucket: str) -> None:
        limit, window = self.limits[bucket]
        retry = self.store.hit(rate_key(bucket, user_id), limit, window)
        if retry is not None:
            seconds = max(1, ceil(retry))
            raise ApiError(
                429,
                ErrorCode.RATE_LIMITED,
                "Too many requests, try again shortly",
                {"retryAfterSeconds": seconds},
            )


def get_limiter(request: Request) -> PortalLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, PortalLimiter):
        limiter = PortalLimiter()
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


def _declared_length(scope: Scope) -> int | None:
    for key, value in scope.get("headers", ()):
        if key == b"content-length":
            try:
                return int(bytes(value).decode("latin-1"))
            except ValueError:
                return None
    return None


async def _too_large(send: Send) -> None:
    await error_asgi(
        send,
        413,
        ErrorCode.BAD_REQUEST,
        "Request body too large",
        {"maxBytes": MAX_BODY_BYTES},
    )


class BodyLimitMiddleware:
    """Buffers at most ``MAX_BODY_BYTES`` of a portal request, then replays it."""

    def __init__(self, app: ASGIApp, *, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not str(scope.get("path", "")).startswith(PORTAL_PREFIX):
            await self.app(scope, receive, send)
            return
        declared = _declared_length(scope)
        if declared is not None and declared > self.max_bytes:
            await _too_large(send)
            return
        messages: list[Message] = []
        size = 0
        while True:
            message = await receive()
            messages.append(message)
            if message["type"] != "http.request":
                break
            size += len(message.get("body", b""))
            if size > self.max_bytes:
                await _too_large(send)
                return
            if not message.get("more_body", False):
                break

        async def replay() -> Message:
            if messages:
                return messages.pop(0)
            return await receive()

        await self.app(scope, replay, send)
