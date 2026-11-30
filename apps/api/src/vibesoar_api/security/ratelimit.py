"""Rate limits on authentication and mutating endpoints (NFR-11, review M1/M2).

Sliding-window buckets, in memory per API process (the demo runs one process; a scaled
API puts a shared store behind ``SlidingWindowLimiter``). Each bucket is an LRU with a
fixed maximum number of keys, so no client input can grow memory without bound.

Outer middleware (``AddressRateLimitMiddleware``, before authentication), per client
address first; a 429 there stops before any finer key is created:

- ``auth_ip`` then ``auth``: every request under ``/api/v1/auth/``. The finer key is the
  address plus the SHA-256 of the login-flow cookie, so users behind one NAT address do
  not share a bucket; rotating cookies only hits the address ceiling.
- ``mutation_ip``: every POST, PUT, PATCH and DELETE elsewhere, and the GETs of
  :data:`AUDITED_READS` (each answer writes an audit record and an activity entry, so it
  costs like a mutation: an insider case file's download, AN-061).

Inner middleware (``UserRateLimitMiddleware``, after the session middleware resolved the
principal):

- ``mutation``: per signed-in user; without a resolved session per address. A cookie that
  does not resolve to a session never creates a key.

The client address is the ASGI ``client``. Behind a reverse proxy, uvicorn resolves it
from ``X-Forwarded-For`` only for ``VIBESOAR_TRUSTED_PROXIES`` (``server_options``); this
module never reads forwarding headers itself, so a client cannot pick its own bucket.

Over the limit the answer is ``429 rate_limited`` with ``Retry-After``. Module-level
limits (comments, previews in ``vibesoar_api.activity``) still apply on top.
"""

import hashlib
import math
import re
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field

from starlette.requests import cookie_parser
from starlette.types import ASGIApp, Receive, Scope, Send

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.security.origin import UNSAFE_METHODS
from vibesoar_api.security.responses import error_asgi
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.routes import API_PREFIX

AUTH_PREFIX = f"{API_PREFIX}/auth/"
LOGIN_COOKIE = "__Host-vibesoar_login"
"""Same name as ``vibesoar_api.auth.runtime.LOGIN_COOKIE`` (asserted in the tests)."""
AUDITED_READS: tuple[re.Pattern[str], ...] = (
    re.compile(rf"^{re.escape(API_PREFIX)}/insider-cases/[^/]+/files/[^/]+$"),
)
"""GET paths limited like a mutation: every answer writes an audit record (AN-061)."""


def _limited(scope: Scope) -> bool:
    """A mutation, or a GET of :data:`AUDITED_READS`."""
    method = scope.get("method", "GET")
    if method in UNSAFE_METHODS:
        return True
    path: str = scope.get("path", "")
    return method == "GET" and any(p.match(path) for p in AUDITED_READS)


@dataclass
class SlidingWindowLimiter:
    limit: int
    window_seconds: float
    max_keys: int
    clock: Callable[[], float] = time.monotonic
    _hits: OrderedDict[str, deque[float]] = field(default_factory=OrderedDict)

    def _evict_least_recently_used(self) -> None:
        """O(1): the ordered dict keeps the least recently used key first."""
        self._hits.popitem(last=False)

    def hit(self, key: str) -> float | None:
        """Count one request. ``None`` when allowed, else the seconds until a slot frees."""
        now = self.clock()
        hits = self._hits.get(key)
        if hits is None:
            if len(self._hits) >= self.max_keys:
                self._evict_least_recently_used()
            hits = self._hits[key] = deque()
        else:
            self._hits.move_to_end(key)
        while hits and hits[0] <= now - self.window_seconds:
            hits.popleft()
        if len(hits) >= self.limit:
            return hits[0] + self.window_seconds - now
        hits.append(now)
        return None

    def __len__(self) -> int:
        return len(self._hits)

    def tracked(self) -> list[str]:
        return list(self._hits)


Limiters = dict[str, SlidingWindowLimiter]


def _cookie(scope: Scope, name: str) -> str | None:
    for key, value in scope.get("headers", ()):
        if key == b"cookie":
            token = cookie_parser(bytes(value).decode("latin-1")).get(name)
            if token:
                return token
    return None


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def client_address(scope: Scope) -> str:
    client = scope.get("client")
    if client:
        return str(client[0])
    return "unknown"


def address_buckets(scope: Scope) -> list[tuple[str, str]]:
    """``(bucket, key)`` pairs in check order; empty when the request is not limited here."""
    path: str = scope.get("path", "")
    address = f"ip:{client_address(scope)}"
    if path.startswith(AUTH_PREFIX):
        flow = _cookie(scope, LOGIN_COOKIE)
        fine = f"{address}|flow:{_digest(flow)}" if flow else f"{address}|flow:-"
        return [("auth_ip", address), ("auth", fine)]
    if _limited(scope):
        return [("mutation_ip", address)]
    return []


def user_bucket(scope: Scope) -> tuple[str, str] | None:
    path: str = scope.get("path", "")
    if path.startswith(AUTH_PREFIX) or not _limited(scope):
        return None
    state = scope.get("state")
    principal = state.get("principal") if isinstance(state, dict) else None
    if isinstance(principal, Principal):
        return "mutation", f"user:{principal.user_id}"
    return "mutation", f"ip:{client_address(scope)}"


async def _too_many(send: Send, retry: float) -> None:
    seconds = max(1, math.ceil(retry))
    await error_asgi(
        send,
        429,
        ErrorCode.RATE_LIMITED,
        "Too many requests, try again shortly",
        {"retryAfterSeconds": seconds},
        {"Retry-After": str(seconds)},
    )


class AddressRateLimitMiddleware:
    def __init__(self, app: ASGIApp, *, limiters: Limiters) -> None:
        self.app = app
        self.limiters = limiters

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("method") != "OPTIONS":
            for name, key in address_buckets(scope):
                retry = self.limiters[name].hit(key)
                if retry is not None:
                    await _too_many(send, retry)
                    return
        await self.app(scope, receive, send)


class UserRateLimitMiddleware:
    """Runs inside the session middleware, so ``state.principal`` is resolved."""

    def __init__(self, app: ASGIApp, *, limiters: Limiters) -> None:
        self.app = app
        self.limiters = limiters

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            bucket = user_bucket(scope)
            if bucket is not None:
                retry = self.limiters[bucket[0]].hit(bucket[1])
                if retry is not None:
                    await _too_many(send, retry)
                    return
        await self.app(scope, receive, send)
