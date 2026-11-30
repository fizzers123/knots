"""What JIT access needs at request time, held on ``app.state``.

Connectors: the API process registers the PAM, PIM and EDR connectors on first use from
the factories added with ``add_connector_factory`` (the deployment's wiring). Without
any, every connect fails closed with ``409 pam_unavailable``.
"""

import asyncio
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from fastapi import FastAPI, Request
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access.pam import PamGateway
from vibesoar_api.access.settings import AccessSettings
from vibesoar_api.kernel.db import get_engine
from vibesoar_api.kernel.errors import ApiError
from vibesoar_connector_sdk import Connector, ConnectorRegistry
from vibesoar_contracts.enums import ErrorCode

STATE_KEY = "vibesoar_access"

ConnectorFactory = Callable[[], Connector]
SessionFactory = Callable[[], AsyncSession]

_factories: list[ConnectorFactory] = []


def add_connector_factory(factory: ConnectorFactory) -> None:
    """Register a PAM, PIM or EDR connector for JIT access in this API process."""
    _factories.append(factory)


def fixed(connector: Connector) -> ConnectorFactory:
    """A factory that always hands out ``connector`` (one instance per process)."""
    return lambda: connector


def utc_now() -> datetime:
    return datetime.now(UTC)


class LazyRegistry:
    """Builds the connector registry once, on first use."""

    def __init__(self, factories: Sequence[ConnectorFactory] | None = None) -> None:
        self._factories = factories
        self._registry: ConnectorRegistry | None = None
        self._lock = asyncio.Lock()

    async def __call__(self) -> ConnectorRegistry:
        if self._registry is not None:
            return self._registry
        async with self._lock:
            if self._registry is None:
                registry = ConnectorRegistry()
                for factory in self._factories if self._factories is not None else _factories:
                    await registry.register(factory())
                self._registry = registry
        return self._registry


class RateLimiter:
    """Sliding window per user, in memory per process (NFR-11)."""

    def __init__(self, per_minute: int, clock: Callable[[], float] = time.monotonic) -> None:
        self._limit = per_minute
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}

    def check(self, user_id: str) -> None:
        now = self._clock()
        hits = self._hits.setdefault(user_id, deque())
        while hits and now - hits[0] >= 60:
            hits.popleft()
        if len(hits) >= self._limit:
            raise ApiError(429, ErrorCode.RATE_LIMITED, "Too many access requests, wait a minute")
        hits.append(now)


def _default_sessions() -> AsyncSession:
    return AsyncSession(get_engine(), expire_on_commit=False)


@dataclass
class AccessRuntime:
    settings: AccessSettings
    gateway: PamGateway
    sessions: SessionFactory = _default_sessions
    """Sessions for the revocation loop (not for requests)."""
    clock: Callable[[], datetime] = utc_now
    limiter: RateLimiter = field(init=False)

    def __post_init__(self) -> None:
        self.limiter = RateLimiter(self.settings.requests_per_minute)

    @classmethod
    def from_settings(cls, settings: AccessSettings) -> "AccessRuntime":
        return cls(settings=settings, gateway=PamGateway(LazyRegistry()))


def attach_runtime(app: FastAPI, runtime: AccessRuntime) -> None:
    setattr(app.state, STATE_KEY, runtime)


def get_runtime(request: Request) -> AccessRuntime:
    """FastAPI dependency. Fails closed when the module was not set up."""
    runtime = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(runtime, AccessRuntime):
        raise ApiError(409, ErrorCode.CONFLICT, "Privileged access is not configured")
    return runtime
