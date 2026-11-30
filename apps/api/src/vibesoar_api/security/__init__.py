"""Security hardening for the API (VS-040): headers, CORS, cross-origin and rate limits,
the database role check, a generic 500 handler, and the one clean log line of every
unhandled error (AN-069). See ``README.md``.

``setup(app)`` (found by discovery) wraps the app's middleware stack *outside*
Starlette's ``ServerErrorMiddleware``, so every response, unhandled errors included,
passes the security headers and CORS, whatever order other modules add middleware in.
Order, outermost first: the unhandled error log (``unhandled.py``), headers, CORS,
trusted host, cross-origin guard, address rate limit, readiness, Starlette's stack (auth
session middleware, then the per-user rate limit), routes.
"""

import time
from collections.abc import Callable

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp

from vibesoar_api.security.dbrole import (
    DbRolePosture,
    PostureCache,
    Probe,
    Service,
    UnsafeDatabaseRoleError,
    Violation,
    database_probe,
)
from vibesoar_api.security.headers import SecurityHeadersMiddleware, hsts_value
from vibesoar_api.security.origin import OriginGuardMiddleware
from vibesoar_api.security.ratelimit import (
    AddressRateLimitMiddleware,
    SlidingWindowLimiter,
    UserRateLimitMiddleware,
)
from vibesoar_api.security.readiness import ReadinessMiddleware, install_startup_check
from vibesoar_api.security.rolecheck import enforce_startup
from vibesoar_api.security.settings import DbRoleCheck, SecuritySettings, server_options
from vibesoar_api.security.unhandled import UnhandledErrorMiddleware, generic_500

__all__ = [
    "DbRoleCheck",
    "DbRolePosture",
    "PostureCache",
    "SecuritySettings",
    "Service",
    "UnsafeDatabaseRoleError",
    "Violation",
    "enforce_startup",
    "install",
    "server_options",
    "setup",
]

STATE_KEY = "vibesoar_security"
CORS_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
CORS_HEADERS = ["Accept", "Accept-Language", "Content-Type", "Idempotency-Key", "If-Match"]


async def _unhandled(request: Request, _: Exception) -> JSONResponse:
    """No stack trace, exception text or framework banner leaves the API. The error is
    logged once, by :class:`UnhandledErrorMiddleware`, after Starlette re-raised it."""
    return generic_500(request.scope)


def install(
    app: FastAPI,
    settings: SecuritySettings,
    *,
    probe: Probe | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Install everything. Tests pass their own settings, probe and clock.

    The user rate limit is the innermost user middleware: it runs after the auth session
    middleware has resolved ``state.principal``, so mutations are limited per signed-in
    user (review M1). Starlette builds the stack lazily on the first request; replacing the
    builder is the only way to sit outside ServerErrorMiddleware.
    """
    if getattr(app.state, STATE_KEY, False):
        return
    setattr(app.state, STATE_KEY, True)
    origins = settings.cors_origins
    mode = settings.db_role_check
    cache = PostureCache(
        probe=probe
        or database_probe(
            service=Service.API, timeout_seconds=settings.security_db_role_check_timeout_seconds
        ),
        ttl_seconds=settings.security_db_role_check_ttl_seconds,
        clock=clock,
    )
    window = settings.security_rate_limit_window_seconds
    max_keys = settings.security_rate_limit_max_keys

    def limiter(limit: int) -> SlidingWindowLimiter:
        return SlidingWindowLimiter(limit, window, max_keys, clock)

    limiters = {
        "auth_ip": limiter(settings.security_rate_limit_auth_per_address_per_window),
        "auth": limiter(settings.security_rate_limit_auth_per_window),
        "mutation_ip": limiter(settings.security_rate_limit_mutations_per_address_per_window),
        "mutation": limiter(settings.security_rate_limit_mutations_per_window),
    }
    hosts = list(settings.allowed_hosts)
    hsts = hsts_value(settings.security_hsts_max_age_seconds) if settings.send_hsts else None
    app.add_exception_handler(Exception, _unhandled)
    install_startup_check(app, mode, cache)

    build_inner = app.build_middleware_stack
    app.user_middleware.append(Middleware(UserRateLimitMiddleware, limiters=limiters))

    def build() -> ASGIApp:
        stack: ASGIApp = build_inner()
        stack = ReadinessMiddleware(stack, mode=mode, cache=cache)
        stack = AddressRateLimitMiddleware(stack, limiters=limiters)
        stack = OriginGuardMiddleware(stack, allowed_origins=origins)
        stack = TrustedHostMiddleware(stack, allowed_hosts=hosts)
        stack = CORSMiddleware(
            stack,
            allow_origins=list(origins),
            allow_credentials=True,
            allow_methods=CORS_METHODS,
            allow_headers=CORS_HEADERS,
            expose_headers=["Retry-After"],
            max_age=600,
        )
        stack = SecurityHeadersMiddleware(stack, hsts=hsts)
        return UnhandledErrorMiddleware(stack)

    setattr(app, "build_middleware_stack", build)  # noqa: B010 - mypy refuses assigning a method


def setup(app: FastAPI) -> None:
    """Discovery hook called by ``create_app``."""
    install(app, SecuritySettings())
