"""Everything the auth module needs at request time, held on ``app.state``."""

import asyncio
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from fastapi import FastAPI, Request
from starlette.responses import Response

from vibesoar_api.auth.activations import (
    DbRoleActivationStore,
    InMemoryRoleActivationStore,
    OpenActivation,
    RoleActivationStore,
    roles_of,
)
from vibesoar_api.auth.directory import DbRoleDirectory, InMemoryRoleDirectory, RoleDirectory
from vibesoar_api.auth.events import AuthEventSink, OutboxAuthEventSink
from vibesoar_api.auth.oidc import OidcClient
from vibesoar_api.auth.sessions import (
    AuthSession,
    InMemoryPendingLoginStore,
    InMemorySessionStore,
    PendingLoginStore,
    SessionStore,
)
from vibesoar_api.auth.settings import AuthSettings
from vibesoar_api.kernel.principal import Principal

SESSION_COOKIE = "__Host-vibesoar_session"
"""``__Host-`` prefix: the browser enforces Secure, Path=/ and no Domain attribute."""
LOGIN_COOKIE = "__Host-vibesoar_login"
"""Binds a pending login to the browser that started it (login CSRF protection). Holds one
random binding token per flow still out in this browser, newest last, ``.``-separated."""
MAX_LOGIN_BINDINGS = 5
"""Flows one browser may have out at once (FT-094: tabs that each started a sign-in after a
timeout). A sixth drops the oldest binding, whose flow can then no longer complete."""
_BINDING = re.compile(r"^[A-Za-z0-9_-]{43}$")
"""``sessions.new_token()``: 32 random bytes, URL-safe base64 without padding."""
STATE_KEY = "vibesoar_auth"
ROTATED_GRACE = timedelta(minutes=2)
"""How long the cookie of a session that was rotated by a step-up is remembered, so a late
request that still carries it gets a ``401`` without clearing the new cookie (RR-8)."""
MAX_ROTATED = 10_000


def utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass
class AuthRuntime:
    settings: AuthSettings
    oidc: OidcClient
    sessions: SessionStore
    pending: PendingLoginStore
    events: AuthEventSink
    clock: Callable[[], datetime] = field(default=utc_now)
    activations: RoleActivationStore = field(default_factory=InMemoryRoleActivationStore)
    """``DbRoleActivationStore`` in the app (``from_settings``); tests may pass fakes."""
    directory: RoleDirectory = field(default_factory=InMemoryRoleDirectory)
    """Where validated realm roles are written for background authority (RR-3):
    ``DbRoleDirectory`` in the app, in memory in tests."""
    refreshing: dict[str, "asyncio.Future[AuthSession | None]"] = field(
        default_factory=dict, init=False, repr=False
    )
    """Single flight (RR-1): the running eligibility refresh per public session id. One
    entry per session, removed when it finishes; never shared between sessions."""
    _rotated: dict[str, datetime] = field(default_factory=dict, init=False, repr=False)

    @classmethod
    def from_settings(cls, settings: AuthSettings) -> "AuthRuntime":
        return cls(
            settings=settings,
            oidc=OidcClient(settings),
            sessions=InMemorySessionStore(),
            pending=InMemoryPendingLoginStore(
                ttl=timedelta(seconds=settings.auth_login_timeout_seconds),
                max_items=settings.auth_max_pending_logins,
            ),
            events=OutboxAuthEventSink(),
            activations=DbRoleActivationStore(),
            directory=DbRoleDirectory(),
        )

    def remember_rotated(self, key: str, now: datetime) -> None:
        """``key`` (a store key, never a cookie) was replaced by a step-up just now."""
        for old in [k for k, until in self._rotated.items() if until <= now]:
            del self._rotated[old]
        while len(self._rotated) >= MAX_ROTATED:
            del self._rotated[next(iter(self._rotated))]
        self._rotated[key] = now + ROTATED_GRACE

    def recently_rotated(self, key: str, now: datetime) -> bool:
        until = self._rotated.get(key)
        return until is not None and now < until

    @property
    def eligibility_retry(self) -> timedelta:
        return timedelta(seconds=self.settings.auth_eligibility_retry_seconds)

    @property
    def eligibility_refresh(self) -> timedelta:
        return timedelta(seconds=self.settings.auth_eligibility_refresh_seconds)

    @property
    def eligibility_max_stale(self) -> timedelta:
        return timedelta(seconds=self.settings.auth_eligibility_max_stale_seconds)

    @property
    def idle(self) -> timedelta:
        return timedelta(seconds=self.settings.auth_session_idle_seconds)

    @property
    def absolute(self) -> timedelta:
        return timedelta(seconds=self.settings.auth_session_absolute_seconds)

    @property
    def login_timeout(self) -> timedelta:
        return timedelta(seconds=self.settings.auth_login_timeout_seconds)

    def set_session_cookie(self, response: Response, token: str) -> None:
        response.set_cookie(
            SESSION_COOKIE,
            token,
            max_age=self.settings.auth_session_absolute_seconds,
            path="/",
            secure=True,
            httponly=True,
            samesite="strict",
        )

    def set_login_cookie(self, response: Response, tokens: Sequence[str]) -> None:
        """The browser's login bindings (``tokens``, newest last), each from ``new_token``.

        ``SameSite=Lax``, not Strict: the IdP redirects back with a cross-site top-level
        GET."""

        response.set_cookie(
            LOGIN_COOKIE,
            ".".join(tokens),
            max_age=self.settings.auth_login_timeout_seconds,
            path="/",
            secure=True,
            httponly=True,
            samesite="lax",
        )


def login_bindings(cookie: str) -> tuple[str, ...]:
    """The well-formed binding tokens of a login cookie, oldest first, at most
    ``MAX_LOGIN_BINDINGS`` (the newest). Anything else in the cookie is dropped."""
    found = tuple(token for token in cookie.split(".") if _BINDING.fullmatch(token))
    return found[-MAX_LOGIN_BINDINGS:]


def clear_cookie(response: Response, name: str) -> None:
    if name == SESSION_COOKIE:
        response.delete_cookie(name, path="/", secure=True, httponly=True, samesite="strict")
    else:
        response.delete_cookie(name, path="/", secure=True, httponly=True, samesite="lax")


def get_runtime(request: Request) -> AuthRuntime:
    runtime = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(runtime, AuthRuntime):
        raise RuntimeError("auth module is not installed on this app")
    return runtime


def attach_runtime(app: FastAPI, runtime: AuthRuntime) -> None:
    setattr(app.state, STATE_KEY, runtime)


def principal_for(
    session: AuthSession, activations: Iterable[OpenActivation], now: datetime
) -> Principal:
    """The request's caller: active roles ∩ eligible roles, conflict free (LV-040 R6)."""
    return Principal(
        user_id=session.user_id,
        display_name=session.display_name,
        roles=roles_of(session, activations, now),
        group_ids=session.group_ids,
        session_id=session.session_id,
        step_up_at=session.step_up_at,
        max_classification=session.max_classification,
    )
