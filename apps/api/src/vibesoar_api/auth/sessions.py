"""Server-side sessions and pending logins.

The browser only holds a random session token in an HTTP-only cookie. The stores key
everything by the SHA-256 of that token, so a memory dump or a debug print of a store
never reveals a usable cookie. ID and access tokens from the IdP are validated and
dropped. The refresh token is kept in the server-side session only (never logged,
stored in the database or returned), so eligibility is re-read from the IdP while the
session lasts (LV-040 R6).

The in-memory stores fit the single-process demo. A shared store (PostgreSQL or Redis)
implements the same protocols for a stateless, horizontally scaled API (NFR-12).
"""

import asyncio
import hashlib
import secrets
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Protocol

from vibesoar_contracts.enums import Classification, Role

DEMO_NO_MFA = "demo-no-mfa"
"""The MFA method of a password-only sign-in or step-up on a demo stack
(``VIBESOAR_AUTH_DEMO_PASSWORD_ONLY``)."""


def new_token() -> str:
    """256 bits from the OS CSPRNG, URL safe."""
    return secrets.token_urlsafe(32)


def token_key(token: str) -> str:
    """Store key for a browser-held token. Never store or log the token itself."""
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class AuthSession:
    session_id: str
    """Public reference for audit records. Not the cookie value."""
    subject: str
    """``sub`` claim of the IdP, checked again on step-up."""
    user_id: str
    display_name: str
    eligible_roles: frozenset[Role]
    """Realm roles of the latest validated ID token (sign-in, step-up or refresh). Not the
    roles the person works in: those are the active ones (``auth.activations``)."""
    group_ids: frozenset[str]
    max_classification: Classification
    mfa_methods: tuple[str, ...]
    created_at: datetime
    last_seen_at: datetime
    step_up_at: datetime | None = None
    default_role: Role | None = None
    """The role the session started with (R1)."""
    eligibility_checked_at: datetime | None = None
    """When the eligible roles were last read from a validated ID token."""
    eligibility_attempted_at: datetime | None = None
    """When a refresh last failed because the IdP could not be reached: the next attempt
    waits ``auth_eligibility_retry_seconds`` (RR-1)."""
    refresh_token: str | None = field(default=None, repr=False)
    """A secret: never logged, never stored outside this session, never returned."""

    @staticmethod
    def new_id() -> str:
        return str(uuid.uuid4())

    def expires_at(self, absolute: timedelta) -> datetime:
        return self.created_at + absolute

    def idle_expires_at(self, idle: timedelta, absolute: timedelta) -> datetime:
        """When the session ends without further activity, capped by the absolute limit."""
        return min(self.last_seen_at + idle, self.expires_at(absolute))

    def is_expired(self, now: datetime, *, idle: timedelta, absolute: timedelta) -> bool:
        return now >= self.idle_expires_at(idle, absolute)

    def touched(self, now: datetime) -> "AuthSession":
        return replace(self, last_seen_at=now)


class SessionStore(Protocol):
    async def get(self, key: str) -> AuthSession | None: ...

    async def put(self, key: str, session: AuthSession) -> None: ...

    async def touch(self, key: str, now: datetime) -> AuthSession | None:
        """Record activity. Only updates a session that still exists, so a request that
        raced a logout or a session rotation cannot bring the old key back."""
        ...

    async def replace(self, key: str, session: AuthSession) -> bool:
        """Swap in ``session`` only if ``key`` still exists (no resurrection after a
        logout or rotation). ``False`` when it was gone."""
        ...

    async def delete(self, key: str) -> None: ...

    async def live_session_ids(
        self, user_id: str, now: datetime, *, idle: timedelta, absolute: timedelta
    ) -> frozenset[str]:
        """Public ids of ``user_id``'s sessions that have not timed out (LV-040: role
        conflicts are per person, across their browsers)."""
        ...


class InMemorySessionStore:
    """Process-local store. Expired sessions are removed when they are next looked up."""

    def __init__(self) -> None:
        self._items: dict[str, AuthSession] = {}
        self._lock = asyncio.Lock()

    async def get(self, key: str) -> AuthSession | None:
        async with self._lock:
            return self._items.get(key)

    async def put(self, key: str, session: AuthSession) -> None:
        async with self._lock:
            self._items[key] = session

    async def touch(self, key: str, now: datetime) -> AuthSession | None:
        async with self._lock:
            session = self._items.get(key)
            if session is None:
                return None
            session = session.touched(now)
            self._items[key] = session
            return session

    async def replace(self, key: str, session: AuthSession) -> bool:
        async with self._lock:
            if key not in self._items:
                return False
            self._items[key] = session
            return True

    async def delete(self, key: str) -> None:
        async with self._lock:
            self._items.pop(key, None)

    async def live_session_ids(
        self, user_id: str, now: datetime, *, idle: timedelta, absolute: timedelta
    ) -> frozenset[str]:
        async with self._lock:
            return frozenset(
                s.session_id
                for s in self._items.values()
                if s.user_id == user_id and not s.is_expired(now, idle=idle, absolute=absolute)
            )

    def __len__(self) -> int:
        return len(self._items)


class FlowPurpose(StrEnum):
    LOGIN = "login"
    STEP_UP = "step_up"


@dataclass(frozen=True)
class PendingLogin:
    """State of one authorization code flow between redirect and callback."""

    browser_key: str
    """Hash of the short-lived login cookie, binds the callback to the starting browser."""
    code_verifier: str
    nonce: str
    purpose: FlowPurpose
    return_to: str
    created_at: datetime
    session_key: str | None = None
    """For step-up: the store key of the session that asked for it."""


class PendingLoginStore(Protocol):
    async def put(self, state: str, pending: PendingLogin) -> None: ...

    async def pop(self, state: str) -> PendingLogin | None:
        """Return and remove, so every ``state`` is single use."""
        ...


class InMemoryPendingLoginStore:
    def __init__(self, *, ttl: timedelta, max_items: int) -> None:
        self._items: dict[str, PendingLogin] = {}
        self._lock = asyncio.Lock()
        self._ttl = ttl
        self._max_items = max_items

    async def put(self, state: str, pending: PendingLogin) -> None:
        """Memory is bounded: at ``max_items`` the oldest pending login goes (dicts keep
        insertion order)."""
        async with self._lock:
            cutoff = pending.created_at - self._ttl
            for key in [k for k, v in self._items.items() if v.created_at < cutoff]:
                del self._items[key]
            while len(self._items) >= self._max_items:
                oldest = next(iter(self._items))
                del self._items[oldest]

            self._items[token_key(state)] = pending

    async def pop(self, state: str) -> PendingLogin | None:
        async with self._lock:
            return self._items.pop(token_key(state), None)
