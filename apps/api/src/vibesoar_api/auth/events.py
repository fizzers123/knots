"""Authentication events: one structured log line and one outbox event per event.

The outbox event feeds the hash-chained audit trail (VS-012, NFR-06). Neither the log
line nor the event ever carries a token, code, cookie or nonce: only the fields below.

**Client address (GP-008).** The routes that record events (the callback, the logout)
bind the request's client address first (:func:`bind_source_ip`): uvicorn resolves it
from ``X-Forwarded-For`` only for ``VIBESOAR_TRUSTED_PROXIES``. It goes into the audit
record's ``source_ip`` column (the audit meta of the outbox event), never into the log
line. Events recorded outside a request (session expiry) carry none.
"""

from contextvars import ContextVar
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

import structlog
from fastapi import Request
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.auth.oidc import IdpLogout
from vibesoar_api.kernel.db import get_engine
from vibesoar_api.kernel.events import emit
from vibesoar_audit.writer import AUDIT_META_KEY

log = structlog.get_logger("vibesoar.auth")

_SOURCE_IP: ContextVar[str | None] = ContextVar("vibesoar_auth_source_ip", default=None)


def bind_source_ip(request: Request) -> None:
    """The client address of this request, for the audit record of every event it records.

    Each request runs in its own context, so the value never reaches another request."""
    _SOURCE_IP.set(request.client.host if request.client is not None else None)


def current_source_ip() -> str | None:
    return _SOURCE_IP.get()


class AuthEventType(StrEnum):
    LOGIN_SUCCEEDED = "auth.login_succeeded"
    LOGIN_REJECTED = "auth.login_rejected"
    STEP_UP_SUCCEEDED = "auth.step_up_succeeded"
    STEP_UP_REJECTED = "auth.step_up_rejected"
    LOGOUT = "auth.logout"
    SESSION_EXPIRED = "auth.session_expired"
    ELIGIBILITY_CHANGED = "auth.eligibility_changed"
    """A refresh or step-up brought other realm roles than the session had (LV-040)."""


@dataclass(frozen=True)
class AuthEvent:
    type: AuthEventType
    user_id: str | None
    session_id: str | None = None
    reason: str | None = None
    """Short machine code such as ``mfa_required``. Never free text from the IdP."""
    roles_added: tuple[str, ...] = ()
    roles_removed: tuple[str, ...] = ()
    """For ``auth.eligibility_changed``: realm roles (known KNOTS roles only)."""
    idp_logout: IdpLogout | None = None
    """For ``auth.logout`` (GP-003): what became of the IdP's SSO session."""

    def payload(self) -> dict[str, JsonValue]:
        fields: dict[str, JsonValue] = {"sessionId": self.session_id, "reason": self.reason}
        if self.roles_added or self.roles_removed:
            fields["rolesAdded"] = list(self.roles_added)
            fields["rolesRemoved"] = list(self.roles_removed)
        if self.idp_logout is not None:
            fields["idpLogout"] = self.idp_logout.value
            fields["idpSessionEnded"] = self.idp_logout is IdpLogout.ENDED
        return {k: v for k, v in fields.items() if v is not None}


class AuthEventSink(Protocol):
    async def record(self, event: AuthEvent) -> None: ...


def log_event(event: AuthEvent) -> None:
    log.info(event.type.value, user_id=event.user_id, **event.payload())


class OutboxAuthEventSink:
    """Writes each event to the outbox in its own transaction."""

    async def record(self, event: AuthEvent) -> None:
        log_event(event)
        async with AsyncSession(get_engine(), expire_on_commit=False) as session, session.begin():
            add_to_outbox(session, event)


def add_to_outbox(session: AsyncSession, event: AuthEvent) -> None:
    emit(
        session,
        event_type=event.type.value,
        aggregate_type="user",
        aggregate_id=event.user_id or "unknown",
        actor_id=event.user_id,
        payload=outbox_payload(event),
    )


def outbox_payload(event: AuthEvent) -> dict[str, JsonValue]:
    """The event's fields, plus the client address as audit meta (never in the log line)."""
    payload: dict[str, JsonValue] = dict(event.payload())
    source_ip = _SOURCE_IP.get()
    if source_ip is not None:
        payload[AUDIT_META_KEY] = {"sourceIp": source_ip}
    return payload
