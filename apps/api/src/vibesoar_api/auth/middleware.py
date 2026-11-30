"""Resolves the session cookie into ``request.state.principal`` on every request.

Per request: the session (idle and absolute timeouts), its eligibility (refreshed from the
IdP when due, ``lifecycle``), its open role activations (expiry checked by time), and from
those the principal's roles: active ∩ eligible (LV-040 R6). When the activations cannot
be read the principal keeps ``employee`` only (fail closed). The caller and their roles
are bound for the request, so every outbox event they cause records ``actorRoles``.

An unknown cookie is cleared (``Max-Age=0``), except one that a step-up rotated in the
last two minutes: a late request with it gets its ``401`` and leaves the new cookie alone.
"""

import structlog
from fastapi import Request
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import Response

from vibesoar_api.auth.activations import SYSTEM_ACTOR, OpenActivation
from vibesoar_api.auth.events import AuthEventType
from vibesoar_api.auth.lifecycle import end_session, refresh_eligibility
from vibesoar_api.auth.runtime import SESSION_COOKIE, clear_cookie, get_runtime, principal_for
from vibesoar_api.auth.sessions import AuthSession, token_key
from vibesoar_api.kernel.events import bind_actor, unbind_actor

SESSION_KEY_STATE = "auth_session_key"
SESSION_STATE = "auth_session"
ACTIVATIONS_STATE = "auth_activations"

log = structlog.get_logger("vibesoar.auth")


async def session_middleware(request: Request, call_next: RequestResponseEndpoint) -> Response:
    """Reads the session cookie into the request's principal. A cookie that does not
    resolve is cleared, except one a step-up just replaced: that one is refused but kept,
    since the browser already holds the new one (RR-8)."""
    runtime = get_runtime(request)
    token = request.cookies.get(SESSION_COOKIE)
    stale_cookie = False
    bound = None
    if token:
        key = token_key(token)
        now = runtime.clock()
        session = await runtime.sessions.get(key)
        if session is not None and session.is_expired(
            now, idle=runtime.idle, absolute=runtime.absolute
        ):
            reason = "absolute" if now >= session.expires_at(runtime.absolute) else "idle"
            await end_session(
                runtime,
                key,
                session,
                now,
                event=AuthEventType.SESSION_EXPIRED,
                reason=reason,
                actor_id=SYSTEM_ACTOR,
            )
            session = None
        touched = await runtime.sessions.touch(key, now) if session is not None else None
        if touched is not None:
            touched = await refresh_eligibility(runtime, key, touched, now)
        if touched is None:
            stale_cookie = not runtime.recently_rotated(key, runtime.clock())
        else:
            try:
                activations: tuple[OpenActivation, ...] = await runtime.activations.current(
                    touched, now
                )
            except (SQLAlchemyError, OSError):
                log.warning("auth.activations_unavailable", session_id=touched.session_id)
                activations = ()
            principal = principal_for(touched, activations, now)
            request.state.principal = principal
            setattr(request.state, SESSION_KEY_STATE, key)
            setattr(request.state, SESSION_STATE, touched)
            setattr(request.state, ACTIVATIONS_STATE, activations)
            bound = bind_actor(principal.user_id, (r.value for r in principal.roles))
    try:
        response = await call_next(request)
    finally:
        if bound is not None:
            unbind_actor(bound)
    sets_session = any(
        h.startswith(f"{SESSION_COOKIE}=") for h in response.headers.getlist("set-cookie")
    )
    if stale_cookie and not sets_session:
        clear_cookie(response, SESSION_COOKIE)
    return response


def current_session(request: Request) -> tuple[str, AuthSession] | None:
    key = getattr(request.state, SESSION_KEY_STATE, None)
    session = getattr(request.state, SESSION_STATE, None)
    if isinstance(key, str) and isinstance(session, AuthSession):
        return key, session
    return None


def current_activations(request: Request) -> tuple[OpenActivation, ...]:
    """The open activations the middleware read for this request."""
    value = getattr(request.state, ACTIVATIONS_STATE, ())
    if isinstance(value, tuple) and all(isinstance(a, OpenActivation) for a in value):
        return value
    return ()
