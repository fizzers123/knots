"""A session's life: sign-in with the default role, eligibility refresh, the end.

**Eligibility follows the IdP (LV-040 R6).** The session keeps the IdP's refresh token
server side. When its eligibility is older than ``auth_eligibility_refresh_seconds`` the
next request runs a refresh grant on the back channel, validates the new ID token (same
issuer, subject, audience) and replaces the eligible roles, groups and clearance.

**Single flight per session, bounded, with back-off (review RR-1).** One refresh per
session at a time (the IdP rotates refresh tokens), so parallel requests never spend the
same token twice. Requests that arrive while it runs do not queue: they keep the last
verified eligibility at once (or, past ``auth_eligibility_max_stale_seconds``, wait for
that one result). The whole refresh is cut off after
``auth_eligibility_refresh_timeout_seconds`` (2 s); when the IdP cannot be reached the
attempt is recorded and the next one waits ``auth_eligibility_retry_seconds`` (30 s).
Sessions never wait for each other. A black-holed IdP so costs at most one slow request
per session per back-off window. Outcomes:

- roles changed: ``auth.eligibility_changed`` with the added and removed roles; open
  activations of a removed role close as ``ineligible`` at once (``role.deactivated``);
- the IdP refuses (user disabled, logged out, SSO session over): the session ends
  (``auth.session_expired``, reason ``idp_session_ended``);
- the IdP is unreachable: the last verified eligibility holds for
  ``auth_eligibility_max_stale_seconds``, then the session ends (fail closed,
  ``eligibility_unverified``).

A step-up also brings a fresh ID token and refreshes eligibility the same way. Every
validated ID token (sign-in, step-up, refresh) also writes the realm roles to
``users.roles`` for background authority (``auth.directory``, review RR-3).
"""

import asyncio
from dataclasses import replace
from datetime import datetime

import structlog
from sqlalchemy.exc import SQLAlchemyError

from vibesoar_api.auth.activations import SYSTEM_ACTOR
from vibesoar_api.auth.claims import IdentityError, IdTokenClaims, identity_from_claims
from vibesoar_api.auth.directory import DirectoryFacts, RoleSync, SyncSource, sync_roles
from vibesoar_api.auth.events import AuthEvent, AuthEventType
from vibesoar_api.auth.oidc import IdpLogout, OidcError
from vibesoar_api.auth.runtime import AuthRuntime
from vibesoar_api.auth.sessions import AuthSession
from vibesoar_contracts.enums import Role
from vibesoar_policy.roles import ALWAYS_ACTIVE, default_role, max_duration

log = structlog.get_logger("vibesoar.auth")

DEFAULT_CONFLICT = "default_conflict"
"""``role.activation_refused`` reason: the default role was skipped at sign-in."""


async def sync_directory(
    runtime: AuthRuntime, session: AuthSession, now: datetime, source: SyncSource
) -> None:
    """The validated realm roles of ``session`` into ``users.roles`` (RR-3), and its groups and
    clearance into the directory (ADR 0017, C12)."""
    await sync_roles(
        runtime.directory,
        RoleSync(
            user_id=session.user_id,
            display_name=session.display_name,
            roles=session.eligible_roles,
            validated_at=now,
            source=source,
            session_id=session.session_id,
            facts=DirectoryFacts(session.group_ids, session.max_classification),
        ),
    )


async def open_default_role(runtime: AuthRuntime, session: AuthSession, now: datetime) -> None:
    """The session's default role, time boxed by its role and by the session (R1, R2).

    When the person holds a conflicting role in another live session, this session starts
    without its default, and that refusal is on the audit trail (RR-6)."""
    role = session.default_role
    if role is None or role in ALWAYS_ACTIVE:
        return
    expires_at = min(now + max_duration(role), session.expires_at(runtime.absolute))
    live = await live_sessions(runtime, session, now)
    opened = await runtime.activations.open_default(session, role, expires_at, now, live)
    if opened is None:
        log.warning("auth.default_role_conflicts", session_id=session.session_id)
        await runtime.activations.record_refusal(session, role, DEFAULT_CONFLICT, now)


async def live_sessions(
    runtime: AuthRuntime, session: AuthSession, now: datetime
) -> frozenset[str]:
    """The person's sessions that still run, this one included."""
    others = await runtime.sessions.live_session_ids(
        session.user_id, now, idle=runtime.idle, absolute=runtime.absolute
    )
    return others | {session.session_id}


def default_for(claims: IdTokenClaims, eligible: frozenset[Role]) -> Role | None:
    return default_role(eligible, claims.knots_default_role)


async def end_session(
    runtime: AuthRuntime,
    key: str,
    session: AuthSession,
    now: datetime,
    *,
    event: AuthEventType,
    reason: str | None,
    actor_id: str,
    idp_logout: IdpLogout | None = None,
) -> None:
    """Delete the session, close its activations, record why. When the activations
    cannot be closed now they still end by time (and the next sweep closes them).
    ``idp_logout``: what sign-out did to the IdP's SSO session (``auth.logout`` only)."""
    await runtime.sessions.delete(key)
    try:
        await runtime.activations.end_session(session, now, actor_id)
    except (SQLAlchemyError, OSError):
        log.warning("auth.activations_unavailable", session_id=session.session_id)
    await runtime.events.record(
        AuthEvent(event, session.user_id, session.session_id, reason, idp_logout=idp_logout)
    )


def _changed(old: frozenset[Role], new: frozenset[Role]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    return tuple(sorted(r.value for r in new - old)), tuple(sorted(r.value for r in old - new))


async def apply_identity(
    runtime: AuthRuntime,
    session: AuthSession,
    claims: IdTokenClaims,
    now: datetime,
    refresh_token: str | None,
    source: SyncSource,
) -> AuthSession | None:
    """``session`` with the eligibility of a freshly validated ID token, or ``None`` when
    the token describes someone else (the caller ends the session). The roles also go to
    the directory (RR-3)."""
    try:
        identity = identity_from_claims(claims)
    except IdentityError:
        return None
    if identity.user_id != session.user_id:
        return None
    added, removed = _changed(session.eligible_roles, identity.roles)
    if added or removed:
        await runtime.events.record(
            AuthEvent(
                AuthEventType.ELIGIBILITY_CHANGED,
                session.user_id,
                session.session_id,
                reason="idp_roles_changed",
                roles_added=added,
                roles_removed=removed,
            )
        )
    updated = replace(
        session,
        display_name=identity.display_name,
        eligible_roles=identity.roles,
        group_ids=identity.group_ids,
        max_classification=identity.max_classification,
        eligibility_checked_at=now,
        eligibility_attempted_at=None,
        refresh_token=refresh_token or session.refresh_token,
    )
    await sync_directory(runtime, updated, now, source)
    return updated


def _checked(session: AuthSession) -> datetime:
    return session.eligibility_checked_at or session.created_at


def _within_stale(runtime: AuthRuntime, session: AuthSession, now: datetime) -> bool:
    return now - _checked(session) < runtime.eligibility_max_stale


def refresh_due(runtime: AuthRuntime, session: AuthSession, now: datetime) -> bool:
    """The interval has passed and the back-off after an unreachable IdP too. Past the
    stale limit always (one last attempt, then the session fails closed)."""
    if now - _checked(session) < runtime.eligibility_refresh:
        return False
    if not _within_stale(runtime, session, now):
        return True
    attempted = session.eligibility_attempted_at
    return attempted is None or now - attempted >= runtime.eligibility_retry


async def refresh_eligibility(
    runtime: AuthRuntime, key: str, session: AuthSession, now: datetime
) -> AuthSession | None:
    """The session with current eligibility, or ``None`` when it ended.

    While a refresh runs already, a session within its stale window gets the last verified
    eligibility at once. The refresh is shielded: it finishes, and its result is stored,
    even when this request's client goes away, so the rotated refresh token is never lost
    half-way."""
    if not refresh_due(runtime, session, now):
        return session
    session_id = session.session_id
    running = runtime.refreshing.get(session_id)
    if running is not None:
        if _within_stale(runtime, session, now):
            return session
        return await asyncio.shield(running)
    running = asyncio.ensure_future(_refresh(runtime, key, now))
    runtime.refreshing[session_id] = running

    def _done(finished: "asyncio.Future[AuthSession | None]") -> None:
        if runtime.refreshing.get(session_id) is finished:
            del runtime.refreshing[session_id]

    running.add_done_callback(_done)
    return await asyncio.shield(running)


async def _refresh(runtime: AuthRuntime, key: str, now: datetime) -> AuthSession | None:
    """Re-reads eligibility at the IdP.

    Without a refresh token from the IdP, eligibility cannot be re-read, so the last
    verified one holds only as long as during an IdP outage (fail closed). Requests that
    touched the session during the refresh keep their activity."""
    current = await runtime.sessions.get(key)
    if current is None:
        return None
    if not refresh_due(runtime, current, now):
        return current
    if current.refresh_token is None:
        return await _refresh_failed(runtime, key, current, now, "idp_unavailable")
    try:
        async with asyncio.timeout(runtime.settings.auth_eligibility_refresh_timeout_seconds):
            tokens = await runtime.oidc.refresh(current.refresh_token)
            claims = await runtime.oidc.validate_refreshed_id_token(
                tokens.id_token, subject=current.subject, now=now
            )
    except TimeoutError:
        return await _refresh_failed(runtime, key, current, now, "idp_unavailable")
    except OidcError as exc:
        return await _refresh_failed(runtime, key, current, now, exc.reason)
    updated = await apply_identity(
        runtime, current, claims, now, tokens.refresh_token, SyncSource.REFRESH
    )
    if updated is None:
        return await _refresh_failed(runtime, key, current, now, "subject_mismatch")
    latest = await runtime.sessions.get(key)
    if latest is None:
        return None
    last_activity = max(latest.last_seen_at, updated.last_seen_at)
    updated = replace(updated, last_seen_at=last_activity)
    if not await runtime.sessions.replace(key, updated):
        return None
    return updated


async def _refresh_failed(
    runtime: AuthRuntime, key: str, session: AuthSession, now: datetime, reason: str
) -> AuthSession | None:
    """An IdP outage within the stale window keeps the session and records the attempt,
    so the next attempt waits for the back-off (RR-1). Any other failure ends it."""
    if reason == "idp_unavailable":
        if _within_stale(runtime, session, now):
            log.warning("auth.eligibility_refresh_unavailable", session_id=session.session_id)
            latest = await runtime.sessions.get(key) or session
            waiting = replace(latest, eligibility_attempted_at=now)
            await runtime.sessions.replace(key, waiting)
            return waiting
        reason = "eligibility_unverified"
    await end_session(
        runtime,
        key,
        session,
        now,
        event=AuthEventType.SESSION_EXPIRED,
        reason=reason,
        actor_id=SYSTEM_ACTOR,
    )
    return None
