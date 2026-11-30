"""Activate, deactivate and list role activations (LV-040 R2, R3, R6, R7).

The rules are ``vibesoar_policy.roles``; the rows and their events are written by the
session's ``RoleActivationStore`` under the person's lock. Every refusal answers with a
``details.reason`` from ``ActivationRefusal`` (or ``ticket_unknown``, ``possible_client_data``,
``not_active``).
"""

import base64
import binascii
from datetime import datetime, timedelta
from uuid import UUID

import structlog
from fastapi import Request
from pydantic import JsonValue
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.auth.activations import ActivationRequest, HistoryQuery, RoleActivationStore
from vibesoar_api.auth.dependencies import STEP_UP_PATH
from vibesoar_api.auth.lifecycle import live_sessions
from vibesoar_api.auth.middleware import current_session
from vibesoar_api.auth.runtime import AuthRuntime
from vibesoar_api.auth.sessions import AuthSession
from vibesoar_api.auth.view import session_view
from vibesoar_api.authz import apply_row_security
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.portal.text import free_text
from vibesoar_api.tickets import service as tickets_service
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import ErrorCode, Role
from vibesoar_contracts.org import Session
from vibesoar_contracts.roles import (
    JUSTIFICATION_MAX,
    RoleActivation,
    RoleActivationCreate,
    RoleActivationQuery,
)
from vibesoar_policy.roles import (
    ALWAYS_ACTIVE,
    STEP_UP_MAX_AGE,
    ActivationCheck,
    ActivationRefusal,
    check_activation,
    default_duration,
    max_duration,
)

log = structlog.get_logger("vibesoar.roles")


def _session(request: Request) -> AuthSession:
    """Role activation belongs to a signed-in browser session, never to a test override
    or a service principal."""
    current = current_session(request)
    if current is None:
        raise ApiError(401, ErrorCode.UNAUTHENTICATED, "Authentication required")
    return current[1]


def justification_text(raw: str) -> str:
    """The portal's free-text check (client data refused), then one plain line."""
    cleaned = " ".join(free_text(raw, "justification").split())
    if len(cleaned) > JUSTIFICATION_MAX:
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            f"At most {JUSTIFICATION_MAX} characters",
            {"field": "justification", "reason": "too_long"},
        )
    return cleaned


async def _require_ticket(
    db: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> None:
    """The work item exists and the caller reads it now; one answer for both failures,
    so the reference is no existence oracle."""
    await apply_row_security(db, principal, keep=True)
    try:
        await tickets_service.require_readable(db, principal, ticket_id, now, requester_view=True)
    except ApiError as exc:
        if exc.status != 404:
            raise
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "No work item with this ID that you can read",
            {"field": "ticketId", "reason": "ticket_unknown"},
        ) from exc


def refusal_error(check: ActivationCheck, role: Role) -> ApiError:
    reason = check.refusal
    details: dict[str, JsonValue] = {"reason": reason.value if reason else "refused"}
    match reason:
        case ActivationRefusal.NOT_ELIGIBLE:
            return ApiError(403, ErrorCode.FORBIDDEN, "You are not eligible for this role", details)
        case ActivationRefusal.STEP_UP_REQUIRED:
            details |= {
                "stepUpUrl": STEP_UP_PATH,
                "maxAgeSeconds": int(STEP_UP_MAX_AGE.total_seconds()),
            }
            return ApiError(
                401,
                ErrorCode.STEP_UP_REQUIRED,
                "Activating this role requires a fresh multi-factor sign-in",
                details,
            )
        case ActivationRefusal.DURATION_TOO_LONG | ActivationRefusal.DURATION_TOO_SHORT:
            details |= {
                "field": "durationMinutes",
                "maxDurationMinutes": int(max_duration(role).total_seconds() // 60),
            }
            return ApiError(
                422, ErrorCode.VALIDATION_FAILED, "The time box is out of range", details
            )
        case ActivationRefusal.ROLE_CONFLICT:
            blocking: list[JsonValue] = [r.value for r in sorted(check.conflicts)]
            details["conflictsWith"] = blocking
            return ApiError(
                409,
                ErrorCode.CONFLICT,
                "End the conflicting role first: these roles are never active together",
                details,
            )
        case _:
            return ApiError(409, ErrorCode.CONFLICT, "The role is active already", details)


AUDITED_REFUSALS = frozenset({ActivationRefusal.NOT_ELIGIBLE, ActivationRefusal.ROLE_CONFLICT})
"""Refusals that say something about the person (a role they do not have, a separation of
duties they tried to cross): each is one ``denied`` audit record, as is a justification
refused for client data (``possible_client_data``). A missing step-up is a normal step of
the flow and is not recorded."""
CLIENT_DATA = "possible_client_data"


async def _refused(
    store: RoleActivationStore,
    session: AuthSession,
    role: Role,
    check: ActivationCheck,
    now: datetime,
) -> None:
    if check.refusal in AUDITED_REFUSALS:
        await store.record_refusal(session, role, check.refusal.value, now)


async def _sweep(store: RoleActivationStore, db: AsyncSession, now: datetime) -> None:
    """Close due activations of every session (the audit's ``role.expired``). Bookkeeping
    only: expiry is enforced by time on every request."""
    try:
        await store.sweep(now)
    except (SQLAlchemyError, OSError):
        await db.rollback()
        log.warning("roles.sweep_unavailable")


async def _view(
    runtime: AuthRuntime, store: RoleActivationStore, session: AuthSession, now: datetime
) -> Session:
    activations = await store.current(session, now)
    return session_view(runtime, session, activations, now, [])


async def activate(
    request: Request,
    runtime: AuthRuntime,
    principal: Principal,
    body: RoleActivationCreate,
    db: AsyncSession,
) -> Session:
    """Activate a role for the session. What no input can fix is refused early, before
    looking at the text or the work item. Client data in a justification is an NFR-07
    event: it goes on the audit trail (RR-6)."""
    session = _session(request)
    store = runtime.activations.using(db)
    now = runtime.clock()
    role = body.role
    duration = (
        timedelta(minutes=body.duration_minutes)
        if body.duration_minutes is not None
        else default_duration(role)
    )

    def decide(active: frozenset[Role], elsewhere: frozenset[Role]) -> ActivationCheck:
        return check_activation(
            role,
            eligible=session.eligible_roles,
            active=active,
            duration=duration,
            step_up_at=session.step_up_at,
            now=now,
            elsewhere=elsewhere,
        )

    early = decide(principal.roles, frozenset())
    if early.refusal in {ActivationRefusal.NOT_ELIGIBLE, ActivationRefusal.ALWAYS_ACTIVE}:
        await _refused(store, session, role, early, now)
        raise refusal_error(early, role)
    try:
        justification = justification_text(body.justification)
    except ApiError as exc:
        if exc.details.get("reason") == CLIENT_DATA:
            await store.record_refusal(session, role, CLIENT_DATA, now)
        raise
    if body.ticket_id is not None:
        await _require_ticket(db, principal, body.ticket_id, now)
    expires_at = min(now + duration, session.expires_at(runtime.absolute))
    await _sweep(store, db, now)
    outcome = await store.activate(
        session,
        ActivationRequest(role, expires_at, justification, body.ticket_id),
        now,
        decide,
        await live_sessions(runtime, session, now),
    )
    if isinstance(outcome, ActivationCheck):
        await _refused(store, session, role, outcome, now)
        raise refusal_error(outcome, role)
    return await _view(runtime, store, session, now)


async def deactivate(
    request: Request, runtime: AuthRuntime, role: Role, db: AsyncSession
) -> Session:
    session = _session(request)
    store = runtime.activations.using(db)
    now = runtime.clock()
    if role in ALWAYS_ACTIVE:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "This role is active for the whole session",
            {"reason": ActivationRefusal.ALWAYS_ACTIVE.value},
        )
    ended = await store.deactivate(session, role, now)
    if ended is None:
        raise ApiError(409, ErrorCode.CONFLICT, "The role is not active", {"reason": "not_active"})
    await _sweep(store, db, now)
    return await _view(runtime, store, session, now)


def encode_cursor(item: RoleActivation) -> str:
    raw = f"{item.started_at.isoformat()}|{item.id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, UUID]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        started, row_id = base64.urlsafe_b64decode(padded).decode().split("|")
        moment = datetime.fromisoformat(started)
        if moment.tzinfo is None:
            raise ValueError("naive")
        return moment, UUID(row_id)
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise ApiError(
            422, ErrorCode.VALIDATION_FAILED, "Invalid cursor", {"field": "cursor"}
        ) from exc


async def history(
    runtime: AuthRuntime, principal: Principal, query: RoleActivationQuery, db: AsyncSession
) -> Page[RoleActivation]:
    """Own activations; an **active** auditor reads everyone's (and that read is audited)."""
    auditor = Role.AUDITOR in principal.roles
    if not auditor and query.user_id not in (None, principal.user_id):
        raise ApiError(403, ErrorCode.FORBIDDEN, "Only an auditor reads other people's activations")
    user_id = query.user_id if auditor else principal.user_id
    others = auditor and user_id != principal.user_id
    now = runtime.clock()
    store = runtime.activations.using(db)
    before = decode_cursor(query.cursor) if query.cursor else None
    await _sweep(store, db, now)
    items = await store.history(
        HistoryQuery(
            user_id=user_id,
            active_only=query.active_only,
            before=before,
            limit=query.limit + 1,
            reader_id=principal.user_id if others else None,
        ),
        now,
    )
    page = items[: query.limit]
    more = len(items) > query.limit
    return Page[RoleActivation](
        items=page, next_cursor=encode_cursor(page[-1]) if more and page else None
    )
