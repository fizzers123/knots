"""Login, callback, step-up, logout and ``GET /me``.

The browser endpoints are top-level navigations, not JSON calls of the generated client,
so they stay out of the OpenAPI schema. ``GET /me`` implements the ``getMe`` contract.
"""

import asyncio
import hmac
import re
from dataclasses import replace
from enum import StrEnum
from typing import Annotated
from urllib.parse import urlencode

import structlog
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import Response

from vibesoar_api.auth.claims import (
    USER_ID_RE,
    IdentityError,
    IdTokenClaims,
    TokenResponse,
    identity_from_claims,
    mfa_methods,
)
from vibesoar_api.auth.directory import SyncSource
from vibesoar_api.auth.events import AuthEvent, AuthEventType, bind_source_ip
from vibesoar_api.auth.lifecycle import (
    apply_identity,
    default_for,
    end_session,
    open_default_role,
    sync_directory,
)
from vibesoar_api.auth.middleware import current_activations, current_session
from vibesoar_api.auth.oidc import IdpLogout, OidcError
from vibesoar_api.auth.runtime import (
    LOGIN_COOKIE,
    MAX_LOGIN_BINDINGS,
    SESSION_COOKIE,
    AuthRuntime,
    clear_cookie,
    get_runtime,
    login_bindings,
)
from vibesoar_api.auth.sessions import (
    DEMO_NO_MFA,
    AuthSession,
    FlowPurpose,
    PendingLogin,
    new_token,
    token_key,
)
from vibesoar_api.auth.settings import AuthSettings
from vibesoar_api.auth.view import session_view
from vibesoar_api.directory.service import direct_reports
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_contracts.enums import ErrorCode, Role
from vibesoar_contracts.org import Session, UserSummary
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)
log = structlog.get_logger("vibesoar.auth")

Runtime = Annotated[AuthRuntime, Depends(get_runtime)]
ReturnTo = Annotated[str, Query(alias="returnTo", max_length=2000)]

_SAFE_PATH = re.compile(r"^/(?![/\\])[\x21-\x7e]*$")
_SAFE_CODE = re.compile(r"^[a-z0-9_]{1,64}$")

LOCAL_DEV_NO_MFA = "local-dev-no-mfa"
MFA_MESSAGE = (
    "Login rejected: multi-factor authentication is required. "
    "Sign in again and confirm with your one-time code (TOTP)."
)


def _safe_return_to(value: str) -> str:
    """Only same-origin paths: no scheme, no host, no ``//`` (open redirect)."""
    return value if _SAFE_PATH.fullmatch(value) else "/"


async def _direct_reports_of_employee(db: AsyncSession, principal: Principal) -> list[UserSummary]:
    """The portal's "a person I manage" (KN-024). Only the portal asks for it; a database
    outage leaves the list empty rather than failing the session (NFR-12)."""
    if Role.EMPLOYEE not in principal.roles:
        return []
    try:
        return await direct_reports(db, principal.user_id)
    except SQLAlchemyError:
        log.warning("me.direct_reports_unavailable")
        return []


def _known_user(claims: IdTokenClaims | None) -> str | None:
    name = (claims.preferred_username or "").lower() if claims else ""
    return name if USER_ID_RE.fullmatch(name) else None


def _oidc_failure(exc: OidcError) -> ApiError:
    if exc.reason == "idp_unavailable":
        return ApiError(503, ErrorCode.INTERNAL, exc.message, {"reason": exc.reason})
    return ApiError(401, ErrorCode.UNAUTHENTICATED, exc.message, {"reason": exc.reason})


async def _start_flow(
    request: Request,
    runtime: AuthRuntime,
    purpose: FlowPurpose,
    return_to: str,
    session_key: str | None,
) -> Response:
    """Redirects to the IdP. A flow started while another is still out in this browser (a
    second tab, two 401s at once) keeps the other's binding next to its own, so whichever
    the IdP completes finds its binding (FT-094). Every binding is a fresh random token."""
    state, nonce, verifier, browser_token = new_token(), new_token(), new_token(), new_token()
    try:
        url = await runtime.oidc.authorization_url(
            state=state,
            nonce=nonce,
            code_verifier=verifier,
            force_login=purpose is FlowPurpose.STEP_UP,
        )
    except OidcError as exc:
        raise _oidc_failure(exc) from exc
    await runtime.pending.put(
        state,
        PendingLogin(
            browser_key=token_key(browser_token),
            code_verifier=verifier,
            nonce=nonce,
            purpose=purpose,
            return_to=_safe_return_to(return_to),
            created_at=runtime.clock(),
            session_key=session_key,
        ),
    )
    response = RedirectResponse(url, status_code=302)
    response.headers["Cache-Control"] = "no-store"
    earlier = login_bindings(request.cookies.get(LOGIN_COOKIE, ""))
    runtime.set_login_cookie(response, (*earlier[-(MAX_LOGIN_BINDINGS - 1) :], browser_token))
    return response


@router.get("/auth/login", include_in_schema=False)
async def login(request: Request, runtime: Runtime, return_to: ReturnTo = "/") -> Response:
    """Start the authorization code flow with PKCE."""
    return await _start_flow(request, runtime, FlowPurpose.LOGIN, return_to, None)


@router.get("/auth/step-up", include_in_schema=False)
async def step_up(
    request: Request,
    runtime: Runtime,
    _: Annotated[Principal, Depends(get_principal)],
    return_to: ReturnTo = "/",
) -> Response:
    """Force a fresh MFA sign-in for the current user and stamp ``stepUpAt``."""
    current = current_session(request)
    if current is None:
        raise ApiError(401, ErrorCode.UNAUTHENTICATED, "Authentication required")
    return await _start_flow(request, runtime, FlowPurpose.STEP_UP, return_to, current[0])


@router.get("/auth/callback", include_in_schema=False)
async def callback(
    request: Request,
    runtime: Runtime,
    code: Annotated[str | None, Query(max_length=4096)] = None,
    state: Annotated[str | None, Query(max_length=512)] = None,
    error: Annotated[str | None, Query(max_length=200)] = None,
    iss: Annotated[str | None, Query(max_length=2000)] = None,
) -> Response:
    """Redirect target of the IdP. Validates everything, then creates or upgrades a session.

    A refused flow gives a browser the web app's page that offers one new sign-in, not raw
    JSON (FT-094), with the flow's own return path only when it is this browser's flow.
    The ``iss`` parameter must name the IdP the flow started with (RFC 9207)."""
    bind_source_ip(request)
    pending = await runtime.pending.pop(state) if state else None
    bound = pending is not None and _bound_to_browser(request, pending)
    expired = pending is not None and runtime.clock() - pending.created_at > runtime.login_timeout
    if pending is None or not bound or expired:
        refused = "unknown_state" if pending is None else "unbound" if not bound else "expired"
        log.info("auth.callback_refused", reason=refused)
        if _wants_page(request):
            back = pending.return_to if pending is not None and bound else "/"
            return _login_expired_page(runtime, back)
        raise ApiError(
            400,
            ErrorCode.BAD_REQUEST,
            "The login request is invalid or has expired. Start the login again.",
        )
    if iss is not None and iss != runtime.settings.oidc_issuer:
        raise ApiError(401, ErrorCode.UNAUTHENTICATED, "Unexpected identity provider")
    if error is not None:
        reason = error if _SAFE_CODE.fullmatch(error) else "idp_error"
        raise ApiError(
            401,
            ErrorCode.UNAUTHENTICATED,
            "The identity provider did not complete the login",
            {"reason": reason},
        )
    if not code:
        raise ApiError(400, ErrorCode.BAD_REQUEST, "Authorization code is missing")

    try:
        tokens = await runtime.oidc.exchange_code(code, pending.code_verifier)
        claims = await runtime.oidc.validate_id_token(
            tokens.id_token, nonce=pending.nonce, now=runtime.clock()
        )
    except OidcError as exc:
        await _reject(runtime, pending, None, exc.reason)
        raise _oidc_failure(exc) from exc

    methods = _accepted_mfa_methods(runtime.settings, claims)
    if not methods:
        await _reject(runtime, pending, claims, "mfa_required")
        raise ApiError(
            401,
            ErrorCode.MFA_REQUIRED,
            MFA_MESSAGE,
            {"loginUrl": f"{API_PREFIX}/auth/login"},
        )

    if pending.purpose is FlowPurpose.STEP_UP:
        response = await _complete_step_up(runtime, pending, claims, methods, tokens)
    else:
        response = await _complete_login(runtime, pending, claims, methods, tokens)
    clear_cookie(response, LOGIN_COOKIE)
    response.headers["Cache-Control"] = "no-store"
    return response


def _bound_to_browser(request: Request, pending: PendingLogin) -> bool:
    """Login CSRF: one of this browser's login bindings is the flow's (``browser_key``)."""
    found = [
        hmac.compare_digest(token_key(token), pending.browser_key)
        for token in login_bindings(request.cookies.get(LOGIN_COOKIE, ""))
    ]
    return any(found)


def _wants_page(request: Request) -> bool:
    """A top-level navigation of a browser (it asks for HTML), not a script or a client."""
    return "text/html" in request.headers.get("accept", "")


def _login_expired_page(runtime: AuthRuntime, return_to: str) -> Response:
    """The signed-out page with ``result=login-expired``: no session, one "Sign in again"."""
    query = {"result": SignedOutResult.LOGIN_EXPIRED.value}
    if return_to != "/":
        query["returnTo"] = return_to
    base = runtime.settings.auth_web_base_url.rstrip("/")
    response = RedirectResponse(f"{base}{SIGNED_OUT_PATH}?{urlencode(query)}", status_code=303)
    response.headers["Cache-Control"] = "no-store"
    return response


async def _reject(
    runtime: AuthRuntime, pending: PendingLogin, claims: IdTokenClaims | None, reason: str
) -> None:
    kind = (
        AuthEventType.STEP_UP_REJECTED
        if pending.purpose is FlowPurpose.STEP_UP
        else AuthEventType.LOGIN_REJECTED
    )
    await runtime.events.record(AuthEvent(kind, _known_user(claims), reason=reason))


def _no_mfa_reason(methods: tuple[str, ...]) -> str | None:
    """``demo_no_mfa`` on the audit event of a demo password-only sign-in or step-up."""
    return "demo_no_mfa" if DEMO_NO_MFA in methods else None


def _accepted_mfa_methods(settings: AuthSettings, claims: IdTokenClaims) -> tuple[str, ...]:
    """The second factors the token proves, or the marked stand-in of a stack without them.

    ``local-dev-no-mfa`` is for local development only (validated in ``AuthSettings``).
    ``DEMO_NO_MFA`` is a demo stack without one-time codes (LV-050), for sign-in and
    step-up alike: the step-up still forces a fresh password entry at the IdP
    (``prompt=login``, fresh ``auth_time``), only the second factor is missing. Both are
    marked so they are visible in the session and the audit trail."""
    methods = mfa_methods(
        claims,
        amr_values=settings.auth_mfa_amr_values,
        acr_values=settings.auth_mfa_acr_values,
    )
    if not methods and settings.auth_local_dev_skip_mfa:
        methods = (LOCAL_DEV_NO_MFA,)
    if not methods and settings.auth_demo_password_only:
        methods = (DEMO_NO_MFA,)
    return methods


def _landing(runtime: AuthRuntime, return_to: str) -> RedirectResponse:
    target = runtime.settings.auth_web_base_url.rstrip("/") + return_to
    return RedirectResponse(target, status_code=303)


async def _complete_login(
    runtime: AuthRuntime,
    pending: PendingLogin,
    claims: IdTokenClaims,
    methods: tuple[str, ...],
    tokens: TokenResponse,
) -> Response:
    """A new session with a fresh random token: a cookie planted before login is never
    promoted. Least privilege (LV-040 R1): only the default role (and ``employee``)
    starts active, opened before the session exists, so a failure leaves no session
    without its row."""
    try:
        identity = identity_from_claims(claims)
    except IdentityError as exc:
        await _reject(runtime, pending, claims, "unknown_user")
        raise ApiError(403, ErrorCode.FORBIDDEN, "This account is not set up for KNOTS") from exc
    now = runtime.clock()
    session = AuthSession(
        session_id=AuthSession.new_id(),
        subject=claims.sub,
        user_id=identity.user_id,
        display_name=identity.display_name,
        eligible_roles=identity.roles,
        group_ids=identity.group_ids,
        max_classification=identity.max_classification,
        mfa_methods=methods,
        created_at=now,
        last_seen_at=now,
        default_role=default_for(claims, identity.roles),
        eligibility_checked_at=now,
        refresh_token=tokens.refresh_token,
    )
    await open_default_role(runtime, session, now)
    await sync_directory(runtime, session, now, SyncSource.SIGN_IN)
    token = new_token()
    await runtime.sessions.put(token_key(token), session)
    await runtime.events.record(
        AuthEvent(
            AuthEventType.LOGIN_SUCCEEDED,
            session.user_id,
            session.session_id,
            reason=_no_mfa_reason(methods),
        )
    )
    response = _landing(runtime, pending.return_to)
    runtime.set_session_cookie(response, token)
    return response


async def _complete_step_up(
    runtime: AuthRuntime,
    pending: PendingLogin,
    claims: IdTokenClaims,
    methods: tuple[str, ...],
    tokens: TokenResponse,
) -> Response:
    """Upgrades the signed-in session. The fresh ID token also refreshes eligibility
    (LV-040 R6). New privileges, new token: the pre-step-up cookie stops working. The
    old key is remembered as rotated, so a request that left with the old cookie and
    answers after this one does not clear the new cookie (RR-8): it gets its 401, the
    browser keeps the new session."""
    key = pending.session_key
    session = await runtime.sessions.get(key) if key else None
    now = runtime.clock()
    if (
        key is None
        or session is None
        or session.is_expired(now, idle=runtime.idle, absolute=runtime.absolute)
    ):
        await _reject(runtime, pending, claims, "session_ended")
        raise ApiError(401, ErrorCode.UNAUTHENTICATED, "Your session has ended. Sign in again.")
    if not hmac.compare_digest(claims.sub, session.subject):
        await _reject(runtime, pending, claims, "subject_mismatch")
        raise ApiError(403, ErrorCode.FORBIDDEN, "Step-up must be completed by the signed-in user")
    skew = runtime.settings.oidc_clock_skew_seconds
    if claims.auth_time is None or claims.auth_time < pending.created_at.timestamp() - skew:
        await _reject(runtime, pending, claims, "not_reauthenticated")
        raise ApiError(
            401,
            ErrorCode.STEP_UP_REQUIRED,
            "The identity provider did not re-authenticate you. Try the step-up again.",
            {"reason": "not_reauthenticated"},
        )
    refreshed = await apply_identity(
        runtime, session, claims, now, tokens.refresh_token, SyncSource.STEP_UP
    )
    if refreshed is None:
        await _reject(runtime, pending, claims, "subject_mismatch")
        raise ApiError(403, ErrorCode.FORBIDDEN, "Step-up must be completed by the signed-in user")
    upgraded = replace(refreshed, step_up_at=now, last_seen_at=now, mfa_methods=methods)
    token = new_token()
    await runtime.sessions.delete(key)
    await runtime.sessions.put(token_key(token), upgraded)
    runtime.remember_rotated(key, now)
    await runtime.events.record(
        AuthEvent(
            AuthEventType.STEP_UP_SUCCEEDED,
            upgraded.user_id,
            upgraded.session_id,
            reason=_no_mfa_reason(methods),
        )
    )
    response = _landing(runtime, pending.return_to)
    runtime.set_session_cookie(response, token)
    return response


SIGNED_OUT_PATH = "/signed-out"
"""The web app's signed-out page (``apps/web/src/shell/SignedOutPage.tsx``)."""


class SignedOutResult(StrEnum):
    """``?result=`` of the signed-out page: what the page tells the person."""

    ENDED = "ended"
    """The KNOTS session and the IdP's SSO session are both over."""
    SSO_OPEN = "sso-open"
    """The KNOTS session is over; the IdP's SSO session could not be ended (or there was
    no KNOTS session to name it), so it may still be open."""
    LOGIN_EXPIRED = "login-expired"
    """A sign-in came back that KNOTS refused: unknown, already used, from another
    browser or older than ``login_timeout``. Nothing was signed in (FT-094)."""


def signed_out_url(runtime: AuthRuntime, outcome: IdpLogout | None) -> str:
    result = SignedOutResult.ENDED if outcome is IdpLogout.ENDED else SignedOutResult.SSO_OPEN
    base = runtime.settings.auth_web_base_url.rstrip("/")
    return f"{base}{SIGNED_OUT_PATH}?{urlencode({'result': result.value})}"


async def _latest_refresh_token(runtime: AuthRuntime, key: str, session: AuthSession) -> str | None:
    """The session's current refresh token. An eligibility refresh that is running for
    this session rotates it, so wait for that one (bounded) and read the store again."""
    running = runtime.refreshing.get(session.session_id)
    if running is not None:
        await asyncio.wait([running], timeout=runtime.settings.auth_idp_logout_timeout_seconds)
    latest = await runtime.sessions.get(key)
    return (latest or session).refresh_token


async def _end_idp_session(runtime: AuthRuntime, refresh_token: str | None) -> IdpLogout:
    if refresh_token is None:
        return IdpLogout.UNLINKED
    try:
        async with asyncio.timeout(runtime.settings.auth_idp_logout_timeout_seconds):
            return await runtime.oidc.end_idp_session(refresh_token)
    except TimeoutError:
        return IdpLogout.UNAVAILABLE


async def _finish_logout(
    runtime: AuthRuntime, key: str, session: AuthSession, refresh_token: str | None
) -> IdpLogout:
    outcome = await _end_idp_session(runtime, refresh_token)
    if outcome is not IdpLogout.ENDED:
        log.warning("auth.idp_logout_failed", session_id=session.session_id, outcome=outcome.value)
    await end_session(
        runtime,
        key,
        session,
        runtime.clock(),
        event=AuthEventType.LOGOUT,
        reason=None,
        actor_id=session.user_id,
        idp_logout=outcome,
    )
    return outcome


@router.post("/auth/logout", include_in_schema=False)
async def logout(request: Request, runtime: Runtime) -> Response:
    """End the KNOTS session, then the IdP's SSO session on the back channel (GAPS G2).

    The browser goes straight to the web app's signed-out page: no IdP page in between
    and no token in any URL (no ``id_token_hint``). The KNOTS session ends first, so it is
    over whatever the IdP does; when the IdP cannot end its session (unreachable, slow,
    refusing) the page says the single sign-on session may still be open (NFR-12). One
    ``auth.logout`` record says what became of the IdP session (``idpLogout``,
    ``idpSessionEnded``). Fail safe: the cookie stops working before the IdP is asked
    anything. The rest is shielded: a browser that goes away mid-way still gets its
    activations closed and its one audit record.

    A form POST gets a 303 to the signed-out page. The web app's script asks with
    ``Accept: application/json`` and gets ``{"redirectTo": ...}`` instead.
    """
    bind_source_ip(request)
    current = current_session(request)
    outcome: IdpLogout | None = None
    if current is not None:
        key, session = current
        refresh_token = await _latest_refresh_token(runtime, key, session)
        await runtime.sessions.delete(key)
        outcome = await asyncio.shield(_finish_logout(runtime, key, session, refresh_token))
    target = signed_out_url(runtime, outcome)
    response: Response
    if "application/json" in request.headers.get("accept", ""):
        response = JSONResponse({"redirectTo": target})
    else:
        response = RedirectResponse(target, status_code=303)
    response.headers["Cache-Control"] = "no-store"
    clear_cookie(response, SESSION_COOKIE)
    return response


@router.get(
    "/me",
    operation_id="getMe",
    summary="The caller's session and roles",
    tags=["session"],
    response_model=Session,
)
async def get_me(
    request: Request,
    runtime: Runtime,
    principal: Annotated[Principal, Depends(get_principal)],
    db: Annotated[AsyncSession, Depends(get_session, scope="function")],
) -> Session:
    current = current_session(request)
    if current is None:
        raise ApiError(401, ErrorCode.UNAUTHENTICATED, "Authentication required")
    session = current[1]
    reports = await _direct_reports_of_employee(db, principal)
    return session_view(runtime, session, current_activations(request), runtime.clock(), reports)
