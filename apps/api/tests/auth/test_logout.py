"""Sign-out without the IdP's "Do you want to log out?" (GP-003, decision G2).

The API ends its own session first, then the IdP's SSO session on the back channel with
the session's refresh token; the browser goes straight to the web app's signed-out page.
No token in any URL. An IdP that is down, slow or refusing never keeps the KNOTS session
alive, and the page then says the single sign-on session may still be open.
"""

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import replace
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from vibesoar_api.auth import AuthRuntime
from vibesoar_api.auth.events import AuthEventType
from vibesoar_api.auth.oidc import IdpLogout, OidcClient
from vibesoar_api.auth.runtime import SESSION_COOKIE
from vibesoar_api.auth.sessions import (
    AuthSession,
    InMemoryPendingLoginStore,
    InMemorySessionStore,
    token_key,
)
from vibesoar_api.security import DbRolePosture, SecuritySettings
from vibesoar_api.security import install as install_security

from .fakes import (
    CLIENT_ID,
    ISSUER,
    WEB,
    FakeClock,
    FakeIdp,
    Harness,
    RecordingSink,
    build_app,
    make_settings,
)

LOGOUT = "/api/v1/auth/logout"
ENDED = f"{WEB}/signed-out?result=ended"
SSO_OPEN = f"{WEB}/signed-out?result=sso-open"


type LogoutHook = Callable[[OidcClient, str], Awaitable[IdpLogout]]


class HookedOidcClient(OidcClient):
    """The real client, with the back-channel logout replaced by ``hook``."""

    def __init__(self, harness: Harness, hook: LogoutHook) -> None:
        super().__init__(
            harness.runtime.settings, transport=httpx.MockTransport(harness.idp.handle)
        )
        self._hook = hook

    async def end_idp_session(self, refresh_token: str) -> IdpLogout:
        return await self._hook(self, refresh_token)

    async def real_end_idp_session(self, refresh_token: str) -> IdpLogout:
        return await super().end_idp_session(refresh_token)


async def _session(harness: Harness) -> tuple[str, AuthSession]:
    cookie = harness.session_cookie()
    assert cookie is not None
    session = await harness.runtime.sessions.get(token_key(cookie))
    assert session is not None
    return cookie, session


async def _signed_out(harness: Harness, cookie: str) -> bool:
    harness.client.cookies.update({SESSION_COOKIE: cookie})
    gone = (await harness.client.get("/probe/whoami")).status_code == 401
    harness.client.cookies.clear()
    return gone


async def test_logout_ends_the_idp_session_on_the_back_channel(harness: Harness) -> None:
    await harness.login()
    cookie, session = await _session(harness)
    refresh_token = session.refresh_token
    assert refresh_token is not None

    response = await harness.client.post(LOGOUT)

    assert response.headers["location"] == ENDED
    keycloak_logout_form = {"client_id": CLIENT_ID, "refresh_token": refresh_token}
    assert harness.idp.logouts == [keycloak_logout_form]
    idp_session_over = refresh_token not in harness.idp.refresh_tokens
    assert idp_session_over
    assert await _signed_out(harness, cookie)


async def test_one_audit_record_says_the_idp_session_ended(harness: Harness) -> None:
    await harness.login()
    _, session = await _session(harness)
    before = len(harness.sink.events)

    await harness.client.post(LOGOUT)

    events = harness.sink.events[before:]
    assert [e.type for e in events] == [AuthEventType.LOGOUT]
    assert events[0].payload() == {
        "sessionId": session.session_id,
        "idpLogout": "ended",
        "idpSessionEnded": True,
    }
    assert events[0].user_id == "rkeller"


async def test_no_token_in_any_url_or_answer(harness: Harness) -> None:
    await harness.login()
    for accept in ("text/html", "application/json"):
        if harness.session_cookie() is None:
            await harness.login()
        response = await harness.client.post(LOGOUT, headers={"Accept": accept})
        target = (
            response.json()["redirectTo"]
            if accept == "application/json"
            else response.headers["location"]
        )
        parts = urlsplit(target)
        origin_never_the_idp = f"{parts.scheme}://{parts.netloc}"
        assert origin_never_the_idp == WEB
        assert parse_qs(parts.query) == {"result": ["ended"]}
        assert not parts.fragment
        for secret in harness.idp.issued:
            assert secret not in target
            assert secret not in response.text
            assert all(secret not in v for _, v in response.headers.items())


@pytest.mark.parametrize(
    ("status", "outcome"),
    [(400, IdpLogout.REFUSED), (401, IdpLogout.REFUSED), (503, IdpLogout.UNAVAILABLE)],
)
async def test_an_idp_that_does_not_end_its_session_is_reported(
    harness: Harness, status: int, outcome: IdpLogout
) -> None:
    await harness.login()
    cookie, _ = await _session(harness)
    harness.idp.logout_status = status

    response = await harness.client.post(LOGOUT)

    assert response.headers["location"] == SSO_OPEN
    assert harness.session_cookie() is None
    assert await _signed_out(harness, cookie)
    event = harness.sink.events[-1]
    assert event.type is AuthEventType.LOGOUT
    assert event.payload()["idpLogout"] == outcome.value
    assert event.payload()["idpSessionEnded"] is False


async def test_an_unreachable_idp_still_ends_the_knots_session(harness: Harness) -> None:
    await harness.login()
    cookie, _ = await _session(harness)
    harness.runtime.oidc._metadata = None
    harness.idp.down = True

    response = await harness.client.post(LOGOUT)

    assert response.status_code == 303
    assert response.headers["location"] == SSO_OPEN
    assert harness.session_cookie() is None
    assert await _signed_out(harness, cookie)
    event = harness.sink.events[-1]
    assert (event.type, event.idp_logout) == (AuthEventType.LOGOUT, IdpLogout.UNAVAILABLE)
    assert event.payload()["idpSessionEnded"] is False


async def test_an_idp_down_after_discovery_is_unavailable_too(harness: Harness) -> None:
    """The login caches the discovery before the IdP goes down."""
    await harness.login()
    harness.idp.down = True

    response = await harness.client.post(LOGOUT)

    assert response.headers["location"] == SSO_OPEN
    assert harness.sink.events[-1].idp_logout is IdpLogout.UNAVAILABLE


async def test_a_black_holed_idp_is_cut_off(harness: Harness) -> None:
    await harness.login()
    cookie, _ = await _session(harness)
    harness.runtime.settings = harness.runtime.settings.model_copy(
        update={"auth_idp_logout_timeout_seconds": 0.05}
    )
    calls: list[str] = []

    async def black_hole(_: OidcClient, refresh_token: str) -> IdpLogout:
        calls.append(refresh_token)
        await asyncio.sleep(30)
        return IdpLogout.ENDED

    harness.runtime.oidc = HookedOidcClient(harness, black_hole)
    started = time.monotonic()

    response = await harness.client.post(LOGOUT)

    assert time.monotonic() - started < 5
    assert calls
    assert response.headers["location"] == SSO_OPEN
    assert await _signed_out(harness, cookie)
    assert harness.sink.events[-1].idp_logout is IdpLogout.UNAVAILABLE


async def test_the_knots_session_is_gone_before_the_idp_is_asked(harness: Harness) -> None:
    await harness.login()
    cookie, _ = await _session(harness)
    seen: list[bool] = []

    async def check_first(client: OidcClient, refresh_token: str) -> IdpLogout:
        seen.append(await harness.runtime.sessions.get(token_key(cookie)) is None)
        assert isinstance(client, HookedOidcClient)
        return await client.real_end_idp_session(refresh_token)

    harness.runtime.oidc = HookedOidcClient(harness, check_first)

    response = await harness.client.post(LOGOUT)

    assert seen == [True]
    assert response.headers["location"] == ENDED


async def test_a_session_without_refresh_token_cannot_end_the_idp_session(
    harness: Harness,
) -> None:
    await harness.login()
    cookie, session = await _session(harness)
    key = token_key(cookie)
    await harness.runtime.sessions.replace(key, replace(session, refresh_token=None))

    response = await harness.client.post(LOGOUT)

    assert response.headers["location"] == SSO_OPEN
    assert harness.idp.logouts == []
    assert harness.sink.events[-1].idp_logout is IdpLogout.UNLINKED
    assert await _signed_out(harness, cookie)


async def test_logout_uses_the_refresh_token_of_the_last_rotation(harness: Harness) -> None:
    await harness.login()
    _, first = await _session(harness)
    until_the_next_request_refreshes_eligibility = 61
    harness.clock.advance(seconds=until_the_next_request_refreshes_eligibility)
    assert (await harness.client.get("/probe/whoami")).status_code == 200
    _, rotated = await _session(harness)
    assert rotated.refresh_token not in (None, first.refresh_token)

    response = await harness.client.post(LOGOUT)

    assert response.headers["location"] == ENDED
    assert harness.idp.logouts[-1]["refresh_token"] == rotated.refresh_token


async def test_logout_waits_for_a_running_refresh_to_rotate_the_token(harness: Harness) -> None:
    """Another request of this session is half-way through an eligibility refresh: the
    IdP has already rotated the token, the store gets the new one when it finishes."""
    await harness.login()
    cookie, session = await _session(harness)
    key = token_key(cookie)
    runtime = harness.runtime
    stale = session.refresh_token
    assert stale is not None
    claims = harness.idp.refresh_tokens.pop(stale)
    fresh = "rt-rotated-by-a-parallel-request"
    harness.idp.refresh_tokens[fresh] = claims
    running: asyncio.Future[AuthSession | None] = asyncio.get_running_loop().create_future()
    runtime.refreshing[session.session_id] = running

    async def finish() -> None:
        await asyncio.sleep(0.05)
        rotated = replace(session, refresh_token=fresh)
        await runtime.sessions.replace(key, rotated)
        running.set_result(rotated)

    task = asyncio.create_task(finish())
    response = await harness.client.post(LOGOUT)
    await task

    assert response.headers["location"] == ENDED
    assert harness.idp.logouts[-1]["refresh_token"] == fresh


async def test_logout_without_session_still_clears_cookie(harness: Harness) -> None:
    """Nothing names an IdP session, so the page cannot promise it is over."""
    response = await harness.client.post(LOGOUT)

    assert response.status_code == 303
    assert response.headers["location"] == SSO_OPEN
    assert any(h.startswith(f"{SESSION_COOKIE}=") for h in response.headers.get_list("set-cookie"))
    assert harness.sink.events == []
    assert harness.idp.logouts == []


async def test_logout_with_a_stale_cookie_does_not_reach_the_idp(harness: Harness) -> None:
    harness.client.cookies.update({SESSION_COOKIE: "stale-session-token-0123456789"})

    response = await harness.client.post(LOGOUT)

    assert response.headers["location"] == SSO_OPEN
    assert harness.idp.logouts == []


async def test_the_next_sign_in_starts_a_new_idp_session(harness: Harness) -> None:
    """After sign-out the old refresh token is dead at the IdP, and a new sign-in gets a
    new session (the browser part, the password prompt, is the e2e sign-out spec)."""
    await harness.login()
    _, first = await _session(harness)
    await harness.client.post(LOGOUT)

    await harness.login()
    _, second = await _session(harness)

    assert first.refresh_token not in harness.idp.refresh_tokens
    assert second.session_id != first.session_id
    assert second.refresh_token in harness.idp.refresh_tokens


async def test_back_channel_logout_goes_to_the_internal_origin() -> None:
    """Behind a front door (the homelab's Caddy) the API reaches Keycloak on the compose
    network; the issuer and the browser's URLs stay public."""
    internal = "http://keycloak:8080"
    clock = FakeClock()
    idp = FakeIdp(clock)
    hosts: list[str] = []

    def via_internal(request: httpx.Request) -> httpx.Response:
        hosts.append(f"{request.url.scheme}://{request.url.netloc.decode()}")
        public = str(request.url).replace(internal, "https://idp.test", 1)
        return idp.handle(httpx.Request(request.method, public, content=request.content))

    settings = make_settings(
        oidc_internal_url=internal, auth_web_base_url="https://knots.home.arpa"
    )
    runtime = AuthRuntime(
        settings=settings,
        oidc=OidcClient(settings, transport=httpx.MockTransport(via_internal)),
        sessions=InMemorySessionStore(),
        pending=InMemoryPendingLoginStore(ttl=timedelta(minutes=10), max_items=100),
        events=RecordingSink(),
        clock=clock,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=build_app(runtime)),
        base_url="https://testserver",
        follow_redirects=False,
    ) as client:
        harness = Harness(client, idp, clock, RecordingSink(), runtime)
        await harness.login()
        response = await client.post(LOGOUT)

    assert ISSUER.startswith("https://idp.test")
    assert set(hosts) == {internal}
    assert len(idp.logouts) == 1
    assert response.headers["location"] == "https://knots.home.arpa/signed-out?result=ended"


AUTH_REQUESTS_PER_WINDOW = 3


async def _safe_probe() -> DbRolePosture:
    return DbRolePosture(role="vibesoar_api")


def _secured(harness: Harness, **limits: int) -> TestClient:
    """The app behind the security module's guards, CSRF and rate limits, which cover the
    logout route."""
    settings = SecuritySettings.model_validate(
        {
            "environment": "local",
            "auth_web_base_url": WEB,
            "security_rate_limit_auth_per_window": AUTH_REQUESTS_PER_WINDOW,
            "security_rate_limit_auth_per_address_per_window": 6,
        }
        | limits
    )
    app = build_app(harness.runtime)
    install_security(app, settings, probe=_safe_probe)
    return TestClient(app, base_url="https://testserver", follow_redirects=False)


async def test_a_cross_site_logout_is_refused_and_the_session_survives(
    harness: Harness,
) -> None:
    await harness.login()
    cookie, _ = await _session(harness)
    client = _secured(harness)
    client.cookies.set(SESSION_COOKIE, cookie)

    for headers in (
        {"Origin": "https://evil.example"},
        {"Origin": "null"},
        {"Sec-Fetch-Site": "cross-site"},
    ):
        response = client.post(LOGOUT, headers=headers)
        assert response.status_code == 403, headers

    assert harness.idp.logouts == []
    assert not [e for e in harness.sink.events if e.type is AuthEventType.LOGOUT]
    assert client.get("/probe/whoami").status_code == 200
    same_origin = client.post(LOGOUT, headers={"Origin": WEB, "Accept": "application/json"})
    assert same_origin.json() == {"redirectTo": ENDED}


async def test_logout_is_rate_limited(harness: Harness) -> None:
    client = _secured(harness)
    answers = [client.post(LOGOUT).status_code for _ in range(AUTH_REQUESTS_PER_WINDOW + 1)]

    assert answers == [303, 303, 303, 429]
    assert harness.idp.logouts == []
