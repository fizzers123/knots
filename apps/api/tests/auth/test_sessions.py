"""Server-side sessions: timeouts (NFR-03), logout, stale cookies, store hygiene."""

from datetime import UTC, datetime, timedelta

from vibesoar_api.auth.events import AuthEventType
from vibesoar_api.auth.sessions import (
    FlowPurpose,
    InMemoryPendingLoginStore,
    PendingLogin,
    token_key,
)

from .fakes import START, WEB, Harness

SESSION = "__Host-vibesoar_session"


async def test_unauthenticated_request_is_rejected(harness: Harness) -> None:
    response = await harness.client.get("/probe/whoami")

    assert response.status_code == 401
    assert response.json()["code"] == "unauthenticated"


async def test_me_reports_both_expiry_times(harness: Harness) -> None:
    await harness.login()
    harness.clock.advance(minutes=5)

    body = (await harness.client.get("/api/v1/me")).json()

    assert datetime.fromisoformat(body["expiresAt"]) == START + timedelta(hours=8)
    assert datetime.fromisoformat(body["idleExpiresAt"]) == START + timedelta(minutes=20)


async def test_idle_timeout_is_15_minutes(harness: Harness) -> None:
    await harness.login()
    harness.clock.advance(minutes=14, seconds=59)
    assert (await harness.client.get("/probe/whoami")).status_code == 200

    harness.clock.advance(minutes=15)
    response = await harness.client.get("/probe/whoami")

    assert response.status_code == 401
    assert any(h.startswith(f"{SESSION}=") for h in response.headers.get_list("set-cookie"))
    expired = harness.sink.events[-1]
    assert (expired.type, expired.reason) == (AuthEventType.SESSION_EXPIRED, "idle")
    assert harness.runtime.sessions.__class__.__name__ == "InMemorySessionStore"


async def test_absolute_timeout_is_8_hours_despite_activity(harness: Harness) -> None:
    """A request every ten minutes keeps the session from idling; the 48th step is 8 h
    after login."""
    await harness.login()
    for _ in range(47):
        harness.clock.advance(minutes=10)
        assert (await harness.client.get("/probe/whoami")).status_code == 200
    harness.clock.advance(minutes=10)

    response = await harness.client.get("/probe/whoami")

    assert response.status_code == 401
    assert harness.sink.events[-1].reason == "absolute"


async def test_idle_expiry_is_capped_by_absolute_expiry(harness: Harness) -> None:
    await harness.login()
    for _ in range(47):
        harness.clock.advance(minutes=10)
        await harness.client.get("/probe/whoami")

    body = (await harness.client.get("/api/v1/me")).json()

    assert body["idleExpiresAt"] == body["expiresAt"]


async def test_unknown_cookie_is_cleared(harness: Harness) -> None:
    harness.client.cookies.update({SESSION: "not-a-session"})

    response = await harness.client.get("/probe/whoami")

    assert response.status_code == 401
    cleared = [h for h in response.headers.get_list("set-cookie") if h.startswith(SESSION)]
    assert cleared
    assert "max-age=0" in cleared[0].lower()


async def test_logout_ends_session_and_continues_to_signed_out_page(harness: Harness) -> None:
    """Straight to the web app's signed-out page: no IdP page in between (GAPS G2)."""
    await harness.login()
    old_cookie = harness.session_cookie()
    assert old_cookie is not None

    response = await harness.client.post("/api/v1/auth/logout")

    assert response.status_code == 303
    assert response.headers["location"] == f"{WEB}/signed-out?result=ended"
    assert harness.session_cookie() is None
    assert harness.sink.events[-1].type is AuthEventType.LOGOUT
    harness.client.cookies.update({SESSION: old_cookie})
    assert (await harness.client.get("/probe/whoami")).status_code == 401


async def test_logout_is_post_only(harness: Harness) -> None:
    await harness.login()

    response = await harness.client.get("/api/v1/auth/logout")

    assert response.status_code == 405
    assert (await harness.client.get("/probe/whoami")).status_code == 200


async def test_store_keys_are_hashes_not_cookie_values(harness: Harness) -> None:
    await harness.login()
    cookie = harness.session_cookie()
    assert cookie is not None

    store = harness.runtime.sessions
    assert await store.get(cookie) is None
    session = await store.get(token_key(cookie))
    assert session is not None
    assert cookie not in repr(session)
    assert session.session_id != cookie


def _pending(created_at: datetime) -> PendingLogin:
    return PendingLogin(
        browser_key="b",
        code_verifier="v",
        nonce="n",
        purpose=FlowPurpose.LOGIN,
        return_to="/",
        created_at=created_at,
    )


async def test_pending_store_is_bounded_and_purges_expired() -> None:
    store = InMemoryPendingLoginStore(ttl=timedelta(minutes=10), max_items=2)
    now = datetime(2026, 10, 29, tzinfo=UTC)
    await store.put("old", _pending(now - timedelta(minutes=11)))
    await store.put("a", _pending(now))
    await store.put("b", _pending(now))
    await store.put("c", _pending(now))

    expired = await store.pop("old")
    assert expired is None
    evicted_oldest_first = await store.pop("a")
    assert evicted_oldest_first is None
    assert await store.pop("b") is not None
    used_once_already = await store.pop("b")
    assert used_once_already is None
    assert await store.pop("c") is not None


async def test_logout_answers_json_to_the_web_app(harness: Harness) -> None:
    """The web app asks for the target and navigates there itself."""
    await harness.login()

    response = await harness.client.post(
        "/api/v1/auth/logout", headers={"Accept": "application/json"}
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"redirectTo": f"{WEB}/signed-out?result=ended"}
    assert harness.session_cookie() is None
    assert harness.sink.events[-1].type is AuthEventType.LOGOUT
