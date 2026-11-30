"""Rate limits on authentication and mutating endpoints (NFR-11, review M1/M2)."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from vibesoar_api.auth.runtime import LOGIN_COOKIE as AUTH_LOGIN_COOKIE
from vibesoar_api.auth.runtime import SESSION_COOKIE
from vibesoar_api.security.ratelimit import LOGIN_COOKIE, SlidingWindowLimiter

from .conftest import FakeClock, build_app, settings


def make(clock: FakeClock, **limits: int) -> TestClient:
    values: dict[str, int] = {
        "security_rate_limit_auth_per_window": 3,
        "security_rate_limit_auth_per_address_per_window": 6,
        "security_rate_limit_mutations_per_window": 4,
        "security_rate_limit_mutations_per_address_per_window": 10,
    } | limits
    return TestClient(build_app(settings(**values), clock=clock))


def client_at(app_client: TestClient, address: str) -> TestClient:
    return TestClient(app_client.app, client=(address, 40000))


def limiters_of(app: object) -> dict[str, SlidingWindowLimiter]:
    assert isinstance(app, FastAPI)
    middleware: object = app.middleware_stack
    while middleware is not None:
        found = getattr(middleware, "limiters", None)
        if isinstance(found, dict):
            return {str(k): v for k, v in found.items() if isinstance(v, SlidingWindowLimiter)}
        middleware = getattr(middleware, "app", None)
    raise AssertionError("no rate limiter installed")


def user(name: str) -> dict[str, str]:
    return {"x-test-user": name}


def flow(token: str) -> dict[str, str]:
    return {"Cookie": f"{LOGIN_COOKIE}={token}"}


def test_cookie_name_matches_the_auth_module() -> None:
    assert LOGIN_COOKIE == AUTH_LOGIN_COOKIE


def test_auth_endpoints_are_limited_per_address_and_login_flow() -> None:
    """Another browser behind the same address has its own flow bucket, and another address
    its own ceiling."""
    clock = FakeClock()
    client = make(clock)
    for _ in range(3):
        assert client.get("/api/v1/auth/ping", headers=flow("browser-a")).status_code == 200
    limited = client.get("/api/v1/auth/ping", headers=flow("browser-a"))
    assert limited.status_code == 429
    assert limited.json()["code"] == "rate_limited"
    assert limited.json()["details"]["retryAfterSeconds"] == 60
    assert limited.headers["retry-after"] == "60"
    assert client.get("/api/v1/auth/ping", headers=flow("browser-b")).status_code == 200
    assert client_at(client, "192.0.2.10").get("/api/v1/auth/ping").status_code == 200


def test_rotating_login_cookies_hits_the_address_ceiling_first() -> None:
    """The ceiling stops before a finer key is created."""
    clock = FakeClock()
    client = make(clock)
    statuses = [
        client.get("/api/v1/auth/ping", headers=flow(f"spray-{i}")).status_code for i in range(50)
    ]
    assert statuses[:6] == [200] * 6
    assert set(statuses[6:]) == {429}
    assert len(limiters_of(client.app)["auth"]) == 6


def test_the_window_slides() -> None:
    """The first hit (t=0) leaves the window at t=60."""
    clock = FakeClock()
    client = make(clock)
    for _ in range(3):
        client.get("/api/v1/auth/ping")
        clock.advance(10)
    assert client.get("/api/v1/auth/ping").status_code == 429
    clock.advance(31)
    assert client.get("/api/v1/auth/ping").status_code == 200
    assert client.get("/api/v1/auth/ping").status_code == 429


def test_auth_limit_applies_to_every_method_under_auth() -> None:
    clock = FakeClock()
    client = make(clock)
    for _ in range(3):
        client.post("/api/v1/auth/logout")
    assert client.get("/api/v1/auth/ping").status_code == 429


def test_mutations_are_limited_per_signed_in_user() -> None:
    clock = FakeClock()
    client = make(clock)
    for _ in range(4):
        assert client.post("/api/v1/things", headers=user("alice")).status_code == 200
    assert client.post("/api/v1/things", headers=user("alice")).status_code == 429
    assert client.delete("/api/v1/things/1", headers=user("alice")).status_code == 429
    assert client.post("/api/v1/things", headers=user("bob")).status_code == 200


def test_a_user_keeps_the_bucket_across_session_cookies() -> None:
    clock = FakeClock()
    client = make(clock)
    for i in range(4):
        headers = user("alice") | {"Cookie": f"{SESSION_COOKIE}=tab-{i}"}
        assert client.post("/api/v1/things", headers=headers).status_code == 200
    headers = user("alice") | {"Cookie": f"{SESSION_COOKIE}=tab-new"}
    assert client.post("/api/v1/things", headers=headers).status_code == 429


def test_mutations_without_a_session_are_limited_per_address() -> None:
    clock = FakeClock()
    client = make(clock)
    for _ in range(4):
        assert client.post("/api/v1/things").status_code == 200
    assert client.post("/api/v1/things").status_code == 429
    assert client_at(client, "192.0.2.20").post("/api/v1/things").status_code == 200


def test_spraying_session_cookies_does_not_grow_the_table() -> None:
    """Unresolved cookies never create keys; the address ceiling is checked first. One key
    for the address, not 500 cookies."""
    clock = FakeClock()
    client = make(clock, security_rate_limit_mutations_per_window=1000)
    statuses = [
        client.post(
            "/api/v1/things", headers={"Cookie": f"{SESSION_COOKIE}=random-{i}"}
        ).status_code
        for i in range(500)
    ]
    assert statuses[:10] == [200] * 10
    assert set(statuses[10:]) == {429}
    limiters = limiters_of(client.app)
    assert len(limiters["mutation"]) == 1
    assert len(limiters["mutation_ip"]) == 1
    assert all("random" not in key for name in limiters for key in limiters[name].tracked())


def test_the_address_ceiling_also_caps_many_users_from_one_address() -> None:
    clock = FakeClock()
    client = make(clock)
    statuses = [
        client.post("/api/v1/things", headers=user(f"user{i}")).status_code for i in range(12)
    ]
    assert statuses[:10] == [200] * 10
    assert statuses[10:] == [429, 429]
    assert len(limiters_of(client.app)["mutation"]) == 10


def test_reads_health_and_preflight_are_not_limited() -> None:
    clock = FakeClock()
    client = make(clock, security_rate_limit_mutations_per_window=1)
    for _ in range(20):
        assert client.get("/api/v1/things").status_code == 200
        assert client.get("/healthz").status_code == 200
        response = client.options(
            "/api/v1/things",
            headers={"Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "POST"},
        )
        assert response.status_code == 200
    assert client.post("/api/v1/things").status_code == 200


def test_an_insider_case_file_download_is_limited_like_a_mutation() -> None:
    """AN-061: every download writes an audit record and an activity entry, so it shares
    the mutation buckets (per user, then per address); other reads stay unlimited."""
    clock = FakeClock()
    client = make(clock)
    path = "/api/v1/insider-cases/SEC-ITP-48401/files/2f738c91-a0b4-45c6-81d2-5c6d7e8f90a7"
    for _ in range(3):
        assert client.get(path, headers=user("alice")).status_code != 429
    assert client.post("/api/v1/things", headers=user("alice")).status_code == 200
    assert client.get(path, headers=user("alice")).status_code == 429
    assert client.get(f"{path}/more", headers=user("alice")).status_code != 429
    assert client.get("/api/v1/things", headers=user("alice")).status_code == 200
    assert client.get(path, headers=user("bob")).status_code != 429


def test_forwarded_headers_do_not_choose_the_bucket() -> None:
    clock = FakeClock()
    client = make(clock)
    for i in range(3):
        client.get("/api/v1/auth/ping", headers={"X-Forwarded-For": f"198.51.100.{i}"})
    response = client.get("/api/v1/auth/ping", headers={"X-Forwarded-For": "198.51.100.99"})
    assert response.status_code == 429


def test_malformed_cookie_headers_do_not_crash() -> None:
    clock = FakeClock()
    client = make(clock)
    response = client.get("/api/v1/auth/ping", headers={"Cookie": '=;;"\x7f; ===; a'})
    assert response.status_code == 200


def test_the_limiter_never_stores_tokens() -> None:
    clock = FakeClock()
    client = make(clock)
    client.get("/api/v1/auth/ping", headers=flow("very-secret-login-token"))
    keys = [key for limiter in limiters_of(client.app).values() for key in limiter.tracked()]
    assert keys
    assert all("very-secret-login-token" not in key for key in keys)


def test_limiter_memory_is_bounded() -> None:
    clock = FakeClock()
    limiter = SlidingWindowLimiter(limit=5, window_seconds=60, max_keys=100, clock=clock)
    for i in range(10_000):
        assert limiter.hit(f"key-{i}") is None
    assert len(limiter) == 100


def test_limiter_evicts_the_least_recently_used_key() -> None:
    """Touched again, ``active`` is the most recent, so ``new`` evicts ``idle-1``, the least
    recently used."""
    clock = FakeClock()
    limiter = SlidingWindowLimiter(limit=2, window_seconds=60, max_keys=3, clock=clock)
    limiter.hit("active")
    limiter.hit("idle-1")
    limiter.hit("idle-2")
    limiter.hit("active")
    limiter.hit("new")
    assert limiter.tracked() == ["idle-2", "active", "new"]
    assert limiter.hit("active") is not None, "the active key kept its full bucket"


@pytest.mark.parametrize("limit", [1, 2, 7])
def test_limiter_allows_exactly_the_limit(limit: int) -> None:
    clock = FakeClock()
    limiter = SlidingWindowLimiter(limit=limit, window_seconds=60, max_keys=10, clock=clock)
    results = [limiter.hit("k") for _ in range(limit + 1)]
    assert results[:limit] == [None] * limit
    assert results[limit] == pytest.approx(60)
