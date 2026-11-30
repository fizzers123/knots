"""Security headers on every response, errors included (NFR-11)."""

import httpx
import pytest
from fastapi.testclient import TestClient

from vibesoar_api.security.headers import API_CSP, ENFORCED

from .conftest import EVIL, FakeClock, build_app, settings

REQUIRED = {
    "content-security-policy": API_CSP,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
}


def assert_hardened(response: httpx.Response) -> None:
    for name, value in REQUIRED.items():
        assert response.headers.get(name) == value, (name, response.status_code)
    assert "camera=()" in response.headers["permissions-policy"]
    assert "geolocation=()" in response.headers["permissions-policy"]
    assert "x-powered-by" not in response.headers
    assert "server" not in response.headers


def _client(**config: object) -> TestClient:
    clock = FakeClock()
    app = build_app(settings(security_rate_limit_auth_per_window=1, **config), clock=clock)
    return TestClient(app, raise_server_exceptions=False)


@pytest.mark.parametrize(
    ("method", "path", "status"),
    [
        ("GET", "/healthz", 200),
        ("GET", "/readyz", 200),
        ("GET", "/api/v1/things", 200),
        ("POST", "/api/v1/things", 200),
        ("GET", "/api/v1/nope", 404),
        ("PUT", "/api/v1/things", 405),
        ("DELETE", "/api/v1/things/not-a-number", 422),
        ("GET", "/api/v1/boom", 500),
    ],
)
def test_every_response_is_hardened(method: str, path: str, status: int) -> None:
    response = _client().request(method, path)
    assert response.status_code == status
    assert_hardened(response)
    assert response.headers["cache-control"] == "no-store"


def test_middleware_answers_are_hardened_too() -> None:
    client = _client()
    blocked = client.post("/api/v1/things", headers={"Origin": EVIL})
    assert blocked.status_code == 403
    assert_hardened(blocked)
    client.get("/api/v1/auth/ping")
    limited = client.get("/api/v1/auth/ping")
    assert limited.status_code == 429
    assert_hardened(limited)
    preflight = client.options(
        "/api/v1/things",
        headers={"Origin": EVIL, "Access-Control-Request-Method": "POST"},
    )
    assert preflight.status_code == 400
    assert_hardened(preflight)


def test_routes_cannot_weaken_the_policy_but_may_choose_caching() -> None:
    response = _client().get("/api/v1/cached")
    assert response.headers["content-security-policy"] == API_CSP
    assert "x-powered-by" not in response.headers
    assert response.headers["cache-control"] == "private, max-age=5"


def test_api_csp_denies_everything_and_forbids_framing() -> None:
    directives = dict(part.strip().split(" ", 1) for part in API_CSP.split(";"))
    assert directives == {
        "default-src": "'none'",
        "frame-ancestors": "'none'",
        "base-uri": "'none'",
        "form-action": "'none'",
    }
    assert "unsafe" not in API_CSP
    assert "*" not in API_CSP


def test_no_hsts_in_the_local_profile() -> None:
    assert "strict-transport-security" not in _client().get("/healthz").headers


def test_hsts_in_production() -> None:
    client = _client(environment="production", auth_web_base_url="https://soar.bank.example")
    for path in ("/healthz", "/api/v1/nope", "/api/v1/boom"):
        hsts = client.get(path).headers["strict-transport-security"]
        assert hsts == "max-age=31536000; includeSubDomains"


def test_hsts_max_age_zero_disables_it() -> None:
    client = _client(
        environment="production",
        auth_web_base_url="https://soar.bank.example",
        security_hsts_max_age_seconds=0,
    )
    assert "strict-transport-security" not in client.get("/healthz").headers


def test_unhandled_errors_leak_nothing() -> None:
    response = _client().get("/api/v1/boom")
    assert response.status_code == 500
    assert response.json() == {
        "code": "internal",
        "message": "Internal server error",
        "details": {},
    }
    for leak in ("hunter2", "secret.py", "RuntimeError", "Traceback", "line 42"):
        assert leak not in response.text


def test_enforced_header_names_are_unique_case_insensitively() -> None:
    names = [name.lower() for name in ENFORCED]
    assert len(names) == len(set(names))


def test_install_is_idempotent() -> None:
    from vibesoar_api.security import install

    app = build_app()
    install(app, settings())
    response = TestClient(app).get("/healthz")
    assert response.headers.get_list("content-security-policy") == [API_CSP]
