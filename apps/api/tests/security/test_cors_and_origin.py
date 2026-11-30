"""CORS locked to the web origin, and the cross-origin write guard (CSRF defence)."""

import pytest
from fastapi.testclient import TestClient

from .conftest import EVIL, WEB, build_app, settings


@pytest.fixture
def client() -> TestClient:
    return TestClient(build_app(settings(security_cors_origins=["https://ops.bank.example"])))


@pytest.mark.parametrize("origin", [WEB, "https://ops.bank.example"])
def test_preflight_from_an_allowed_origin(client: TestClient, origin: str) -> None:
    response = client.options(
        "/api/v1/things",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type, idempotency-key",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == origin
    assert response.headers["access-control-allow-credentials"] == "true"
    assert "Origin" in response.headers["vary"]


@pytest.mark.parametrize(
    "origin", [EVIL, "null", "http://127.0.0.1:5174", "http://127.0.0.1:5173.evil.example"]
)
def test_preflight_from_another_origin_is_refused(client: TestClient, origin: str) -> None:
    response = client.options(
        "/api/v1/things", headers={"Origin": origin, "Access-Control-Request-Method": "POST"}
    )
    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers


def test_preflight_with_an_unlisted_header_is_refused(client: TestClient) -> None:
    response = client.options(
        "/api/v1/things",
        headers={
            "Origin": WEB,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-evil",
        },
    )
    assert response.status_code == 400


def test_simple_request_from_another_origin_gets_no_cors_grant(client: TestClient) -> None:
    response = client.get("/api/v1/things", headers={"Origin": EVIL})
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


def test_simple_request_from_the_web_origin_is_granted(client: TestClient) -> None:
    response = client.get("/api/v1/things", headers={"Origin": WEB})
    assert response.headers["access-control-allow-origin"] == WEB
    assert response.headers["access-control-allow-credentials"] == "true"


def test_wildcard_is_never_sent(client: TestClient) -> None:
    for origin in (WEB, EVIL, "null"):
        for method in ("GET", "OPTIONS"):
            response = client.request(
                method,
                "/api/v1/things",
                headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
            )
            assert response.headers.get("access-control-allow-origin") != "*"


@pytest.mark.parametrize("method", ["POST", "DELETE"])
@pytest.mark.parametrize("origin", [EVIL, "null", "http://127.0.0.1:8000.evil.example"])
def test_cross_origin_writes_are_refused(client: TestClient, method: str, origin: str) -> None:
    path = "/api/v1/things" if method == "POST" else "/api/v1/things/1"
    response = client.request(method, path, headers={"Origin": origin})
    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"


@pytest.mark.parametrize("site", ["cross-site", "same-site", "CROSS-SITE"])
def test_fetch_metadata_cross_site_without_origin_is_refused(client: TestClient, site: str) -> None:
    response = client.post("/api/v1/things", headers={"Sec-Fetch-Site": site})
    assert response.status_code == 403


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": WEB},
        {"Origin": WEB + "/"},
        {"Origin": "https://ops.bank.example"},
        {"Origin": "http://testserver"},
        {"Sec-Fetch-Site": "same-origin"},
        {"Sec-Fetch-Site": "none"},
        {},
    ],
)
def test_same_origin_allowed_and_non_browser_writes_pass(
    client: TestClient, headers: dict[str, str]
) -> None:
    assert client.post("/api/v1/things", headers=headers).status_code == 200


def test_cross_origin_reads_are_not_blocked(client: TestClient) -> None:
    response = client.get(
        "/api/v1/things", headers={"Origin": EVIL, "Sec-Fetch-Site": "cross-site"}
    )
    assert response.status_code == 200


def test_spoofed_host_does_not_help_a_browser_attacker(client: TestClient) -> None:
    """A browser always sends the real Host; an attacker page only controls Origin."""
    response = client.post("/api/v1/things", headers={"Origin": EVIL, "Host": "testserver"})
    assert response.status_code == 403
