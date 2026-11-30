"""OWASP ZAP baseline, passive rules, re-implemented against the real app (VS-040).

ZAP itself is not part of the toolchain (offline, NFR-01). This test crawls the real
``create_app()`` with ``TestClient`` (a fake IdP behind ``httpx.MockTransport`` for the
login redirect) and applies every passive rule of the baseline scan that is rated High
or Medium, plus the cheap Low ones. Rule ids are ZAP's; see ``docs/threat-model.md``
("Running ZAP manually") for the real scan against a running stack.
"""

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from vibesoar_api.auth.events import AuthEvent
from vibesoar_api.auth.oidc import OidcClient
from vibesoar_api.auth.runtime import SESSION_COOKIE, AuthRuntime, attach_runtime
from vibesoar_api.auth.sessions import InMemoryPendingLoginStore, InMemorySessionStore
from vibesoar_api.auth.settings import AuthSettings
from vibesoar_api.main import create_app

from .conftest import EVIL

IDP = "http://127.0.0.1:8080/realms/vibesoar"
WEB = "http://127.0.0.1:5173"


class NoEvents:
    async def record(self, event: AuthEvent) -> None:
        return None


def _idp(request: httpx.Request) -> httpx.Response:
    base = f"{IDP}/protocol/openid-connect"
    metadata = {
        "issuer": IDP,
        "authorization_endpoint": f"{base}/auth",
        "token_endpoint": f"{base}/token",
        "jwks_uri": f"{base}/certs",
        "end_session_endpoint": f"{base}/logout",
    }
    if request.url.path.endswith("/.well-known/openid-configuration"):
        return httpx.Response(200, json=metadata)
    return httpx.Response(404)


@dataclass(frozen=True)
class Exchange:
    label: str
    request: httpx.Request
    response: httpx.Response


def crawl(app: FastAPI, web: str) -> list[Exchange]:
    """The requests a ZAP spider plus baseline would send, including hostile inputs."""
    client = TestClient(app, raise_server_exceptions=False, follow_redirects=False)
    stale = {"Cookie": f"{SESSION_COOKIE}=stale-session-token-0123456789"}
    xss = "<script>alert(1)</script>"
    plan: list[tuple[str, str, str, dict[str, str], bytes | None]] = [
        ("health", "GET", "/healthz", {}, None),
        ("ready", "GET", "/readyz", {}, None),
        ("openapi", "GET", "/openapi.json", {}, None),
        ("me anonymous", "GET", "/api/v1/me", {}, None),
        ("me stale cookie", "GET", "/api/v1/me", stale, None),
        ("login", "GET", "/api/v1/auth/login?returnTo=/tickets", {}, None),
        ("login open redirect", "GET", "/api/v1/auth/login?returnTo=//evil.example/x", {}, None),
        ("step-up anonymous", "GET", "/api/v1/auth/step-up?returnTo=/", {}, None),
        ("callback forged", "GET", "/api/v1/auth/callback?code=x&state=forged", {}, None),
        ("logout", "POST", "/api/v1/auth/logout", stale, None),
        ("tickets anonymous", "GET", "/api/v1/tickets", {}, None),
        ("tickets query xss", "GET", f"/api/v1/tickets?q={xss}", {}, None),
        ("ticket path xss", "GET", f"/api/v1/tickets/{xss}", {}, None),
        (
            "create ticket",
            "POST",
            "/api/v1/tickets",
            {"Content-Type": "application/json"},
            json.dumps({"title": xss}).encode(),
        ),
        ("not found", "GET", "/api/v1/does-not-exist", {}, None),
        ("method not allowed", "DELETE", "/healthz", {}, None),
        ("malformed json", "POST", "/api/v1/tickets", {"Content-Type": "application/json"}, b"{"),
        ("server error", "GET", "/api/v1/__zap_boom", {}, None),
        (
            "cors preflight evil",
            "OPTIONS",
            "/api/v1/tickets",
            {
                "Origin": EVIL,
                "Access-Control-Request-Method": "POST",
            },
            None,
        ),
        (
            "cors preflight web",
            "OPTIONS",
            "/api/v1/tickets",
            {
                "Origin": web,
                "Access-Control-Request-Method": "POST",
            },
            None,
        ),
        ("cors simple evil", "GET", "/api/v1/tickets", {"Origin": EVIL}, None),
        ("csrf cross-site post", "POST", "/api/v1/tickets", {"Origin": EVIL, **stale}, b"{}"),
    ]
    exchanges: list[Exchange] = []
    for label, method, url, headers, body in plan:
        request = client.build_request(method, url, headers=headers, content=body)
        exchanges.append(Exchange(label, request, client.send(request)))
    return exchanges


def zap_app(environment: str, monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", environment)
    if environment == "production":
        monkeypatch.setenv("VIBESOAR_AUTH_WEB_BASE_URL", "https://soar.bank.example")
        monkeypatch.setenv("VIBESOAR_SECURITY_ALLOWED_HOSTS", "testserver")
        monkeypatch.setenv("VIBESOAR_TRUSTED_PROXIES", "192.0.2.1")
    app = create_app()

    @app.get("/api/v1/__zap_boom")
    async def boom() -> None:
        raise ValueError("SELECT * FROM tickets WHERE password='hunter2' -- psycopg")

    settings = AuthSettings()
    attach_runtime(
        app,
        AuthRuntime(
            settings=settings,
            oidc=OidcClient(settings, transport=httpx.MockTransport(_idp)),
            sessions=InMemorySessionStore(),
            pending=InMemoryPendingLoginStore(ttl=timedelta(minutes=10), max_items=100),
            events=NoEvents(),
        ),
    )
    return app


@pytest.fixture(params=["local", "production"], scope="module")
def environment(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture(scope="module")
def exchanges(environment: str) -> Iterator[list[Exchange]]:
    with pytest.MonkeyPatch.context() as monkeypatch:
        web = "https://soar.bank.example" if environment == "production" else WEB
        yield crawl(zap_app(environment, monkeypatch), web)


def test_the_crawl_reached_the_interesting_states(exchanges: list[Exchange]) -> None:
    status = {e.label: e.response.status_code for e in exchanges}
    assert status["health"] == 200
    assert status["login"] == 302
    assert status["login open redirect"] == 302
    assert status["me stale cookie"] == 401
    assert status["server error"] == 500
    assert status["csrf cross-site post"] == 403
    assert status["cors preflight evil"] == 400
    assert status["cors preflight web"] == 200
    assert any("set-cookie" in e.response.headers for e in exchanges)


def test_10020_anti_clickjacking(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        csp = e.response.headers.get("content-security-policy", "")
        assert e.response.headers.get("x-frame-options") == "DENY", e.label
        assert "frame-ancestors 'none'" in csp, e.label


def test_10038_csp_header_set(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        assert e.response.headers.get("content-security-policy"), e.label


def test_10055_csp_has_no_weak_directives(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        csp = e.response.headers["content-security-policy"]
        directives = {d.split()[0]: d.split()[1:] for d in csp.split(";") if d.strip()}
        assert directives.get("default-src") == ["'none'"], e.label
        for name in ("frame-ancestors", "form-action", "base-uri"):
            assert name in directives, (e.label, name)
        for sources in directives.values():
            for source in sources:
                assert source not in {"*", "'unsafe-inline'", "'unsafe-eval'", "data:", "http:"}
                assert not source.startswith("*"), e.label


def test_10098_cross_domain_misconfiguration(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        allowed = e.response.headers.get("access-control-allow-origin")
        assert allowed != "*", e.label
        if allowed is not None:
            assert allowed == e.request.headers.get("origin") != EVIL, e.label
            assert "Origin" in e.response.headers.get("vary", ""), e.label


def test_10062_no_card_numbers_in_responses(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        for match in re.finditer(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)", e.response.text):
            digits = re.sub(r"\D", "", match.group())
            assert not _luhn(digits), (e.label, "card-like number")


def test_10097_no_password_hashes_in_responses(exchanges: list[Exchange]) -> None:
    hashes = re.compile(r"\$2[abxy]\$\d\d\$|\$argon2|\$[156]\$[./0-9A-Za-z]{1,16}\$|\{SSHA\}")
    for e in exchanges:
        assert not hashes.search(e.response.text), e.label


def test_90022_no_application_error_disclosure(exchanges: list[Exchange]) -> None:
    leaks = re.compile(
        r"Traceback|File \"|line \d+|Exception|Error:|psycopg|sqlalchemy|SELECT \*|hunter2"
        r"|starlette|uvicorn|/srv/|/home/|site-packages",
        re.IGNORECASE,
    )
    for e in exchanges:
        schema_names_error_models_but_holds_no_runtime_data = e.label == "openapi"
        if schema_names_error_models_but_holds_no_runtime_data:
            continue
        assert not leaks.search(e.response.text), (e.label, e.response.text[:200])


def test_10028_no_off_site_or_open_redirects(exchanges: list[Exchange]) -> None:
    allowed_hosts = {"127.0.0.1:8080", "127.0.0.1:5173", "soar.bank.example"}
    for e in exchanges:
        location = e.response.headers.get("location")
        if location is None:
            continue
        parts = urlsplit(location)
        assert not parts.netloc or parts.netloc in allowed_hosts, (e.label, location)
        assert "evil.example" not in location, e.label


def test_3_no_session_id_in_urls(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        location = e.response.headers.get("location", "")
        query = {k.lower() for k in parse_qs(urlsplit(location).query)}
        assert not query & {"session", "sessionid", "jsessionid", "token", "password", "sid"}
        assert "stale-session-token" not in location
        for cookie in e.response.headers.get_list("set-cookie"):
            value = cookie.split(";", 1)[0].split("=", 1)[1]
            if value and value != '""':
                assert value not in location, e.label


def test_10052_10056_no_debug_headers(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        for name in (
            "x-chromelogger-data",
            "x-chromephp-data",
            "x-debug-token",
            "x-debug-token-link",
        ):
            assert name not in e.response.headers, e.label


def test_10105_no_weak_authentication_scheme(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        challenge = e.response.headers.get("www-authenticate", "").lower()
        assert not challenge.startswith(("basic", "digest")), e.label


def test_xss_rules_have_no_html_to_inspect(exchanges: list[Exchange]) -> None:
    """40012/10031/10043: the API never answers with HTML, so reflected input is inert."""
    for e in exchanges:
        content_type = e.response.headers.get("content-type", "")
        assert "html" not in content_type, (e.label, content_type)
        if "json" in content_type:
            assert "<script>" not in json.dumps(e.response.json()), e.label


def test_10202_cross_site_writes_are_refused(exchanges: list[Exchange]) -> None:
    """Anti-CSRF: no tokens in forms (there are none); the Origin guard covers it."""
    refused = next(e for e in exchanges if e.label == "csrf cross-site post")
    assert refused.response.status_code == 403


def test_10010_10011_10054_cookie_attributes(exchanges: list[Exchange]) -> None:
    cookies = [c for e in exchanges for c in e.response.headers.get_list("set-cookie")]
    assert cookies
    for cookie in cookies:
        attributes = {part.strip().split("=", 1)[0].lower() for part in cookie.split(";")[1:]}
        assert {"httponly", "secure", "samesite", "path"} <= attributes, cookie
        assert "domain" not in attributes, cookie
        assert cookie.startswith("__Host-"), cookie


def test_10021_x_content_type_options(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        assert e.response.headers.get("x-content-type-options") == "nosniff", e.label


def test_10035_hsts_outside_local(exchanges: list[Exchange], environment: str) -> None:
    for e in exchanges:
        hsts = e.response.headers.get("strict-transport-security")
        if environment == "production":
            assert hsts is not None, e.label
            match = re.search(r"max-age=(\d+)", hsts)
            assert match is not None, hsts
            assert int(match.group(1)) >= 31_536_000
        else:
            assert hsts is None, e.label


def test_10036_10037_10039_10061_no_stack_banners(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        for name in ("server", "x-powered-by", "x-backend-server", "x-aspnet-version"):
            assert name not in e.response.headers, (e.label, name)


def test_10063_permissions_policy(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        policy = e.response.headers.get("permissions-policy", "")
        for feature in ("camera=()", "microphone=()", "geolocation=()", "payment=()"):
            assert feature in policy, e.label


def test_90004_cross_origin_isolation(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        assert e.response.headers.get("cross-origin-opener-policy") == "same-origin", e.label
        assert e.response.headers.get("cross-origin-resource-policy") == "same-origin", e.label


def test_10015_10049_no_caching_of_api_answers(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        assert "no-store" in e.response.headers.get("cache-control", ""), e.label


def test_10044_redirects_carry_no_body(exchanges: list[Exchange]) -> None:
    for e in exchanges:
        if 300 <= e.response.status_code < 400:
            location = e.response.headers["location"]
            assert len(e.response.content) <= len(location) + 300, e.label


def test_2_no_private_addresses_in_responses(exchanges: list[Exchange]) -> None:
    private = re.compile(
        r"\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b"
    )
    for e in exchanges:
        assert not private.search(e.response.text), e.label


def test_10024_no_secrets_in_request_urls_we_generate(exchanges: list[Exchange]) -> None:
    login = next(e for e in exchanges if e.label == "login")
    query = parse_qs(urlsplit(login.response.headers["location"]).query)
    assert query["code_challenge_method"] == ["S256"]
    assert "code_verifier" not in query
    assert "client_secret" not in query


def _luhn(digits: str) -> bool:
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0
