"""A fake OIDC provider behind ``httpx.MockTransport``. No Keycloak, no network.

The fake signs ID tokens with a key generated per test, enforces PKCE S256 and single-use
codes, so the tests exercise the real relying-party code paths.
"""

import base64
import hashlib
import json
import secrets
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi import Depends, FastAPI
from joserfc import jwt
from joserfc.jwk import RSAKey

from vibesoar_api.auth import AuthRuntime, AuthSettings, install, require_step_up, router
from vibesoar_api.auth.events import AuthEvent, current_source_ip, log_event
from vibesoar_api.auth.oidc import OidcClient
from vibesoar_api.auth.sessions import InMemoryPendingLoginStore, InMemorySessionStore
from vibesoar_api.health import router as health_router
from vibesoar_api.kernel.errors import install_error_handlers
from vibesoar_api.kernel.principal import Principal, get_principal

ISSUER = "https://idp.test/realms/vibesoar"
CLIENT_ID = "vibesoar"
REDIRECT_URI = "https://testserver/api/v1/auth/callback"
WEB = "https://web.test"
SUBJECT = "6f1d2c7e-0000-4000-8000-00000000a001"
START = datetime(2026, 10, 29, 8, 0, tzinfo=UTC)


class FakeClock:
    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **delta: float) -> None:
        self.now += timedelta(**delta)


class RecordingSink:
    """Logs like the real sink, keeps events in memory instead of the outbox.

    ``source_ips`` holds the client address bound when each event was recorded (GP-008)."""

    def __init__(self) -> None:
        self.events: list[AuthEvent] = []
        self.source_ips: list[str | None] = []

    async def record(self, event: AuthEvent) -> None:
        log_event(event)
        self.events.append(event)
        self.source_ips.append(current_source_ip())


def _challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


@dataclass
class Grant:
    claims: dict[str, object]
    code_challenge: str
    redirect_uri: str


@dataclass
class FakeIdp:
    clock: FakeClock
    key: RSAKey = field(default_factory=lambda: RSAKey.generate_key(2048, parameters={"kid": "k1"}))
    grants: dict[str, Grant] = field(default_factory=dict)
    issued: list[str] = field(default_factory=list)
    """Every secret the IdP handed out (codes and tokens), for the log tests."""
    reject_code_with: str | None = None
    forge: Callable[[dict[str, object]], str] | None = None
    """Replaces proper signing, to hand out tampered ID tokens."""
    down: bool = False
    jwks_fetches: int = 0
    refresh_tokens: dict[str, dict[str, object]] = field(default_factory=dict)
    """Live refresh tokens and the claims of the sign-in they belong to (rotated on use)."""
    changes: dict[str, dict[str, object]] = field(default_factory=dict)
    """Claims an admin changed in the IdP since, per username (``change_user``)."""
    ended: set[str] = field(default_factory=set)
    """Usernames whose IdP session an admin ended (refreshes fail with invalid_grant)."""
    refreshes: list[str] = field(default_factory=list)
    """``grant_type`` of every refresh call, in order."""
    logouts: list[dict[str, str]] = field(default_factory=list)
    """The form of every back-channel logout call (GP-003), in order."""
    logout_status: int | None = None
    """Answer every logout call with this status instead of ending the session."""

    def change_user(self, username: str, **claims: object) -> None:
        """An IdP admin changes the user, for example ``roles=[...]``."""
        self.changes.setdefault(username, {}).update(claims)

    @property
    def metadata(self) -> dict[str, str]:
        base = f"{ISSUER}/protocol/openid-connect"
        return {
            "issuer": ISSUER,
            "authorization_endpoint": f"{base}/auth",
            "token_endpoint": f"{base}/token",
            "jwks_uri": f"{base}/certs",
            "end_session_endpoint": f"{base}/logout",
        }

    def default_claims(self, nonce: str) -> dict[str, object]:
        now = int(self.clock.now.timestamp())
        return {
            "iss": ISSUER,
            "sub": SUBJECT,
            "aud": CLIENT_ID,
            "azp": CLIENT_ID,
            "exp": now + 300,
            "iat": now,
            "auth_time": now,
            "nonce": nonce,
            "acr": "1",
            "amr": ["pwd", "otp"],
            "preferred_username": "rkeller",
            "name": "R. Keller",
            "roles": ["analyst_l2", "default-roles-vibesoar", "offline_access"],
            "groups": ["soc-l2"],
            "clearance": "confidential",
        }

    def approve(
        self,
        authorize_url: str,
        claims: dict[str, object] | None = None,
        drop: tuple[str, ...] = (),
    ) -> str:
        """Simulate the user signing in at the IdP. Returns the authorization code."""
        query = {k: v[0] for k, v in parse_qs(urlsplit(authorize_url).query).items()}
        merged = self.default_claims(query["nonce"]) | (claims or {})
        for name in drop:
            merged.pop(name, None)
        code = "code-" + secrets.token_urlsafe(16)
        self.issued.append(code)
        self.grants[code] = Grant(merged, query["code_challenge"], query["redirect_uri"])
        return code

    def sign(self, claims: dict[str, object], key: RSAKey | None = None) -> str:
        signing_key = key or self.key
        header = {"alg": "RS256", "kid": signing_key.kid or "k1"}
        return jwt.encode(header, claims, signing_key)

    def handle(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("idp down", request=request)
        url = str(request.url)
        meta = self.metadata
        if url == f"{ISSUER}/.well-known/openid-configuration":
            return httpx.Response(200, json=meta)
        if url == meta["jwks_uri"]:
            self.jwks_fetches += 1
            return httpx.Response(200, json={"keys": [self.key.as_dict(private=False)]})
        if url == meta["token_endpoint"] and request.method == "POST":
            return self._token(request)
        if url == meta["end_session_endpoint"] and request.method == "POST":
            return self._logout(request)
        return httpx.Response(404)

    def _logout(self, request: httpx.Request) -> httpx.Response:
        """Keycloak's back-channel logout: ``client_id`` + ``refresh_token`` as a form,
        ``204``. The SSO session ends, so its (only live, rotated) refresh token dies."""
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        self.logouts.append(form)
        if self.logout_status is not None:
            return httpx.Response(self.logout_status, json={"error": "server_error"})
        if form.get("client_id") != CLIENT_ID:
            return httpx.Response(401, json={"error": "invalid_client"})
        if self.refresh_tokens.pop(form.get("refresh_token", ""), None) is None:
            return httpx.Response(400, json={"error": "invalid_grant"})
        return httpx.Response(204)

    def _tokens(self, claims: dict[str, object]) -> httpx.Response:
        id_token = self.forge(claims) if self.forge else self.sign(claims)
        access_token = "at-" + secrets.token_urlsafe(24)
        refresh_token = "rt-" + secrets.token_urlsafe(24)
        self.issued += [id_token, access_token, refresh_token]
        self.refresh_tokens[refresh_token] = claims
        body = {
            "id_token": id_token,
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": 300,
        }
        return httpx.Response(200, content=json.dumps(body).encode())

    def _refresh(self, form: dict[str, str]) -> httpx.Response:
        self.refreshes.append(form.get("grant_type", ""))
        claims = self.refresh_tokens.pop(form.get("refresh_token", ""), None)
        if claims is None or form.get("client_id") != CLIENT_ID:
            return httpx.Response(400, json={"error": "invalid_grant"})
        username = str(claims.get("preferred_username"))
        if username in self.ended:
            return httpx.Response(400, json={"error": "invalid_grant"})
        now = int(self.clock.now.timestamp())
        fresh = claims | self.changes.get(username, {}) | {"iat": now, "exp": now + 300}
        fresh.pop("nonce", None)
        return self._tokens(fresh)

    def _token(self, request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        if self.reject_code_with is not None:
            return httpx.Response(400, json={"error": self.reject_code_with})
        if form.get("grant_type") == "refresh_token":
            return self._refresh(form)
        grant = self.grants.pop(form.get("code", ""), None)
        if (
            grant is None
            or form.get("grant_type") != "authorization_code"
            or form.get("client_id") != CLIENT_ID
            or form.get("redirect_uri") != grant.redirect_uri
            or _challenge(form.get("code_verifier", "")) != grant.code_challenge
        ):
            return httpx.Response(400, json={"error": "invalid_grant"})
        self.issued.append(form["code_verifier"])
        username = str(grant.claims.get("preferred_username"))
        return self._tokens(grant.claims | self.changes.get(username, {}))


def make_settings(**overrides: str) -> AuthSettings:
    values: dict[str, str] = {
        "oidc_issuer": ISSUER,
        "oidc_client_id": CLIENT_ID,
        "oidc_redirect_uri": REDIRECT_URI,
        "oidc_post_logout_redirect_uri": f"{WEB}/",
        "auth_web_base_url": WEB,
    } | overrides
    return AuthSettings.model_validate(values)


@dataclass
class Harness:
    client: httpx.AsyncClient
    idp: FakeIdp
    clock: FakeClock
    sink: RecordingSink
    runtime: AuthRuntime

    async def start(self, path: str = "/api/v1/auth/login", **params: str) -> str:
        response = await self.client.get(path, params=params)
        assert response.status_code == 302, response.text
        return response.headers["location"]

    async def callback(self, authorize_url: str, code: str) -> httpx.Response:
        state = parse_qs(urlsplit(authorize_url).query)["state"][0]
        return await self.client.get("/api/v1/auth/callback", params={"code": code, "state": state})

    async def login(
        self,
        claims: dict[str, object] | None = None,
        drop: tuple[str, ...] = (),
        path: str = "/api/v1/auth/login",
        **params: str,
    ) -> httpx.Response:
        url = await self.start(path, **params)
        return await self.callback(url, self.idp.approve(url, claims, drop))

    def session_cookie(self) -> str | None:
        return self.client.cookies.get("__Host-vibesoar_session")


def build_app(runtime: AuthRuntime) -> FastAPI:
    app = FastAPI()
    install_error_handlers(app)
    app.include_router(router)
    app.include_router(health_router)

    @app.get("/probe/whoami")
    async def whoami(principal: Annotated[Principal, Depends(get_principal)]) -> dict[str, str]:
        return {"userId": principal.user_id}

    @app.post("/probe/privileged")
    async def privileged(
        principal: Annotated[Principal, Depends(require_step_up(300))],
    ) -> dict[str, str]:
        return {"userId": principal.user_id}

    install(app, runtime)
    return app


@pytest.fixture
async def harness() -> AsyncIterator[Harness]:
    clock = FakeClock()
    idp = FakeIdp(clock)
    settings = make_settings()
    sink = RecordingSink()
    runtime = AuthRuntime(
        settings=settings,
        oidc=OidcClient(settings, transport=httpx.MockTransport(idp.handle)),
        sessions=InMemorySessionStore(),
        pending=InMemoryPendingLoginStore(ttl=timedelta(minutes=10), max_items=100),
        events=sink,
        clock=clock,
    )
    app = build_app(runtime)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="https://testserver", follow_redirects=False
    ) as client:
        yield Harness(client, idp, clock, sink, runtime)
