"""Authentication settings, read from ``VIBESOAR_*`` environment variables or ``.env``.

Defaults fit the local stack (Keycloak on 127.0.0.1:8080, API on 127.0.0.1:8000, web on
127.0.0.1:5173). Outside local setups every URL must use TLS (NFR-09).
"""

import ipaddress
from fnmatch import fnmatchcase
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DEMO_MFA_OFF_ACK = "mfa-off-demo-only"
"""The value ``VIBESOAR_AUTH_DEMO_PASSWORD_ONLY_ACK`` must have to switch MFA off (RR-2)."""
DEMO_HOSTS = (
    "localhost",
    "*.localhost",
    "*.home.arpa",
    "*.internal",
    "*.lan",
    "*.test",
)
"""Names that can never be a public DNS name (RFC 6761, RFC 8375, ICANN ``.internal``,
the common home router ``.lan``). Loopback and private IP addresses are always allowed."""
SINGLE_FACTOR_AMR = frozenset({"pwd", "pin", "kba", "user"})
"""RFC 8176 ``amr`` values that prove no second factor: never accepted in
``auth_mfa_amr_values`` (a password-only stack uses the guarded demo switch, RR-2)."""
SINGLE_FACTOR_ACR = frozenset({"0", "1"})
"""Keycloak's level of assurance ``0`` (SSO cookie) and ``1`` (one factor)."""


def _require_tls_outside_local(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme == "https":
        return value
    if parts.scheme == "http" and parts.hostname in LOCAL_HOSTS:
        return value
    raise ValueError("must use https outside local setups (NFR-09)")


def _require_tls_or_internal(value: str) -> str:
    """Like ``_require_tls_outside_local``, but plain http is also accepted for a
    single-label host such as the compose service ``keycloak``: a name that only resolves
    on the container network and can never be a routable domain."""
    parts = urlsplit(value)
    if parts.scheme == "http" and parts.hostname is not None and "." not in parts.hostname:
        return value
    return _require_tls_outside_local(value)


def demo_host_allowed(host: str | None, patterns: list[str]) -> bool:
    """``host`` is a loopback or private address, or matches one of ``patterns``."""
    if not host:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        name = host.lower().rstrip(".")
        return any(fnmatchcase(name, pattern.lower()) for pattern in patterns)
    return address.is_loopback or address.is_private


class AuthSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    oidc_issuer: str = "http://127.0.0.1:8080/realms/vibesoar"
    oidc_internal_url: str | None = None
    """Back-channel base URL of the IdP, for example ``http://keycloak:8080`` in compose.
    Discovery, token and JWKS calls go there; the issuer, the browser's authorization and
    logout URLs and the issuer check stay ``oidc_issuer``."""
    oidc_client_id: str = "vibesoar"
    oidc_client_secret: SecretStr | None = None
    """Only for a confidential client. The demo realm uses a public client with PKCE."""
    oidc_redirect_uri: str = "http://127.0.0.1:8000/api/v1/auth/callback"
    oidc_post_logout_redirect_uri: str = "http://127.0.0.1:5173/"
    """The browser-side RP-initiated logout's return URL. Sign-out no longer sends the
    browser to the IdP (GP-003, back-channel logout), so nothing redirects there; it is
    still validated (TLS, demo hosts) so existing env files keep their meaning."""
    oidc_scopes: str = "openid profile email"
    oidc_algorithms: list[str] = Field(default_factory=lambda: ["RS256", "PS256", "ES256"])
    oidc_http_timeout_seconds: float = 10.0
    """Sign-in and step-up calls to the IdP (the user waits for them anyway)."""
    oidc_clock_skew_seconds: int = 60

    auth_mfa_amr_values: list[str] = Field(default_factory=lambda: ["otp", "mfa", "hwk", "swk"])
    """Any of these in the ``amr`` claim proves a second factor."""
    auth_mfa_acr_values: list[str] = Field(default_factory=lambda: ["mfa"])
    """Any of these as the ``acr`` claim proves a second factor."""

    auth_session_idle_seconds: int = Field(default=15 * 60, gt=0)
    auth_session_absolute_seconds: int = Field(default=8 * 60 * 60, gt=0)
    auth_login_timeout_seconds: int = Field(default=10 * 60, gt=0)
    auth_max_pending_logins: int = Field(default=10_000, gt=0)
    auth_eligibility_refresh_seconds: int = Field(default=60, ge=0)
    """How often a session re-reads its eligible roles from the IdP (refresh grant, LV-040
    R6). ``0``: on every request. A role removed in the IdP drops at the first request
    after this interval at the latest."""
    auth_eligibility_max_stale_seconds: int = Field(default=900, gt=0)
    """While the IdP cannot be reached, a session keeps its last verified eligibility for
    this long, then it ends (fail closed)."""
    auth_eligibility_refresh_timeout_seconds: float = Field(default=2.0, gt=0, le=30)
    """The whole background refresh (token grant and ID token check) of one session. A slow
    or black-holed IdP costs one request at most this long (RR-1)."""
    auth_eligibility_retry_seconds: int = Field(default=30, ge=0)
    """After the IdP could not be reached, the session's next refresh attempt waits this
    long; requests in between keep the last verified eligibility at once (RR-1)."""
    auth_idp_logout_timeout_seconds: float = Field(default=3.0, gt=0, le=30)
    """Sign-out waits at most this long for the IdP to end its SSO session (back channel,
    GP-003). Past it the KNOTS session is over anyway and the signed-out page says that
    the single sign-on session may still be open."""
    auth_web_base_url: str = "http://127.0.0.1:5173"
    """Where the browser lands after login. ``returnTo`` paths are appended to it."""

    environment: str | None = None
    """``VIBESOAR_ENVIRONMENT``; see ``vibesoar_api.security.settings``."""
    auth_local_dev_skip_mfa: bool = False
    """Accept a password-only login (no TOTP). Local development only: refused unless
    ``VIBESOAR_ENVIRONMENT=local`` and every browser-facing URL is on a local host.
    Pair it with ``make dev-mfa-off`` (Keycloak). Never set in a shared environment."""
    auth_demo_password_only: bool = False
    """``VIBESOAR_AUTH_DEMO_PASSWORD_ONLY``: a **demo** stack (for example the homelab kit)
    accepts password-only sign-ins and step-ups. Refused unless
    ``VIBESOAR_AUTH_DEMO_PASSWORD_ONLY_ACK=mfa-off-demo-only`` is set too and the issuer,
    the web URL and the post-logout URL are on a demo host
    (``auth_demo_password_only_hosts``). Every such
    session and its audit events are marked ``demo-no-mfa``; the API logs a warning at
    start-up, ``/readyz`` answers ``demoPasswordOnly: true``, the metric
    ``vibesoar_auth_demo_password_only`` is ``1`` and ``getMe`` reports
    ``demoPasswordOnly`` to every session. Never for real data."""
    auth_demo_password_only_ack: str | None = None
    """``VIBESOAR_AUTH_DEMO_PASSWORD_ONLY_ACK``: must be ``mfa-off-demo-only``."""
    auth_demo_password_only_hosts: list[str] = Field(default_factory=lambda: list(DEMO_HOSTS))
    """Host patterns (``fnmatch``, case-insensitive) the IdP and the web app may use while
    MFA is off. Loopback and private IP addresses are always allowed."""

    @field_validator(
        "oidc_issuer", "oidc_redirect_uri", "oidc_post_logout_redirect_uri", "auth_web_base_url"
    )
    @classmethod
    def _tls(cls, value: str) -> str:
        return _require_tls_outside_local(value)

    @model_validator(mode="after")
    def _skip_mfa_only_local(self) -> "AuthSettings":
        if not self.auth_local_dev_skip_mfa:
            return self
        urls = (
            self.oidc_issuer,
            self.oidc_redirect_uri,
            self.oidc_post_logout_redirect_uri,
            self.auth_web_base_url,
        )
        all_local = all(urlsplit(url).hostname in LOCAL_HOSTS for url in urls)
        if self.environment != "local" or not all_local:
            msg = (
                "VIBESOAR_AUTH_LOCAL_DEV_SKIP_MFA is only allowed with "
                "VIBESOAR_ENVIRONMENT=local and local URLs (NFR-03)"
            )
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _demo_password_only_guarded(self) -> "AuthSettings":
        """RR-2: MFA off needs two deliberate settings and hosts no public DNS resolves."""
        if not self.auth_demo_password_only:
            return self
        if self.auth_demo_password_only_ack != DEMO_MFA_OFF_ACK:
            msg = (
                "VIBESOAR_AUTH_DEMO_PASSWORD_ONLY needs "
                f"VIBESOAR_AUTH_DEMO_PASSWORD_ONLY_ACK={DEMO_MFA_OFF_ACK} (NFR-03)"
            )
            raise ValueError(msg)
        idp_and_web_app_urls = (
            self.oidc_issuer,
            self.oidc_post_logout_redirect_uri,
            self.auth_web_base_url,
        )
        patterns = self.auth_demo_password_only_hosts
        if not all(
            demo_host_allowed(urlsplit(url).hostname, patterns) for url in idp_and_web_app_urls
        ):
            msg = (
                "VIBESOAR_AUTH_DEMO_PASSWORD_ONLY is refused for a public host name: the IdP "
                "and the web app must be on a demo host (VIBESOAR_AUTH_DEMO_PASSWORD_ONLY_HOSTS)"
            )
            raise ValueError(msg)
        return self

    @field_validator("auth_mfa_amr_values")
    @classmethod
    def _amr_proves_mfa(cls, value: list[str]) -> list[str]:
        """``pwd`` here would switch MFA off past every guard of the demo switch (RR-2)."""
        weak = sorted(SINGLE_FACTOR_AMR & set(value))
        if weak:
            raise ValueError(f"not a second factor: {', '.join(weak)} (NFR-03)")
        return value

    @field_validator("auth_mfa_acr_values")
    @classmethod
    def _acr_proves_mfa(cls, value: list[str]) -> list[str]:
        weak = sorted(SINGLE_FACTOR_ACR & set(value))
        if weak:
            raise ValueError(f"not a second factor: acr {', '.join(weak)} (NFR-03)")
        return value

    @field_validator("oidc_scopes")
    @classmethod
    def _no_offline_access(cls, value: str) -> str:
        """An offline token outlives the IdP session and its sign-out (RR-9)."""
        if "offline_access" in value.split():
            raise ValueError("offline_access is not allowed: sessions use online refresh tokens")
        return value

    @field_validator("oidc_internal_url")
    @classmethod
    def _internal_tls(cls, value: str | None) -> str | None:
        return None if value is None else _require_tls_or_internal(value)
