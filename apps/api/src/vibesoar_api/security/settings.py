"""Hardening settings, read from ``VIBESOAR_*`` environment variables or ``.env``.

``VIBESOAR_ENVIRONMENT`` selects the profile. ``local`` fits a developer laptop;
``production`` means every deployment that is not a laptop (test, staging, prod): HSTS is
sent, CORS origins must use https, the database role check is strict, and the trusted
proxies must be named. Without the variable the profile is ``production`` unless the web
origin is on a loopback host, so a forgotten variable fails closed (review M3).
"""

import ipaddress
from dataclasses import dataclass
from typing import Annotated, Self
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator
from pydantic_settings import NoDecode, SettingsConfigDict

from vibesoar_db.rolecheck import (
    DEFAULT_WEB_BASE_URL,
    LOCAL_HOSTS,
    DbRoleCheck,
    Profile,
    RoleCheckSettings,
)

__all__ = [
    "DEFAULT_WEB_BASE_URL",
    "LOCAL_HOSTS",
    "DbRoleCheck",
    "Profile",
    "SecuritySettings",
    "ServerOptions",
    "origin_of",
    "server_options",
]

CommaList = Annotated[list[str], NoDecode]
"""Comma separated in the environment (``a,b``), not JSON."""


def origin_of(url: str) -> str:
    """``scheme://host[:port]`` of ``url``, lower case, without path or trailing slash."""
    parts = urlsplit(url.strip())
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(f"not an http(s) origin: {url!r}")
    if parts.username or parts.password:
        raise ValueError("an origin must not carry credentials")
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    default_port = 443 if parts.scheme == "https" else 80
    port = f":{parts.port}" if parts.port and parts.port != default_port else ""
    return f"{parts.scheme}://{host}{port}"


def _split(value: object) -> object:
    if isinstance(value, str):
        return [part for part in (p.strip() for p in value.split(",")) if part]
    return value


class SecuritySettings(RoleCheckSettings):
    """Extends the role check settings of every service (``environment``,
    ``auth_web_base_url``, ``security_db_role_check``, its timeout, ``profile`` and
    ``db_role_check``) with the API's own."""

    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    security_cors_origins: CommaList = Field(default_factory=list)
    """Extra browser origins allowed to call the API with credentials. Never ``*``."""
    security_allowed_hosts: CommaList = Field(default_factory=list)
    """``Host`` values the API answers (port ignored). Empty: any host in ``local``, the
    web origin's host in ``production``."""

    trusted_proxies: CommaList = Field(default_factory=list)
    """``VIBESOAR_TRUSTED_PROXIES``: addresses or networks of the reverse proxies whose
    ``X-Forwarded-For`` and ``X-Forwarded-Proto`` uvicorn may believe. Required by the
    API server in production; empty means no forwarding header is trusted."""

    security_hsts_max_age_seconds: int = Field(default=31_536_000, ge=0)
    """One year. Sent in the ``production`` profile only (local runs over plain http)."""

    security_db_role_check_ttl_seconds: float = Field(default=60.0, gt=0)
    """How long a probe result is reused by ``/readyz`` before the role is checked again."""

    security_rate_limit_auth_per_window: int = Field(default=30, gt=0)
    """Requests to ``/api/v1/auth/*`` per client address and login-flow cookie."""
    security_rate_limit_auth_per_address_per_window: int = Field(default=120, gt=0)
    """Ceiling for ``/api/v1/auth/*`` per client address, checked first."""
    security_rate_limit_mutations_per_window: int = Field(default=120, gt=0)
    """POST, PUT, PATCH and DELETE per signed-in user (per address without a session)."""
    security_rate_limit_mutations_per_address_per_window: int = Field(default=600, gt=0)
    """Ceiling for the same requests per client address, checked first."""
    security_rate_limit_window_seconds: float = Field(default=60.0, gt=0)
    security_rate_limit_max_keys: int = Field(default=50_000, gt=0)
    """Upper bound of tracked keys per bucket (least recently used are evicted)."""

    split_lists = field_validator(
        "security_cors_origins", "security_allowed_hosts", "trusted_proxies", mode="before"
    )(_split)

    @field_validator("trusted_proxies")
    @classmethod
    def _networks(cls, value: list[str]) -> list[str]:
        for entry in value:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(f"not an address or network: {entry!r}") from exc
        return value

    @field_validator("security_allowed_hosts")
    @classmethod
    def _hosts(cls, value: list[str]) -> list[str]:
        if any("*" in host and host != "*" and not host.startswith("*.") for host in value):
            raise ValueError("a host wildcard must be '*.' followed by a domain")
        return [host.lower() for host in value]

    @model_validator(mode="after")
    def _check(self) -> Self:
        """Reading ``cors_origins`` refuses a wildcard in every profile."""
        origins = self.cors_origins
        if self.profile == "production":
            for origin in origins:
                if urlsplit(origin).scheme != "https":
                    raise ValueError(f"CORS origin {origin} must use https in production (NFR-09)")
            if "*" in self.security_allowed_hosts:
                raise ValueError("a wildcard allowed host is not allowed in production")
        return self

    @property
    def cors_origins(self) -> tuple[str, ...]:
        """The web origin first, then the configured extras, normalised and de-duplicated."""
        raw = [self.auth_web_base_url, *self.security_cors_origins]
        if any(value.strip() == "*" for value in raw):
            raise ValueError("a wildcard CORS origin is never allowed with credentials")
        seen: dict[str, None] = {}
        for value in raw:
            seen[origin_of(value)] = None
        return tuple(seen)

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        if self.security_allowed_hosts:
            return tuple(self.security_allowed_hosts)
        if self.profile == "local":
            return ("*",)
        host = urlsplit(self.auth_web_base_url.strip()).hostname
        return (host,) if host else ()

    @property
    def send_hsts(self) -> bool:
        return self.profile == "production" and self.security_hsts_max_age_seconds > 0


@dataclass(frozen=True)
class ServerOptions:
    """Arguments for ``uvicorn.run``: forwarding headers only from the trusted proxies,
    and no ``Server`` banner (review M2, L3)."""

    proxy_headers: bool
    forwarded_allow_ips: str
    server_header: bool = False


def server_options(settings: SecuritySettings) -> ServerOptions:
    """Required in production: the trusted proxies (the API sits behind a TLS proxy)."""
    if settings.profile == "production" and not settings.trusted_proxies:
        raise ValueError("VIBESOAR_TRUSTED_PROXIES is required in production (the TLS proxy)")
    proxies = ",".join(settings.trusted_proxies)
    return ServerOptions(proxy_headers=bool(proxies), forwarded_allow_ips=proxies)
