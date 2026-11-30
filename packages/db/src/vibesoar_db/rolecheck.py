"""The database role check at the startup of every service (VS-040 review M4).

The worker, the activity consumer, the identity reconciler and the audit writer call
``enforce_startup(Service.X)`` before they touch the database; the API checks at startup
and on ``/readyz`` (``vibesoar_api.security``). Strict (always in production): an unsafe
role, or one that cannot be checked, stops the process with ``UnsafeDatabaseRoleError``;
the container restarts and stays visibly broken. Warn (local default): one warning line.
Off (local only): nothing.

The settings are shared with the API: ``vibesoar_api.security.SecuritySettings`` extends
:class:`RoleCheckSettings`, so every process derives the same profile from the same
variables.
"""

from enum import StrEnum
from typing import Final, Literal, Self
from urllib.parse import urlsplit

import structlog
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_db.dbrole import (
    DbRolePosture,
    Probe,
    Service,
    UnsafeDatabaseRoleError,
    database_probe,
    describe,
)

log = structlog.get_logger("vibesoar.security")

LOCAL_HOSTS: Final = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_WEB_BASE_URL: Final = "http://127.0.0.1:5173"

Profile = Literal["local", "production"]


class DbRoleCheck(StrEnum):
    STRICT = "strict"
    """Refuse to start and keep ``/readyz`` at 503 while the role is unsafe or unknown."""
    WARN = "warn"
    """Log a warning and report ``dbRole: warn`` in ``/readyz``. Local profile only."""
    OFF = "off"
    """No check. Local profile only."""


class RoleCheckSettings(BaseSettings):
    """``VIBESOAR_ENVIRONMENT`` selects the profile. Unset, it is ``production`` unless the
    web origin is on a loopback host, so a forgotten variable fails closed."""

    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    environment: Profile | None = None
    """``local`` or ``production``; unset means production unless the web origin is local."""
    auth_web_base_url: str = DEFAULT_WEB_BASE_URL
    """Shared with the auth module; decides the profile when ``environment`` is unset."""

    security_db_role_check: DbRoleCheck | None = None
    """``strict`` in ``production`` (nothing else allowed), ``warn`` by default in ``local``."""
    security_db_role_check_timeout_seconds: float = Field(default=3.0, gt=0)

    @model_validator(mode="after")
    def _strict_in_production(self) -> Self:
        if self.profile == "production" and self.security_db_role_check not in (
            None,
            DbRoleCheck.STRICT,
        ):
            raise ValueError("the database role check is always strict in production")
        return self

    @property
    def profile(self) -> Profile:
        if self.environment is not None:
            return self.environment
        host = urlsplit(self.auth_web_base_url.strip()).hostname
        return "local" if host in LOCAL_HOSTS else "production"

    @property
    def db_role_check(self) -> DbRoleCheck:
        if self.profile == "production":
            return DbRoleCheck.STRICT
        return self.security_db_role_check or DbRoleCheck.WARN


async def enforce_startup(
    service: Service,
    *,
    settings: RoleCheckSettings | None = None,
    probe: Probe | None = None,
) -> DbRolePosture | None:
    """Check the role of ``service``; raise in strict mode unless it is safe."""
    config = settings or RoleCheckSettings()
    mode = config.db_role_check
    if mode is DbRoleCheck.OFF:
        return None
    check = probe or database_probe(
        service=service, timeout_seconds=config.security_db_role_check_timeout_seconds
    )
    posture = await check()
    details = describe(posture)
    if posture.status == "ok":
        log.info("database role check passed", service=service.value, **details)
    elif mode is DbRoleCheck.STRICT:
        log.error("refusing to start: database role", service=service.value, **details)
        reason = ", ".join(sorted(v.value for v in posture.violations)) or str(posture.error)
        raise UnsafeDatabaseRoleError(f"{service.value}: unsafe or unknown database role: {reason}")
    else:
        log.warning(
            "unsafe database role (allowed in the local profile only)",
            service=service.value,
            **details,
        )
    return posture
