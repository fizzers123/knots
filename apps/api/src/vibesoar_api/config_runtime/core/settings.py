"""Settings of the configuration runtime, read from ``VIBESOAR_*`` or ``.env``.

The bounds are part of the control: a process never polls the activation less often than
every 5 s (ADR 0017, CF-T6 and CF-T8), and the integrity sweep runs at least daily.
"""

import os
import re
import socket

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_contracts.config import (
    DEFAULT_SHADOW_MIN_DECISIONS,
    DEFAULT_SHADOW_MIN_HOURS,
    ConfigProcessKind,
)

INSTANCE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,127}$")


class ConfigRuntimeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    config_poll_seconds: float = Field(default=5.0, gt=0, le=5)
    """How often the process reads ``config_activations`` (at most every 5 s)."""
    config_shadow_flush_seconds: float = Field(default=60.0, gt=0, le=300)
    """How often the shadow counts are added to ``config_shadow_evaluations``."""
    config_shadow_min_hours: float = Field(default=DEFAULT_SHADOW_MIN_HOURS, gt=0, le=24 * 30)
    """A shadow window closes as ``completed`` once it is this old (C6: 24 h) ..."""
    config_shadow_min_decisions: int = Field(default=DEFAULT_SHADOW_MIN_DECISIONS, ge=1)
    """... and holds this many decisions (C6: 1000); the next window opens."""
    config_integrity_sweep_seconds: float = Field(default=3600.0, gt=0, le=86400)
    """How often the PROD commit is recompiled from git and compared (hourly)."""
    config_promotion_record_grace_seconds: float = Field(default=60.0, ge=0, le=3600)
    """How long an activation may wait for the audit record of its promotion (the audit
    writer chains it within seconds). After that the version is refused as unverifiable."""
    config_process_instance: str | None = Field(default=None, pattern=INSTANCE.pattern)
    """This process in ``config_loads``; default ``<kind>:<host>:<pid>``."""
    flows_repository: str | None = None
    """The content repository (C10: the flows repository, folder ``config/``)."""


def process_instance(kind: ConfigProcessKind, configured: str | None = None) -> str:
    """``api:knots-api-1:7``: lower case, other characters replaced, at most 128."""
    if configured is not None:
        return configured
    host = re.sub(r"[^a-z0-9_.-]+", "-", socket.gethostname().lower()).strip("-.") or "host"
    return f"{kind.value}:{host}:{os.getpid()}"[:128]
