"""JIT access settings, read from ``VIBESOAR_ACCESS_*`` environment variables or ``.env``.

The bounds are part of the security design: revocation must run at least every 30 seconds
(so a resolved ticket loses its sessions well within one minute) and step-up may not be
older than 15 minutes.
"""

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class AccessSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_ACCESS_", env_file=".env", extra="ignore", frozen=True
    )

    step_up_max_age_seconds: int = Field(default=300, ge=30, le=900)
    """Connecting, extending and approving need a multi-factor sign-in this recent."""
    sweep_interval_seconds: float = Field(default=15.0, ge=0.01, le=30.0)
    """How often the revocation loop ends expired sessions and those of resolved tickets."""
    approval_timeout_minutes: int = Field(default=30, ge=5, le=240)
    """A request waiting for an approver longer than this expires."""
    activation_grace_minutes: int = Field(default=5, ge=1, le=30)
    """A session stuck in ``activating`` longer than this (a crash mid-activation) is
    deprovisioned and ended as ``failed``."""
    revocation_loop: bool = True
    """Run the revocation loop in this API process. Turn off only where another process
    runs ``vibesoar_api.access.revocation.sweep`` at least as often."""
    requests_per_minute: int = Field(default=10, ge=1, le=120)
    """Connect and extend attempts per user and minute (NFR-11)."""
