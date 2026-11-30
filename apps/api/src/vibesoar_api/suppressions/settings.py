"""Settings of the suppression routes (FT-030 step 2b, ADR 0025 S5, S8).

- ``VIBESOAR_SUPPRESSIONS_ENABLED`` (default ``true``): ``false`` makes the worker's matching
  a no-op (fail visible); the API still records, approves and ends suppressions, and its
  ``/readyz`` carries the warning ``suppressions_disabled``.
- ``VIBESOAR_SUPPRESSIONS_PREVIEW_MAX_ROWS`` (50,000, at most 50,000): the stored signals a
  preview or the impact report's replay reads at most.
- Rate limits (NFR-11): create, renew, decide and every other change share
  ``VIBESOAR_SUPPRESSIONS_MUTATIONS_PER_MINUTE`` per user; the preview, which scans 30 days
  of signals, has its own ``VIBESOAR_SUPPRESSIONS_PREVIEWS_PER_MINUTE``.
"""

from typing import Final

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PREVIEW_ROW_CEILING: Final = 50_000
SUPPRESSIONS_DISABLED: Final = "suppressions_disabled"


class SuppressionApiSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_SUPPRESSIONS_", env_file=".env", extra="ignore", frozen=True
    )

    enabled: bool = True
    preview_max_rows: int = Field(default=PREVIEW_ROW_CEILING, ge=100, le=PREVIEW_ROW_CEILING)
    mutations_per_minute: int = Field(default=20, ge=1, le=120)
    previews_per_minute: int = Field(default=6, ge=1, le=60)
    reads_per_minute: int = Field(default=120, ge=1, le=600)


def get_suppression_settings() -> SuppressionApiSettings:
    """FastAPI dependency; tests override it."""
    return SuppressionApiSettings()


def readiness_checks() -> dict[str, str]:
    """``/readyz``: ``{"suppressions": "disabled"}`` while matching is switched off (S4)."""
    return {} if SuppressionApiSettings().enabled else {"suppressions": "disabled"}
