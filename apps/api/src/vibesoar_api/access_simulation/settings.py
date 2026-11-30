"""``VIBESOAR_ACCESS_SIMULATION_*``: the rate limit of the simulation route.

Who may simulate and the owner team are code and ``VIBESOAR_CONFIG_OWNER_GROUP``
(``vibesoar_api.config.settings``), never content (G17).
"""

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class AccessSimulationSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_ACCESS_SIMULATION_", env_file=".env", extra="ignore", frozen=True
    )

    per_minute: int = Field(default=20, ge=1, le=120)
    """Simulations per caller and minute (NFR-11): each one counts a person's reads."""


def get_simulation_settings() -> AccessSimulationSettings:
    """FastAPI dependency; tests override it."""
    return AccessSimulationSettings()
