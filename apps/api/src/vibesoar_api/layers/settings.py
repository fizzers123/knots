"""Settings of the layer backend routes and the key that verifies a conformance report.

- The **owner group** is the configuration's (``VIBESOAR_CONFIG_OWNER_GROUP``,
  ``ciso-office`` in the demo): an ``approver`` in it approves a backend's activation.
- The **rate limit** of the mutating routes (``VIBESOAR_LAYERS_MUTATIONS_PER_MINUTE``).
- The **report key** is its own secret (LY-040), never the audit checkpoint key of
  ADR 0006: ``VIBESOAR_LAYERS_REPORT_KEY_REF`` (``layers/conformance-report-hmac-key``)
  from the secrets provider (``vibesoar_layers.conformance.key``), never the database. The
  API never loads the checkpoint key. Without the report key a report is stored with
  ``signatureVerified: false``, and no activation accepts it.
"""

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_api.config.settings import ConfigApiSettings
from vibesoar_contracts.ids import SLUG_PATTERN
from vibesoar_layers.conformance.key import optional_report_key


def _config_owner_group() -> str:
    """``VIBESOAR_CONFIG_OWNER_GROUP``: the configuration's owner team approves backends."""
    return ConfigApiSettings().owner_group


class LayersApiSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_LAYERS_", env_file=".env", extra="ignore", frozen=True
    )

    owner_group: str = Field(default_factory=_config_owner_group, pattern=SLUG_PATTERN)
    mutations_per_minute: int = Field(default=20, ge=1, le=120)
    reads_per_minute: int = Field(default=120, ge=1, le=600)


def get_layers_settings() -> LayersApiSettings:
    """FastAPI dependency; tests override it."""
    return LayersApiSettings()


async def get_report_key() -> bytes | None:
    """FastAPI dependency: the report key (``VIBESOAR_LAYERS_REPORT_KEY_REF``), or ``None``
    when it cannot be read (the upload then stores an unverified report). Tests override
    it."""
    return await optional_report_key()
