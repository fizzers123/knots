"""The Bronze settings (LAYERS L4), read from ``VIBESOAR_BRONZE_*`` or ``.env``.

An environment setting now; the ADR 0017 domain ``layers`` (CF-056) later, where every
widening needs owner approval. A value outside its bounds is refused when the process
starts (:func:`load_settings`), never clamped.

- ``VIBESOAR_BRONZE_ENABLED``: ``true`` (LY-011); ``false`` is an emergency setting of a
  deployment, and the worker's ``/readyz`` then warns ``bronze_disabled``.
- ``VIBESOAR_BRONZE_RETENTION_DAYS``: unlinked items, 14 days, bounds 1 to 90 (LG7).
- ``VIBESOAR_BRONZE_MAX_BYTES_PER_SOURCE_DAY``: the byte budget per source and UTC day,
  2 GiB, bounds 1 MiB to 64 GiB; beyond it metadata and hash only.
"""

from pydantic import Field, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_contracts.layers import (
    DEFAULT_MAX_BYTES_PER_SOURCE_DAY,
    DEFAULT_RETENTION_DAYS,
    MAX_RETENTION_DAYS,
    MIN_RETENTION_DAYS,
    TESTING_RETENTION_DAYS,
    LayerRetention,
)

MIN_BYTES_PER_SOURCE_DAY = 1024**2
MAX_BYTES_PER_SOURCE_DAY = 64 * 1024**3


class BronzeSettingsError(ValueError):
    """A Bronze setting outside its bounds. Names the variables, never their values."""

    def __init__(self, variables: list[str]) -> None:
        self.variables = variables
        super().__init__("Bronze settings out of bounds: " + ", ".join(variables))


class BronzeSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_BRONZE_", env_file=".env", extra="ignore", frozen=True
    )

    enabled: bool = True
    """Whether the intake writes Bronze (on since LY-011; off only in an emergency)."""
    retention_days: int = Field(
        default=DEFAULT_RETENTION_DAYS, ge=MIN_RETENTION_DAYS, le=MAX_RETENTION_DAYS
    )
    max_bytes_per_source_day: int = Field(
        default=DEFAULT_MAX_BYTES_PER_SOURCE_DAY,
        ge=MIN_BYTES_PER_SOURCE_DAY,
        le=MAX_BYTES_PER_SOURCE_DAY,
    )

    def retention(self) -> LayerRetention:
        """The retention as the contracts show it (``GET /layers``)."""
        return LayerRetention(
            unlinked_days=self.retention_days,
            testing_days=TESTING_RETENTION_DAYS,
            max_bytes_per_source_day=self.max_bytes_per_source_day,
        )


def load_settings() -> BronzeSettings:
    """The settings of this process; refuses a value outside its bounds at start."""
    try:
        return BronzeSettings()
    except ValidationError as error:
        names = sorted(
            {
                "VIBESOAR_BRONZE_" + str(e["loc"][0]).upper()
                for e in error.errors(include_input=False)
                if e["loc"]
            }
        )
        raise BronzeSettingsError(names) from None
