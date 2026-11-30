"""``VIBESOAR_SILVER_RECORDS_*``: the Silver runtime's switch and limits (NB-036)."""

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class SilverSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_SILVER_RECORDS_", env_file=".env", extra="ignore", frozen=True
    )

    enabled: bool = False
    """Off by default: nothing reads or writes ``silver_records`` until NB-060 switches it."""
    attempts: int = Field(default=3, ge=1, le=10)
    """Runs of one batch in this process (the items held in memory) before it goes to the
    durable queue."""
    retry_seconds: float = Field(default=2.0, gt=0, le=60)
    """The first backoff, doubling per attempt."""
    queue_batches: int = Field(default=32, ge=1, le=1000)
    """Batches waiting per source in this process; one more is dropped and counted."""
    max_records: int = Field(default=50_000, ge=1, le=1_000_000)
    """Records one run may emit (``emit_record`` answers ``too many records`` after)."""
    catalog_seconds: float = Field(default=10.0, gt=0, le=300)
    """How long the PROD versions are cached."""
    shadow_max_batches: int = Field(default=4, ge=1, le=100)
    """Candidate runs waiting per process; more are dropped (PROD comes first)."""
