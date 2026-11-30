"""Configuration of the mock world, from ``VIBESOAR_MOCK_WORLD_*`` variables or ``.env``."""

import os
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_connectors_mock.databricks import LakehouseLimits
from vibesoar_connectors_mock.remote.wire import (
    ADMIN_SECRETS_FILE,
    MAX_PAGE_SIZE,
    Baseline,
    NativeProduct,
    Signals,
)


class MockWorldSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_MOCK_WORLD_", env_file=".env", extra="ignore"
    )

    host: str = Field(
        default="127.0.0.1",
        description="Loopback by default; compose sets 0.0.0.0 inside the container and "
        "publishes the port on 127.0.0.1 only.",
    )
    port: int = Field(default=8010, ge=1, le=65535)
    dev_secrets_file: Path = Field(
        default_factory=lambda: Path(os.environ.get("VIBESOAR_DEV_SECRETS_FILE", DEV_SECRETS_FILE)),
        description="The connector tokens and the scenario token; defaults to "
        "VIBESOAR_DEV_SECRETS_FILE like the API and worker.",
    )
    admin_secrets_file: Path = Field(
        default=ADMIN_SECRETS_FILE,
        description="The admin token only (VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE): a file of "
        "its own, never the connectors' (LR-6).",
    )
    baseline: Baseline = Field(
        default="demo", description="PROD at start and after a reset without a baseline."
    )
    signals: Signals = Field(default="live", description="PROD's signal sources.")
    native: list[NativeProduct] = Field(
        default_factory=list,
        description="PROD's native products at start and after a reset without them "
        "(CN-031), as JSON: VIBESOAR_MOCK_WORLD_NATIVE='[\"defender-xdr\"]'. None by default.",
    )
    max_tenants: int = Field(default=16, ge=1, le=256)
    tenant_ttl_seconds: float = Field(default=3600.0, ge=60, le=86400)
    page_size: int = Field(default=MAX_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE)
    max_body_bytes: int = Field(default=1024 * 1024, ge=1024, le=16 * 1024 * 1024)
    lakehouse_ingest_seconds: float = Field(
        default=300.0, ge=1, le=3600, description="The ingest job's schedule (LY-030)."
    )
    lakehouse_retention_days: int = Field(default=365, ge=1, le=3650)
    lakehouse_chunk_rows: int = Field(default=1000, ge=1, le=10_000)
    lakehouse_max_file_bytes: int = Field(
        default=16 * 1024 * 1024,
        ge=1024,
        le=64 * 1024 * 1024,
        description="One PUT of the Files API (the adapter ships at most 64 MiB per file).",
    )
    lakehouse_max_volume_bytes: int = Field(
        default=128 * 1024 * 1024, ge=1024 * 1024, le=1024 * 1024 * 1024
    )

    def lakehouse_limits(self) -> LakehouseLimits:
        return LakehouseLimits(
            max_file_bytes=self.lakehouse_max_file_bytes,
            max_volume_bytes=max(self.lakehouse_max_volume_bytes, self.lakehouse_max_file_bytes),
            chunk_rows=self.lakehouse_chunk_rows,
            ingest_seconds=self.lakehouse_ingest_seconds,
            retention_days=self.lakehouse_retention_days,
        )
