"""Runtime configuration, read from ``VIBESOAR_*`` environment variables or ``.env``."""

from pathlib import Path

import structlog
from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk.ca_bundle import configure_connector_ca
from vibesoar_db.settings import DatabaseUrl

log = structlog.get_logger()
_logged: set[tuple[str, ...]] = set()


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: DatabaseUrl = SecretStr("postgresql://vibesoar@127.0.0.1:5432/vibesoar")
    """Checked when the settings load (AN-080): a malformed URL stops the start with
    ``DatabaseUrlError``, which names the wrong part, never the value."""
    worker_health_host: str = "127.0.0.1"
    worker_health_port: int = 8001
    worker_retry_seconds: float = 5.0
    connector_ca_file: Path | None = None
    """AN-037: a PEM bundle of the bank's CAs that connector egress trusts besides certifi.
    Read and checked here, at start: a refused file stops the worker with its reason code
    (``ConnectorCaFileError``), never a silent fall back to certifi only."""

    @field_validator("connector_ca_file", mode="before")
    @classmethod
    def _empty_is_unset(cls, value: object) -> object:
        return None if value == "" else value

    @field_validator("connector_ca_file")
    @classmethod
    def _configure_connector_ca(cls, value: Path | None) -> Path | None:
        """Configure the connector CA once per bundle. The start log names the CAs by
        fingerprint, never the path or the content."""
        bundle = configure_connector_ca(value)
        if bundle is not None and bundle.fingerprints not in _logged:
            _logged.add(bundle.fingerprints)
            log.info("connector CA file loaded", fingerprints=list(bundle.fingerprints))
        return value
