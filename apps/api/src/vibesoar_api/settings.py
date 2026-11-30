"""Runtime configuration, read from ``VIBESOAR_*`` environment variables or ``.env``."""

from pathlib import Path

import structlog
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk.ca_bundle import configure_connector_ca

log = structlog.get_logger()
_logged: set[tuple[str, ...]] = set()


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    api_host: str = "127.0.0.1"
    api_port: int = 8000
    api_reload: bool = False
    connector_ca_file: Path | None = None
    """AN-037: a PEM bundle of the bank's CAs that connector egress trusts besides certifi.
    Read and checked here, at start (``python -m vibesoar_api``): a refused file stops the
    API with its reason code (``ConnectorCaFileError``), never a silent fall back."""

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
