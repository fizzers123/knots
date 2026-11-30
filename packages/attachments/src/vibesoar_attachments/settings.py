"""The scanner settings, read from ``VIBESOAR_ATTACHMENT_*`` or ``.env``.

- ``VIBESOAR_ATTACHMENT_SCANNER``: ``none`` (the default: deny by default, documents are
  refused with ``attachment_scanner_missing``), ``mock`` (demo and tests) or ``clamd``.
- ``VIBESOAR_ATTACHMENT_CLAMD_ADDRESS``: ``unix:///run/clamav/clamd.sock`` (the default)
  or ``tcp://host:3310``. Prefer the Unix socket: clamd speaks no TLS, so TCP belongs on a
  local or pod network only (NFR-09).
- ``VIBESOAR_ATTACHMENT_CLAMD_TIMEOUT_SECONDS``: per scan, 30, bounds 1 to 300.
- ``VIBESOAR_ATTACHMENT_CLAMD_MAX_BYTES``: the size cap of one scan, 25 MiB (clamd's own
  ``StreamMaxLength`` default), bounds 10 MiB (one attachment) to 100 MiB.

A value outside its bounds is refused when the process starts (:func:`load_settings`).
"""

from enum import StrEnum

from pydantic import Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_attachments.scanner import (
    AttachmentScanner,
    ClamdAddress,
    ClamdScanner,
    MockScanner,
)
from vibesoar_attachments.sniff import MAX_FILE_BYTES

ENV_PREFIX = "VIBESOAR_ATTACHMENT_"


class ScannerKind(StrEnum):
    NONE = "none"
    MOCK = "mock"
    CLAMD = "clamd"


class AttachmentSettingsError(ValueError):
    """A setting outside its bounds. Names the variables, never their values."""

    def __init__(self, variables: list[str]) -> None:
        self.variables = variables
        super().__init__("Attachment settings invalid: " + ", ".join(variables))


class AttachmentSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix=ENV_PREFIX, env_file=".env", extra="ignore", frozen=True
    )

    scanner: ScannerKind = ScannerKind.NONE
    clamd_address: str = "unix:///run/clamav/clamd.sock"
    clamd_timeout_seconds: float = Field(default=30.0, ge=1.0, le=300.0)
    clamd_max_bytes: int = Field(default=25 * 1024 * 1024, ge=MAX_FILE_BYTES, le=100 * 1024 * 1024)

    @field_validator("clamd_address")
    @classmethod
    def _address(cls, value: str) -> str:
        ClamdAddress.parse(value)
        return value


def load_settings() -> AttachmentSettings:
    """The settings of this process; refuses a value outside its bounds at start."""
    try:
        return AttachmentSettings()
    except ValidationError as error:
        names = sorted(
            {
                ENV_PREFIX + str(e["loc"][0]).upper()
                for e in error.errors(include_input=False)
                if e["loc"]
            }
        )
        raise AttachmentSettingsError(names) from None


def build_scanner(settings: AttachmentSettings) -> AttachmentScanner | None:
    """The configured scanner, or None for ``none`` (documents are then refused)."""
    match settings.scanner:
        case ScannerKind.NONE:
            return None
        case ScannerKind.MOCK:
            return MockScanner()
        case ScannerKind.CLAMD:
            return ClamdScanner(
                ClamdAddress.parse(settings.clamd_address),
                timeout_seconds=settings.clamd_timeout_seconds,
                max_bytes=settings.clamd_max_bytes,
            )
