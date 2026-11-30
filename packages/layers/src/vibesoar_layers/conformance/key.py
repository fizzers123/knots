"""The key that signs and verifies a conformance report (LY-040).

Its own secret, never the audit checkpoint key of ADR 0006: whoever holds the checkpoint key
can also forge checkpoints, so the API and the worker never load it. The reference is
``VIBESOAR_LAYERS_REPORT_KEY_REF`` (default ``layers/conformance-report-hmac-key``), from
the secrets provider (the development provider reads ``VIBESOAR_DEV_SECRETS_FILE``), never
the database. ``vs-layers conformance`` signs with it; the API checks an upload with it; the
worker's loader checks the stored report of an activation with it again.

At least :data:`~vibesoar_layers.conformance.report.MIN_KEY_BYTES` bytes. An error names
the reference and the error type, never the value.
"""

from pathlib import Path
from typing import Final

import structlog
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk.errors import SecretNotFoundError
from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE, DevFileSecretsProvider, SecretsProvider
from vibesoar_layers.conformance.report import MIN_KEY_BYTES, ReportKeyError

log = structlog.get_logger("vibesoar.layers")

REPORT_KEY_REF: Final = "layers/conformance-report-hmac-key"
"""The default secrets provider reference of the report key (a name, not a value)."""


class ReportKeySettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_", env_file=".env", extra="ignore", frozen=True
    )

    layers_report_key_ref: str = Field(default=REPORT_KEY_REF, min_length=1, max_length=200)
    """``VIBESOAR_LAYERS_REPORT_KEY_REF``."""
    dev_secrets_file: Path = DEV_SECRETS_FILE
    """``VIBESOAR_DEV_SECRETS_FILE``: the development secrets provider's file."""


async def load_report_key(provider: SecretsProvider, reference: str) -> bytes:
    """The report key from the secrets provider. Too short a key is refused."""
    value = (await provider.get(reference)).get_secret_value().encode("utf-8")
    if len(value) < MIN_KEY_BYTES:
        msg = f"report key {reference!r} must be at least {MIN_KEY_BYTES} bytes"
        raise ReportKeyError(msg)
    return value


async def report_key(settings: ReportKeySettings | None = None) -> bytes:
    """This deployment's report key. Raises :class:`ReportKeyError` or
    ``SecretNotFoundError`` (``ValueError`` for an unreadable development file)."""
    chosen = settings if settings is not None else ReportKeySettings()
    provider = DevFileSecretsProvider(chosen.dev_secrets_file)
    return await load_report_key(provider, chosen.layers_report_key_ref)


async def optional_report_key(settings: ReportKeySettings | None = None) -> bytes | None:
    """The report key, or ``None`` when it is not configured or cannot be used (logged with
    the error type only)."""
    try:
        return await report_key(settings)
    except (SecretNotFoundError, ValueError, OSError) as error:
        log.warning("conformance report key not usable", error=type(error).__name__)
        return None
