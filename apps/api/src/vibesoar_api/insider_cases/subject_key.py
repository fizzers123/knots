"""The keyed hash of a case's subject (ADR 0029 IR4: "Earlier cases").

``HMAC-SHA256(key, subject entity id)`` lets the server tell the owning team that the same
person has earlier cases (``insider_subject_match``, 0050) without a global pseudonym and
without telling it who. The key comes from the secrets provider (NFR-08), by the reference
``VIBESOAR_INSIDER_SUBJECT_KEY_REF`` (default ``insider/subject-key``), through the
provider ``VIBESOAR_SECRETS_PROVIDER`` chooses (``file``, ``vault``, ``azure-key-vault``):
never in the database, never in a log, never in an answer. A key shorter than 32
characters, or none, refuses the opening with 503 ``insider_subject_key_unavailable``:
a case without its keyed hash could never be counted again.

Tests override :func:`get_subject_keys` with a provider of their own (never a literal key
in this module).
"""

import hashlib
import hmac
from pathlib import Path
from typing import Annotated, Final

import structlog
from fastapi import Depends
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_api.kernel.errors import ApiError
from vibesoar_connector_sdk import SecretsProvider
from vibesoar_connector_sdk.errors import SecretNotFoundError
from vibesoar_connector_sdk.secret_stores import SecretsProviderConfig, build_secrets_provider
from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_contracts.enums import ErrorCode

log = structlog.get_logger("vibesoar.insider_cases")

DEFAULT_REFERENCE: Final = "insider/subject-key"
MIN_KEY_LENGTH: Final = 32
UNAVAILABLE: Final = "insider_subject_key_unavailable"


class SubjectKeySettings(BaseSettings, SecretsProviderConfig):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_", env_file=".env", extra="ignore", frozen=True
    )

    insider_subject_key_ref: str = Field(
        default=DEFAULT_REFERENCE, pattern=r"^[a-z0-9][a-z0-9/_.-]{0,127}$"
    )
    dev_secrets_file: Path = DEV_SECRETS_FILE


class SubjectKeys:
    """Computes the keyed hash; the key is read from the provider on every opening."""

    def __init__(self, provider: SecretsProvider, reference: str) -> None:
        self._provider = provider
        self._reference = reference

    def __repr__(self) -> str:
        return "SubjectKeys(provider=..., reference=...)"

    async def subject_key(self, entity_id: str) -> str:
        try:
            secret = await self._provider.get(self._reference)
        except SecretNotFoundError as error:
            log.warning("insider.subject_key_unavailable")
            raise _unavailable() from error
        key = secret.get_secret_value()
        if len(key) < MIN_KEY_LENGTH:
            log.warning("insider.subject_key_unavailable")
            raise _unavailable()
        return hmac.new(key.encode(), entity_id.casefold().encode(), hashlib.sha256).hexdigest()


def _unavailable() -> ApiError:
    return ApiError(
        503,
        ErrorCode.INTERNAL,
        "The insider case key is unavailable",
        {"reason": UNAVAILABLE},
    )


_shared: dict[str, SubjectKeys] = {}


def get_subject_keys() -> SubjectKeys:
    """The process's :class:`SubjectKeys` (one provider per configuration)."""
    settings = SubjectKeySettings()
    cache = settings.model_dump_json()
    found = _shared.get(cache)
    if found is None:
        provider = build_secrets_provider(settings, dev_secrets_file=settings.dev_secrets_file)
        found = SubjectKeys(provider, settings.insider_subject_key_ref)
        _shared[cache] = found
    return found


SubjectKeysDep = Annotated[SubjectKeys, Depends(get_subject_keys)]
