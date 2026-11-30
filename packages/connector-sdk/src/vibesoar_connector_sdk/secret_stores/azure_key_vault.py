"""Secrets from Azure Key Vault (FT-060).

A reference ``<a>/<b>`` (for example ``fortigate/api-token``) is the Key Vault secret
``<a>--<b>`` (``fortigate--api-token``): Key Vault names allow only letters, digits and
``-``, so each segment must be letters and digits joined by single hyphens, and ``--``
separates segments, which keeps the mapping one to one. A reference that cannot be named
in Key Vault (``_`` or ``.`` in it) is ``SecretNotFoundError``.

The read is ``GET {vault}/secrets/{name}?api-version=7.4`` (no version: the current one,
so a new version is the rotation). The access token comes from Entra ID with the client
credentials grant (``POST {authority}/{tenant}/oauth2/v2.0/token``, scope
``https://vault.azure.net/.default``); the client secret is read from a file on each token
request. The token is refreshed five minutes before ``expires_in`` (or at half its life,
for a short one); a read answered ``401`` fetches a new token once and retries once.

Key Vault's error bodies carry a code (``SecretNotFound``, ``Forbidden``, inner
``AccessDenied``, ``SecretDisabled``, ``ForbiddenByRbac``) and a free-text message; only the
codes reach a message, and only when they are bounded slugs.
"""

import asyncio
import re
import time
from pathlib import Path
from typing import Final

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from vibesoar_connector_sdk.errors import SecretNotFoundError
from vibesoar_connector_sdk.http import DEFAULT_PLAIN_HTTP_HOSTS, check_base_url
from vibesoar_connector_sdk.secret_stores.remote import (
    LOG,
    AsyncTransport,
    Clock,
    HttpCaller,
    RemotePolicy,
    SecretAccessDeniedError,
    SecretsProviderUnavailableError,
    ValueCache,
    error_code,
    read_credential_file,
    register,
)
from vibesoar_connector_sdk.secrets import SecretRedactor

NAME: Final = "azure-key-vault"
VAULT_SCOPE: Final = "https://vault.azure.net/.default"
DEFAULT_AUTHORITY: Final = "https://login.microsoftonline.com"
API_VERSION: Final = "7.4"
MAX_NAME_LENGTH: Final = 127
REFRESH_MARGIN_SECONDS: Final = 300
_SEGMENT: Final = re.compile(r"^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$")
_GUID_OR_DOMAIN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,253}$")
_API_VERSION: Final = re.compile(r"^[0-9]{1,4}\.[0-9]{1,2}(?:-preview)?$")


class _Token(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    access_token: SecretStr = Field(min_length=8, max_length=16 * 1024)
    token_type: str = Field(pattern=r"^(?i:bearer)$")
    expires_in: int = Field(ge=1, le=24 * 3600)


class _OAuthError(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    error: str | None = None


class _Attributes(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    enabled: bool = True


class _Bundle(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    value: SecretStr = Field(max_length=25 * 1024)
    """Key Vault's own limit for a secret value is 25 KiB."""
    attributes: _Attributes = Field(default_factory=_Attributes)


class _InnerError(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    code: str | None = None


class _Error(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    code: str | None = None
    innererror: _InnerError | None = None


class _ErrorAnswer(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    error: _Error


def secret_name(reference: str) -> str:
    """``fortigate--api-token`` for ``fortigate/api-token``; ``SecretNotFoundError`` when
    the reference cannot be named in Key Vault."""
    segments = reference.split("/")
    name = "--".join(segments)
    if (
        len(segments) < 2
        or not all(_SEGMENT.fullmatch(s) for s in segments)
        or len(name) > MAX_NAME_LENGTH
    ):
        msg = f"secret reference {reference[:200]!r} cannot be named in Azure Key Vault"
        raise SecretNotFoundError(msg)
    return name


def _codes(body: bytes | None) -> str:
    """``" (Forbidden/AccessDenied)"`` from a Key Vault error body, or ``""``."""
    if body is None:
        return ""
    try:
        found = _ErrorAnswer.model_validate_json(body).error
    except ValidationError:
        return ""
    codes = [
        error_code(found.code),
        error_code(found.innererror.code if found.innererror else None),
    ]
    kept = [c for c in codes if c is not None]
    return f" ({'/'.join(kept)})" if kept else ""


class AzureKeyVaultSecretsProvider:
    """``SecretsProvider`` over Azure Key Vault (see the module docstring)."""

    def __init__(
        self,
        vault_url: str,
        *,
        tenant_id: str,
        client_id: str,
        client_secret_file: Path,
        authority_url: str = DEFAULT_AUTHORITY,
        api_version: str = API_VERSION,
        policy: RemotePolicy | None = None,
        plain_http_hosts: frozenset[str] = DEFAULT_PLAIN_HTTP_HOSTS,
        redactor: SecretRedactor | None = None,
        transport: AsyncTransport | None = None,
        clock: Clock | None = None,
    ) -> None:
        for label, value in (("tenant id", tenant_id), ("client id", client_id)):
            if not _GUID_OR_DOMAIN.fullmatch(value):
                msg = f"azure {label} must be a GUID or a domain name"
                raise ValueError(msg)
        if not _API_VERSION.fullmatch(api_version):
            msg = "azure key vault api version must look like 7.4"
            raise ValueError(msg)
        self._vault = check_base_url(vault_url, plain_http_hosts=plain_http_hosts)
        authority = check_base_url(authority_url, plain_http_hosts=plain_http_hosts)
        self._token_url = f"{authority}/{tenant_id}/oauth2/v2.0/token"
        self._client_id = client_id
        self._client_secret_file = client_secret_file
        self._api_version = api_version
        policy = policy if policy is not None else RemotePolicy()
        self._http = HttpCaller(NAME, policy, transport)
        self._clock: Clock = clock if clock is not None else time.monotonic
        self._cache = ValueCache(policy.cache_seconds, self._clock)
        self._redactor = redactor if redactor is not None else SecretRedactor()
        self._lock = asyncio.Lock()
        self._token: SecretStr | None = None
        self._refresh_at = 0.0

    def __repr__(self) -> str:
        return (
            f"AzureKeyVaultSecretsProvider(vault={self._vault!r}, "
            f"has_token={self._token is not None})"
        )

    @property
    def redactor(self) -> SecretRedactor:
        return self._redactor

    async def get(self, reference: str) -> SecretStr:
        name = secret_name(reference)
        cached = self._cache.get(reference)
        if cached is not None:
            return cached
        value = await self._read(reference, name)
        register(self._redactor, value)
        self._cache.put(reference, value)
        return value

    async def _read(self, reference: str, name: str) -> SecretStr:
        """Two attempts: a 401 on the first forgets the token and tries once more. The loop
        returns or raises, so the error after it is never reached."""
        url = f"{self._vault}/secrets/{name}"
        for attempt in (1, 2):
            token = await self._valid_token()
            answer = await self._http.send(
                "read",
                "GET",
                url,
                headers={"Authorization": f"Bearer {token.get_secret_value()}"},
                params={"api-version": self._api_version},
            )
            if answer.status == 401 and attempt == 1:
                await self._forget(token)
                continue
            if answer.status in (401, 403):
                status = f"HTTP {answer.status}{_codes(answer.body)}"
                msg = f"azure-key-vault: read of {reference!r} denied ({status})"
                raise SecretAccessDeniedError(msg)
            if answer.status == 404:
                msg = f"secret reference {reference!r} not found"
                raise SecretNotFoundError(msg)
            if answer.status != 200 or answer.body is None:
                msg = f"azure-key-vault: read HTTP {answer.status}{_codes(answer.body)}"
                raise SecretsProviderUnavailableError(msg)
            try:
                bundle = _Bundle.model_validate_json(answer.body)
            except ValidationError:
                msg = "azure-key-vault: read invalid response"
                raise SecretsProviderUnavailableError(msg) from None
            if not bundle.attributes.enabled or not bundle.value.get_secret_value():
                msg = f"secret reference {reference!r} not found"
                raise SecretNotFoundError(msg)
            return bundle.value
        msg = "azure-key-vault: read failed"
        raise SecretsProviderUnavailableError(msg)

    async def _valid_token(self) -> SecretStr:
        async with self._lock:
            if self._token is not None and self._clock() < self._refresh_at:
                return self._token
            return await self._fetch_token()

    async def _forget(self, token: SecretStr) -> None:
        async with self._lock:
            if self._token is token:
                self._token = None

    async def _fetch_token(self) -> SecretStr:
        secret = register(
            self._redactor,
            read_credential_file(
                NAME, "VIBESOAR_AZURE_CLIENT_SECRET_FILE", self._client_secret_file
            ),
        )
        answer = await self._http.send(
            "token",
            "POST",
            self._token_url,
            form={
                "grant_type": "client_credentials",
                "client_id": self._client_id,
                "client_secret": secret.get_secret_value(),
                "scope": VAULT_SCOPE,
            },
        )
        if 400 <= answer.status < 500:
            self._token = None
            code = None
            if answer.body is not None:
                try:
                    code = error_code(_OAuthError.model_validate_json(answer.body).error)
                except ValidationError:
                    code = None
            suffix = f", {code}" if code else ""
            msg = f"azure-key-vault: token request refused (HTTP {answer.status}{suffix})"
            raise SecretAccessDeniedError(msg)
        if answer.status != 200 or answer.body is None:
            msg = f"azure-key-vault: token HTTP {answer.status}"
            raise SecretsProviderUnavailableError(msg)
        try:
            token = _Token.model_validate_json(answer.body)
        except ValidationError:
            msg = "azure-key-vault: token invalid response"
            raise SecretsProviderUnavailableError(msg) from None
        self._token = register(self._redactor, token.access_token)
        lifetime = token.expires_in
        margin = REFRESH_MARGIN_SECONDS if lifetime > 2 * REFRESH_MARGIN_SECONDS else lifetime / 2
        self._refresh_at = self._clock() + lifetime - margin
        LOG.info("secrets provider token issued", extra={"provider": NAME})
        return self._token


__all__ = ["AzureKeyVaultSecretsProvider", "secret_name"]
