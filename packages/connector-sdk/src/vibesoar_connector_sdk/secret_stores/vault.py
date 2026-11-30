"""Secrets from the Vault KV v2 HTTP API: HashiCorp Vault and OpenBao (FT-060).

A reference ``<a>/<b>`` (for example ``fortigate/api-token``) is the key ``<b>`` of the KV
v2 secret ``<prefix>/<a>`` under the mount: ``GET /v1/secret/data/knots/fortigate``, field
``api-token``. One KV secret per connector holds its keys, so a Vault policy grants one
connector's path, and a new version of that secret (``kv put``) is the rotation. A reference
with more segments is a deeper path (``a/b/c`` is key ``c`` of ``<prefix>/a/b``).

Authentication is AppRole (``POST /v1/auth/<mount>/login`` with ``role_id`` and
``secret_id``, both read from files on each login). The token is renewed with
``POST /v1/auth/token/renew-self`` once two thirds of its lease have passed; when renewal is
refused (the token reached its maximum TTL, or was revoked) or the lease is over, the
provider logs in again. A read answered ``403`` with a token believed valid logs in once
more and retries once; a second ``403`` is ``SecretAccessDeniedError``.

Vault's error bodies (``{"errors": [...]}``) are free text and never reach a message.
"""

import asyncio
import re
import time
from pathlib import Path
from typing import Final

from pydantic import BaseModel, ConfigDict, Field, JsonValue, SecretStr, ValidationError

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
    read_credential_file,
    register,
)
from vibesoar_connector_sdk.secrets import SecretRedactor

NAME: Final = "vault"
SEGMENT: Final = r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}"
"""One path segment: no dots (so never ``..``), no slash, no URL syntax."""
_REFERENCE: Final = re.compile(rf"^{SEGMENT}(?:/{SEGMENT}){{1,7}}$")
_PATH: Final = re.compile(rf"^{SEGMENT}(?:/{SEGMENT}){{0,7}}$")
_NAMESPACE: Final = re.compile(rf"^{SEGMENT}(?:/{SEGMENT}){{0,7}}/?$")
MAX_LEASE_SECONDS: Final = 10 * 365 * 24 * 3600
RENEW_FRACTION: Final = 2 / 3


class _Auth(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    client_token: SecretStr = Field(min_length=8, max_length=4096)
    lease_duration: int = Field(ge=0, le=MAX_LEASE_SECONDS)
    renewable: bool = False


class _AuthAnswer(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    auth: _Auth


class _KvData(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    data: dict[str, JsonValue] | None
    """``null`` when the latest version is deleted or destroyed."""


class _KvAnswer(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    data: _KvData


def split_reference(reference: str) -> tuple[str, str]:
    """``("a/b", "c")`` for ``a/b/c``; ``SecretNotFoundError`` for anything else."""
    if not _REFERENCE.fullmatch(reference):
        msg = f"secret reference {reference[:200]!r} is not a valid Vault reference"
        raise SecretNotFoundError(msg)
    path, _, key = reference.rpartition("/")
    return path, key


class VaultKvSecretsProvider:
    """``SecretsProvider`` over the Vault KV v2 API with AppRole (see the module docstring)."""

    def __init__(
        self,
        addr: str,
        *,
        role_id_file: Path,
        secret_id_file: Path,
        mount: str = "secret",
        path_prefix: str = "knots",
        approle_mount: str = "approle",
        namespace: str | None = None,
        policy: RemotePolicy | None = None,
        plain_http_hosts: frozenset[str] = DEFAULT_PLAIN_HTTP_HOSTS,
        redactor: SecretRedactor | None = None,
        transport: AsyncTransport | None = None,
        clock: Clock | None = None,
    ) -> None:
        for label, value in (("mount", mount), ("path prefix", path_prefix)):
            if not _PATH.fullmatch(value):
                msg = f"vault {label} must be path segments of letters, digits, '-' and '_'"
                raise ValueError(msg)
        if not _PATH.fullmatch(approle_mount):
            msg = "vault approle mount must be path segments of letters, digits, '-' and '_'"
            raise ValueError(msg)
        if namespace is not None and not _NAMESPACE.fullmatch(namespace):
            msg = "vault namespace must be path segments of letters, digits, '-' and '_'"
            raise ValueError(msg)
        self._addr = check_base_url(addr, plain_http_hosts=plain_http_hosts)
        self._role_id_file = role_id_file
        self._secret_id_file = secret_id_file
        self._mount = mount
        self._prefix = path_prefix
        self._approle_mount = approle_mount
        self._namespace = namespace
        policy = policy if policy is not None else RemotePolicy()
        self._http = HttpCaller(NAME, policy, transport)
        self._clock: Clock = clock if clock is not None else time.monotonic
        self._cache = ValueCache(policy.cache_seconds, self._clock)
        self._redactor = redactor if redactor is not None else SecretRedactor()
        self._lock = asyncio.Lock()
        self._token: SecretStr | None = None
        self._renew_at = 0.0
        self._expires_at = 0.0
        self._renewable = False

    def __repr__(self) -> str:
        return (
            f"VaultKvSecretsProvider(addr={self._addr!r}, mount={self._mount!r}, "
            f"prefix={self._prefix!r}, logged_in={self._token is not None})"
        )

    @property
    def redactor(self) -> SecretRedactor:
        return self._redactor

    async def get(self, reference: str) -> SecretStr:
        path, key = split_reference(reference)
        cached = self._cache.get(reference)
        if cached is not None:
            return cached
        value = await self._read(reference, f"{self._prefix}/{path}", key)
        register(self._redactor, value)
        self._cache.put(reference, value)
        return value

    async def _read(self, reference: str, path: str, key: str) -> SecretStr:
        """Two attempts: a 403 on the first forgets the token and tries once more. The loop
        returns or raises, so the error after it is never reached."""
        url = f"{self._addr}/v1/{self._mount}/data/{path}"
        for attempt in (1, 2):
            token = await self._valid_token()
            answer = await self._http.send("read", "GET", url, headers=self._headers(token))
            if answer.status == 403 and attempt == 1:
                await self._forget(token)
                continue
            if answer.status == 403:
                msg = f"vault: read of {reference!r} denied (HTTP 403)"
                raise SecretAccessDeniedError(msg)
            if answer.status == 404:
                msg = f"secret reference {reference!r} not found"
                raise SecretNotFoundError(msg)
            if answer.status != 200 or answer.body is None:
                msg = f"vault: read HTTP {answer.status}"
                raise SecretsProviderUnavailableError(msg)
            try:
                data = _KvAnswer.model_validate_json(answer.body).data.data
            except ValidationError:
                msg = "vault: read invalid response"
                raise SecretsProviderUnavailableError(msg) from None
            value = data.get(key) if data is not None else None
            if not isinstance(value, str) or not value:
                msg = f"secret reference {reference!r} not found"
                raise SecretNotFoundError(msg)
            return SecretStr(value)
        msg = "vault: read failed"
        raise SecretsProviderUnavailableError(msg)

    def _headers(self, token: SecretStr | None = None) -> dict[str, str]:
        headers = {"X-Vault-Request": "true"}
        if self._namespace is not None:
            headers["X-Vault-Namespace"] = self._namespace
        if token is not None:
            headers["X-Vault-Token"] = token.get_secret_value()
        return headers

    async def _valid_token(self) -> SecretStr:
        async with self._lock:
            now = self._clock()
            token = self._token
            if token is not None and (self._expires_at == 0 or now < self._renew_at):
                return token
            if token is not None and self._renewable and now < self._expires_at:
                renewed = await self._renew(token)
                if renewed is not None:
                    return renewed
            return await self._login()

    async def _forget(self, token: SecretStr) -> None:
        async with self._lock:
            if self._token is token:
                self._token = None

    async def _login(self) -> SecretStr:
        role_id = register(
            self._redactor,
            read_credential_file(NAME, "VIBESOAR_VAULT_ROLE_ID_FILE", self._role_id_file),
        )
        secret_id = register(
            self._redactor,
            read_credential_file(NAME, "VIBESOAR_VAULT_SECRET_ID_FILE", self._secret_id_file),
        )
        answer = await self._http.send(
            "login",
            "POST",
            f"{self._addr}/v1/auth/{self._approle_mount}/login",
            headers=self._headers(),
            json_body={
                "role_id": role_id.get_secret_value(),
                "secret_id": secret_id.get_secret_value(),
            },
        )
        if answer.status in (400, 401, 403):
            self._token = None
            msg = f"vault: login refused (HTTP {answer.status})"
            raise SecretAccessDeniedError(msg)
        auth = self._auth(answer.status, answer.body, "login")
        LOG.info("secrets provider logged in", extra={"provider": NAME})
        return self._keep(auth)

    async def _renew(self, token: SecretStr) -> SecretStr | None:
        """The renewed token, or ``None`` when Vault refused (the caller logs in again)."""
        answer = await self._http.send(
            "renew",
            "POST",
            f"{self._addr}/v1/auth/token/renew-self",
            headers=self._headers(token),
            json_body={},
        )
        if 400 <= answer.status < 500:
            LOG.info("secrets provider renewal refused", extra={"provider": NAME})
            self._token = None
            return None
        auth = self._auth(answer.status, answer.body, "renew")
        LOG.info("secrets provider token renewed", extra={"provider": NAME})
        return self._keep(auth)

    @staticmethod
    def _auth(status: int, body: bytes | None, step: str) -> _Auth:
        if status != 200 or body is None:
            msg = f"vault: {step} HTTP {status}"
            raise SecretsProviderUnavailableError(msg)
        try:
            return _AuthAnswer.model_validate_json(body).auth
        except ValidationError:
            msg = f"vault: {step} invalid response"
            raise SecretsProviderUnavailableError(msg) from None

    def _keep(self, auth: _Auth) -> SecretStr:
        """A lease of 0 is a token without expiry (never for AppRole in production)."""
        token = register(self._redactor, auth.client_token)
        now = self._clock()
        self._token = token
        self._renewable = auth.renewable
        if auth.lease_duration == 0:
            self._expires_at = self._renew_at = 0.0
        else:
            self._expires_at = now + auth.lease_duration
            self._renew_at = now + auth.lease_duration * RENEW_FRACTION
        return token


__all__ = ["VaultKvSecretsProvider", "split_reference"]
