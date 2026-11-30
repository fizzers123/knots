"""What the external secrets providers share (FT-060, NFR-08, NFR-09, NFR-12).

- **Errors.** Both new errors subclass ``SecretNotFoundError``, so every caller that already
  degrades on a missing secret (the broker's ``secret_unavailable``, the canaries, the CLIs)
  degrades the same way when the provider refuses or is down, and nothing crashes.
  ``SecretsProviderUnavailableError`` is also a ``ConnectorUnavailableError``: inside a
  connector call the runner counts it as a transient failure, so the durable queue retries
  the action and the context section is degraded (NFR-12). ``SecretAccessDeniedError`` is
  also a ``PermanentConnectorError``: retrying does not help, a person must fix the grant or
  the bootstrap credential, so the runner reports it as refused and does not retry it.
  Messages name the provider, the step, the HTTP status and at most the product's error
  code (a bounded slug), never a value, a token, a URL with a query or the product's error
  text.
- **Cache.** A value is kept for at most ``cache_seconds`` (monotonic clock), so a rotated
  value is picked up without a restart within that time, and a provider outage shorter than
  that time is not noticed. ``0`` disables the cache.
- **HTTP.** One short-lived ``httpx.AsyncClient`` per request (no state bound to an event
  loop), no proxy from the environment (``trust_env=False``, NFR-02), no redirects, an
  ``asyncio.timeout`` on top of httpx's own (an in-process transport has none), bounded
  bodies, Pydantic validation of every answer. Plain ``http`` only to local hosts and the
  named service hosts (``check_base_url``, NFR-09).
- **Bootstrap credentials** (the AppRole role id and secret id, the Entra client secret) are
  read from files on every login, so rotating the file needs no restart either. Errors name
  the setting, never the content. Every credential and every value is registered with the
  provider's ``SecretRedactor``.
"""

import asyncio
import logging
import re
import ssl
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import httpx
from pydantic import SecretStr

from vibesoar_connector_sdk.errors import (
    ConnectorUnavailableError,
    PermanentConnectorError,
    SecretNotFoundError,
)
from vibesoar_connector_sdk.secrets import SecretRedactor

LOG: Final = logging.getLogger("vibesoar.secrets")
Clock = Callable[[], float]
AsyncTransport = httpx.AsyncBaseTransport
"""Injected in tests (``httpx.ASGITransport`` over the mocks of ``vibesoar_connectors_mock``)."""

MAX_RESPONSE_BYTES: Final = 1024 * 1024
MAX_CREDENTIAL_FILE_BYTES: Final = 4096
MAX_CACHE_SECONDS: Final = 900.0
"""Fifteen minutes: the longest a rotated or revoked value may still be handed out."""
_ERROR_CODE: Final = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class SecretAccessDeniedError(SecretNotFoundError, PermanentConnectorError):
    """The provider refused: the login was rejected, or the identity may not read this."""


class SecretsProviderUnavailableError(SecretNotFoundError, ConnectorUnavailableError):
    """The provider did not answer in time, answered 5xx or 429, or answered nonsense."""


def error_code(raw: object) -> str | None:
    """A product error code only if it is a bounded slug (never free text)."""
    return raw if isinstance(raw, str) and _ERROR_CODE.fullmatch(raw) else None


@dataclass(frozen=True)
class RemotePolicy:
    """Timeouts, the cache's maximum age and TLS of one provider."""

    timeout_seconds: float = 5.0
    connect_timeout_seconds: float = 3.0
    cache_seconds: float = 60.0
    ca_file: Path | None = None
    """A PEM bundle of the bank's CAs; ``None`` uses the system's trust store."""

    def __post_init__(self) -> None:
        if not 0 < self.timeout_seconds <= 60 or not 0 < self.connect_timeout_seconds <= 60:
            msg = "secrets provider timeouts must be within (0, 60] seconds"
            raise ValueError(msg)
        if not 0 <= self.cache_seconds <= MAX_CACHE_SECONDS:
            msg = f"the secrets cache's maximum age must be within [0, {MAX_CACHE_SECONDS:g}] s"
            raise ValueError(msg)

    def verify(self) -> ssl.SSLContext | bool:
        if self.ca_file is None:
            return True
        return ssl.create_default_context(cafile=str(self.ca_file))


@dataclass(frozen=True)
class Answer:
    status: int
    body: bytes | None
    """``None`` when the body was larger than ``MAX_RESPONSE_BYTES``."""
    headers: httpx.Headers = field(default_factory=httpx.Headers)


class ValueCache:
    """Reference to (value, fetched at). Holds ``SecretStr`` only."""

    def __init__(self, max_age: float, clock: Clock) -> None:
        self._max_age = max_age
        self._clock = clock
        self._values: dict[str, tuple[SecretStr, float]] = {}

    def __repr__(self) -> str:
        return f"ValueCache(entries={len(self._values)})"

    def get(self, reference: str) -> SecretStr | None:
        found = self._values.get(reference)
        if found is None:
            return None
        value, fetched = found
        if self._clock() - fetched >= self._max_age:
            del self._values[reference]
            return None
        return value

    def put(self, reference: str, value: SecretStr) -> None:
        if self._max_age > 0:
            self._values[reference] = (value, self._clock())

    def clear(self) -> None:
        self._values.clear()


class HttpCaller:
    """One request at a time, mapped to the two error families (see the module docstring)."""

    def __init__(
        self, name: str, policy: RemotePolicy, transport: AsyncTransport | None = None
    ) -> None:
        self.name = name
        self._policy = policy
        self._transport = transport
        self._verify = policy.verify() if transport is None else True

    async def send(
        self,
        step: str,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        json_body: Mapping[str, str] | None = None,
        form: Mapping[str, str] | None = None,
    ) -> Answer:
        policy = self._policy
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(policy.timeout_seconds, connect=policy.connect_timeout_seconds),
            follow_redirects=False,
            trust_env=False,
            verify=self._verify,
            headers={"Accept": "application/json", "User-Agent": "knots-secrets"},
            transport=self._transport,
        ) as http:
            request = http.build_request(
                method,
                url,
                headers=dict(headers or {}),
                params=dict(params or {}),
                json=dict(json_body) if json_body is not None else None,
                data=dict(form) if form is not None else None,
            )
            started = time.monotonic()
            try:
                async with asyncio.timeout(policy.timeout_seconds):
                    answer = await self._read(http, request)
            except (TimeoutError, httpx.TimeoutException):
                LOG.warning(
                    "secrets provider timed out", extra={"provider": self.name, "step": step}
                )
                msg = f"{self.name}: {step} timed out"
                raise SecretsProviderUnavailableError(msg) from None
            except httpx.TransportError as error:
                LOG.warning(
                    "secrets provider unreachable",
                    extra={"provider": self.name, "step": step, "error": type(error).__name__},
                )
                msg = f"{self.name}: {step} failed ({type(error).__name__})"
                raise SecretsProviderUnavailableError(msg) from None
        LOG.info(
            "secrets provider answered",
            extra={
                "provider": self.name,
                "step": step,
                "status": answer.status,
                "ms": round((time.monotonic() - started) * 1000),
            },
        )
        if answer.status == 429 or answer.status >= 500:
            msg = f"{self.name}: {step} HTTP {answer.status}"
            raise SecretsProviderUnavailableError(msg)
        if answer.body is None:
            msg = f"{self.name}: {step} response too large"
            raise SecretsProviderUnavailableError(msg)
        return answer

    @staticmethod
    async def _read(http: httpx.AsyncClient, request: httpx.Request) -> Answer:
        response = await http.send(request, stream=True)
        try:
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > MAX_RESPONSE_BYTES:
                    return Answer(response.status_code, None, response.headers)
                chunks.append(chunk)
            return Answer(response.status_code, b"".join(chunks), response.headers)
        finally:
            await response.aclose()


def read_credential_file(provider: str, setting: str, path: Path) -> SecretStr:
    """The stripped content of a bootstrap credential file; errors name the setting only."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_CREDENTIAL_FILE_BYTES + 1)
    except OSError:
        msg = f"{provider}: {setting} cannot be read"
        raise SecretsProviderUnavailableError(msg) from None
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        text = ""
    if not text or len(raw) > MAX_CREDENTIAL_FILE_BYTES or any(c.isspace() for c in text):
        msg = f"{provider}: {setting} must hold one credential of at most 4096 bytes"
        raise SecretsProviderUnavailableError(msg)
    return SecretStr(text)


def register(redactor: SecretRedactor, value: SecretStr) -> SecretStr:
    redactor.register(value.get_secret_value())
    return value


__all__ = [
    "MAX_CACHE_SECONDS",
    "Answer",
    "AsyncTransport",
    "Clock",
    "HttpCaller",
    "RemotePolicy",
    "SecretAccessDeniedError",
    "SecretsProviderUnavailableError",
    "ValueCache",
    "error_code",
    "read_credential_file",
    "register",
]
