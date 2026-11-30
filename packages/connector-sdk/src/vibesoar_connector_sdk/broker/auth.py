"""The authentication schemes: a closed set in code (ADR 0018 CG1).

Content names a scheme and a **slot**; the instance maps the slot to a secret reference;
only these classes resolve the reference through the ``SecretsProvider``, on every
attempt, and attach the value at the transport (``http.RequestAuth``). The value is never
stored outside the provider, except the OAuth access token, which lives in this object's
memory only (as a ``SecretStr``) and is registered with the redactor like every value
the provider hands out.

- ``bearer``: ``Authorization: Bearer <value>``, byte for byte today's transport.
- ``basic`` (AN-030, TAXII 2.1's suggested scheme): the value is ``<user-id>:<password>``
  (RFC 7617; the user-id holds no colon), sent as ``Authorization: Basic <base64>``. A
  value without a colon, an empty user-id or a control character is
  ``secret_unavailable``.
- ``api_key_header``: ``<header>: <value>``, the header an ``X-`` name (never a key in a
  URL).
- ``oauth2_client_credentials``: the value is the client secret; the access token comes
  from the instance's token URL (configuration, on the egress allowlist, CG2) and is
  cached until shortly before it expires or until the product answers 401.
"""

import asyncio
import base64
import re
import time
from collections.abc import Callable, Mapping
from typing import Final

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from vibesoar_connector_sdk.broker.instance import ConnectorInstance, OAuthClient
from vibesoar_connector_sdk.broker.refusals import BrokerRefusal, BrokerRefusedError
from vibesoar_connector_sdk.errors import (
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    InvalidConnectorResponseError,
    PermanentConnectorError,
    RateLimitedError,
    SecretNotFoundError,
)
from vibesoar_connector_sdk.http import (
    AsyncTransport,
    EgressGuard,
    HttpPolicy,
    PinnedTransport,
    RequestAuth,
    Resolver,
    check_base_url,
)
from vibesoar_connector_sdk.plan import AuthScheme, AuthSpec
from vibesoar_connector_sdk.secrets import SecretsProvider

API_KEY_HEADER: Final = re.compile(r"^X-[A-Za-z0-9-]{1,64}$")
"""``api_key_header`` takes an ``X-`` header (never ``X-Forwarded-*``)."""
TOKEN_RESPONSE_LIMIT: Final = 64 * 1024
TOKEN_EXPIRY_MARGIN_SECONDS: Final = 30.0
MAX_TOKEN_LIFETIME_SECONDS: Final = 24 * 3600

Clock = Callable[[], float]


def api_key_header_allowed(name: str) -> bool:
    return API_KEY_HEADER.fullmatch(name) is not None and not name.lower().startswith("x-forwarded")


class _Secret:
    """Resolves one reference; a missing reference is ``secret_unavailable`` without the
    reference (CG1: no reference value in an error)."""

    def __init__(self, connector_id: str, secrets: SecretsProvider, reference: str) -> None:
        self._connector_id = connector_id
        self._secrets = secrets
        self._reference = reference

    def __repr__(self) -> str:
        return "_Secret()"

    async def value(self) -> SecretStr:
        try:
            return await self._secrets.get(self._reference)
        except SecretNotFoundError:
            raise BrokerRefusedError(
                self._connector_id, None, BrokerRefusal.SECRET_UNAVAILABLE
            ) from None


class BearerAuth:
    """``Authorization: Bearer <value>`` (``bearer``)."""

    def __init__(self, connector_id: str, secrets: SecretsProvider, reference: str) -> None:
        self._secret = _Secret(connector_id, secrets, reference)

    def __repr__(self) -> str:
        return "BearerAuth()"

    async def headers(self) -> Mapping[str, str]:
        token = await self._secret.value()
        return {"Authorization": f"Bearer {token.get_secret_value()}"}

    def rejected(self) -> None:
        """Nothing cached: the provider is asked on every attempt."""


_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f]")


class BasicAuth:
    """``Authorization: Basic <base64(user-id:password)>`` (``basic``, RFC 7617). The
    provider registers the whole value with the redactor; the password alone and the
    base64 token are registered here too, so an answer or an error that echoes either is
    redacted (``MIN_REDACTED_LENGTH`` applies)."""

    def __init__(self, connector_id: str, secrets: SecretsProvider, reference: str) -> None:
        self._connector_id = connector_id
        self._secrets = secrets
        self._secret = _Secret(connector_id, secrets, reference)

    def __repr__(self) -> str:
        return "BasicAuth()"

    async def headers(self) -> Mapping[str, str]:
        value = (await self._secret.value()).get_secret_value()
        user, colon, password = value.partition(":")
        if not colon or not user or _CONTROL.search(value):
            raise BrokerRefusedError(self._connector_id, None, BrokerRefusal.SECRET_UNAVAILABLE)
        token = base64.b64encode(value.encode("utf-8")).decode("ascii")
        redactor = self._secrets.redactor
        redactor.register(password)
        redactor.register(token)
        return {"Authorization": f"Basic {token}"}

    def rejected(self) -> None:
        """Nothing cached: the provider is asked on every attempt."""


class ApiKeyHeaderAuth:
    """``<X-header>: <value>`` (``api_key_header``)."""

    def __init__(
        self, connector_id: str, secrets: SecretsProvider, reference: str, header: str
    ) -> None:
        if not api_key_header_allowed(header):
            raise BrokerRefusedError(connector_id, None, BrokerRefusal.HEADER_REFUSED)
        self._secret = _Secret(connector_id, secrets, reference)
        self._header = header

    def __repr__(self) -> str:
        return f"ApiKeyHeaderAuth(header={self._header!r})"

    async def headers(self) -> Mapping[str, str]:
        key = await self._secret.value()
        return {self._header: key.get_secret_value()}

    def rejected(self) -> None:
        """Nothing cached."""


class _TokenAnswer(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    access_token: SecretStr = Field(min_length=8, max_length=16 * 1024)
    token_type: str = Field(pattern=r"^(?i:bearer)$")
    expires_in: int = Field(ge=1, le=MAX_TOKEN_LIFETIME_SECONDS)


class OAuth2ClientCredentials:
    """The client credentials grant (``oauth2_client_credentials``).

    The token request goes to the instance's token URL only (``client_secret_post``, as a
    form or, where the instance says so, as a JSON object),
    never follows a redirect, uses no proxy from the environment and is pinned like every
    product call when the broker's transport is. Errors name the status only.
    """

    def __init__(
        self,
        connector_id: str,
        secrets: SecretsProvider,
        reference: str,
        client: OAuthClient,
        *,
        egress: EgressGuard,
        policy: HttpPolicy,
        resolver: Resolver | None = None,
        transport: AsyncTransport | None = None,
        clock: Clock = time.monotonic,
    ) -> None:
        try:
            self._token_url = check_base_url(
                client.token_url, plain_http_hosts=policy.plain_http_hosts
            )
        except ValueError:
            raise BrokerRefusedError(connector_id, None, BrokerRefusal.EGRESS_DENIED) from None
        host = httpx.URL(self._token_url).host
        if not egress.host_allowed(host):
            raise BrokerRefusedError(connector_id, None, BrokerRefusal.EGRESS_DENIED)
        self._connector_id = connector_id
        self._secrets = secrets
        self._secret = _Secret(connector_id, secrets, reference)
        self._client_id = client.client_id
        self._scope = client.scope
        self._json_body = client.grant_encoding == "json"
        self._policy = policy
        self._transport: AsyncTransport = (
            transport
            if transport is not None
            else PinnedTransport(egress, service=f"{connector_id}-oauth", resolver=resolver)
        )
        self._clock = clock
        self._token: SecretStr | None = None
        self._expires_at = 0.0

    def __repr__(self) -> str:
        return f"OAuth2ClientCredentials(cached={self._token is not None})"

    async def headers(self) -> Mapping[str, str]:
        token = self._token
        if token is None or self._clock() >= self._expires_at:
            token = await self._fetch()
        return {"Authorization": f"Bearer {token.get_secret_value()}"}

    def rejected(self) -> None:
        self._token = None
        self._expires_at = 0.0

    async def _fetch(self) -> SecretStr:
        secret = await self._secret.value()
        form = {"grant_type": "client_credentials", "client_id": self._client_id}
        if self._scope:
            form["scope"] = self._scope
        form["client_secret"] = secret.get_secret_value()
        service = f"{self._connector_id}: oauth token"
        policy = self._policy
        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=httpx.Timeout(policy.timeout_seconds, connect=policy.connect_timeout_seconds),
            follow_redirects=False,
            trust_env=False,
            headers={"Accept": "application/json"},
        ) as http:
            try:
                async with asyncio.timeout(policy.timeout_seconds):
                    status, raw = await self._post(http, form)
            except (TimeoutError, httpx.TimeoutException):
                msg = f"{service}: timed out"
                raise ConnectorTimeoutError(msg) from None
            except httpx.TransportError as error:
                msg = f"{service}: transport error ({type(error).__name__})"
                raise ConnectorUnavailableError(msg) from None
        if status == 429:
            msg = f"{service}: HTTP 429"
            raise RateLimitedError(msg)
        if status >= 500:
            msg = f"{service}: HTTP {status}"
            raise ConnectorUnavailableError(msg)
        if status != 200 or raw is None:
            msg = f"{service}: HTTP {status}" if status != 200 else f"{service}: response too large"
            raise PermanentConnectorError(msg)
        try:
            answer = _TokenAnswer.model_validate_json(raw)
        except ValidationError:
            msg = f"{service}: invalid response"
            raise InvalidConnectorResponseError(msg) from None
        self._secrets.redactor.register(answer.access_token.get_secret_value())
        self._token = answer.access_token
        self._expires_at = self._clock() + max(1.0, answer.expires_in - TOKEN_EXPIRY_MARGIN_SECONDS)
        return answer.access_token

    async def _post(
        self, http: httpx.AsyncClient, form: Mapping[str, str]
    ) -> tuple[int, bytes | None]:
        """The status and the body, ``None`` when it is larger than the limit."""
        if self._json_body:
            stream = http.stream("POST", self._token_url, json=dict(form))
        else:
            stream = http.stream("POST", self._token_url, data=dict(form))
        async with stream as response:
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > TOKEN_RESPONSE_LIMIT:
                    return response.status_code, None
                chunks.append(chunk)
            return response.status_code, b"".join(chunks)


def build_auth(
    spec: AuthSpec,
    instance: ConnectorInstance,
    secrets: SecretsProvider,
    *,
    egress: EgressGuard,
    policy: HttpPolicy,
    resolver: Resolver | None = None,
    token_transport: AsyncTransport | None = None,
    clock: Clock = time.monotonic,
) -> RequestAuth:
    """The scheme of a definition for one instance. A slot the instance does not map, and
    a client credentials scheme without the instance's OAuth client, are
    ``secret_unavailable``."""
    connector_id = instance.connector_id
    reference = instance.secret_refs.get(spec.slot)
    if reference is None:
        raise BrokerRefusedError(connector_id, None, BrokerRefusal.SECRET_UNAVAILABLE)
    if spec.scheme is AuthScheme.BEARER:
        return BearerAuth(connector_id, secrets, reference)
    if spec.scheme is AuthScheme.BASIC:
        return BasicAuth(connector_id, secrets, reference)
    if spec.scheme is AuthScheme.API_KEY_HEADER:
        return ApiKeyHeaderAuth(connector_id, secrets, reference, spec.header or "")
    if instance.oauth is None:
        raise BrokerRefusedError(connector_id, None, BrokerRefusal.SECRET_UNAVAILABLE)
    return OAuth2ClientCredentials(
        connector_id,
        secrets,
        reference,
        instance.oauth,
        egress=egress,
        policy=policy,
        resolver=resolver,
        transport=token_transport,
        clock=clock,
    )


__all__ = [
    "API_KEY_HEADER",
    "ApiKeyHeaderAuth",
    "BasicAuth",
    "BearerAuth",
    "OAuth2ClientCredentials",
    "api_key_header_allowed",
    "build_auth",
]
