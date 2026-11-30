"""HTTP transport for connectors (LV-010, ADR 0014, NFR-08, NFR-09, NFR-12).

A connector that talks to a product over HTTP uses one ``HttpTransport`` per product host.
The transport adds what every such call needs, so connectors never hand-roll it:

- the bearer token from the ``SecretsProvider`` on every request (never stored, never in
  a message: only the reference is known to the transport);
- a timeout per request and a connect timeout;
- retries with exponential backoff, only for idempotent requests (``GET``, ``DELETE``, or
  a request that carries an idempotency key), and ``Retry-After`` for 429 up to a cap;
- a circuit breaker per host that counts only failures to *reach* the host (connection
  refused, connect timeout). A product that answers with an error, or hangs, is handled
  by the connector's own breaker in the ``ConnectorRunner``, so one failing product never
  opens the circuit for the other products behind the same host;
- limits on the response size and the JSON nesting depth, and Pydantic validation of the
  JSON (``parse_response``);
- errors mapped to the SDK error families, with messages that name the service, the
  status and at most the product's error code (a bounded slug, ``ERROR_CODE_PATTERN``):
  never the product's error text, the URL, query string, headers or token (LR-11).

Plain ``http`` is accepted only for ``localhost``, loopback literals and the service names
of ``HttpPolicy.plain_http_hosts`` (default: the compose service ``mock-world``); everything
else needs ``https`` (NFR-09). Numeric, hex and octal labels are refused, as the resolver
would turn ``http://134744072`` into a remote address (LR-10).

Two additions for the broker (CN-012, ADR 0018 CG1 and CG2), unused by today's callers:

- an **auth hook** (``RequestAuth``) next to ``token_ref``: the broker attaches the scheme
  its definition names (bearer, API key header, OAuth 2.0 client credentials), so content
  never chooses a secret reference;
- **pinned resolution** (``egress=``): before connecting, the host is checked against an
  ``EgressGuard``, resolved once, every address checked, and the connection opened to the
  checked address, whose peer address is checked again after the connect. A DNS answer
  that changes between the check and the connect cannot slip in (no rebinding).

Trust (AN-037, NFR-09): every connection checks the product's certificate against certifi's
bundle plus the deployment's CA file ``VIBESOAR_CONNECTOR_CA_FILE``, if one is set
(``connector_ssl_context``, ``vibesoar_connector_sdk.ca_bundle``), with the hostname check
and TLS 1.2 or later. Never the environment's ``SSL_CERT_FILE``, ``SSL_CERT_DIR`` or
``REQUESTS_CA_BUNDLE``.

One for TAXII 2.1 servers (AN-030, ADR 0030 CT1): ``request_answer()`` takes the media
type to send as ``Accept`` (and ``Content-Type`` with a body) and the response headers to
keep (``X-TAXII-Date-Added-*``), and answers the body with its ``Content-Type`` and those
headers only (``HttpAnswer``). An error's code is also read from a TAXII error object or
plain ``application/json`` (``error_code``), never its text.
"""

import asyncio
import ipaddress
import json
import re
import socket
import ssl
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from typing import Final, Literal, Protocol
from urllib.parse import urlsplit

import httpcore
import httpx
from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError

from vibesoar_connector_sdk.ca_bundle import connector_ca
from vibesoar_connector_sdk.circuit import CircuitBreaker
from vibesoar_connector_sdk.errors import (
    CircuitOpenError,
    ConnectorError,
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    InvalidConnectorResponseError,
    PermanentConnectorError,
    RateLimitedError,
    RetryableConnectorError,
)
from vibesoar_connector_sdk.secrets import SecretsProvider
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import read_taxii_error

AsyncTransport = httpx.AsyncBaseTransport
"""An httpx transport, injected in tests (``httpx.ASGITransport``, ``httpx.MockTransport``)."""
Sleep = Callable[[float], Awaitable[None]]
Method = Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
"""``PUT`` and ``PATCH`` for the broker (CN-012); like ``POST`` they are retried only with an
idempotency key."""

IDEMPOTENCY_HEADER: Final = "Idempotency-Key"
RETRY_STATUSES: Final = frozenset({429, 500, 502, 503, 504})
MAX_MESSAGE_CHARS: Final = 300
ERROR_CODE_PATTERN: Final = r"^[A-Za-z0-9_.-]{1,64}$"
"""The only part of a product's error body that reaches a connector error (LR-11)."""
DEFAULT_PLAIN_HTTP_HOSTS: Final = frozenset({"mock-world"})
"""Service names that may be reached over plain ``http`` (the demo's compose network)."""

_ERROR_CODE = re.compile(ERROR_CODE_PATTERN)
_SERVICE_NAME = re.compile(r"^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_LABEL = re.compile(r"^(?:0x[0-9a-f]*|[0-9]+)$")

_JSON: TypeAdapter[JsonValue] = TypeAdapter(JsonValue)

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Awaitable[list[str]]]
"""Resolves a host and port to its addresses (``system_resolver``; a fake in tests)."""
EGRESS_DENIED: Final = "egress_denied"


class RequestAuth(Protocol):
    """Attaches a credential to one request (CG1). The broker's schemes implement it; the
    value never leaves the hook except into the request's headers."""

    async def headers(self) -> Mapping[str, str]:
        """The headers that carry the credential, resolved for this attempt."""
        ...

    def rejected(self) -> None:
        """The product answered 401: drop any cached credential."""
        ...


class EgressGuard(Protocol):
    """Where a transport may connect (CG2). ``vibesoar_connector_sdk.broker.EgressPolicy``."""

    def host_allowed(self, host: str) -> bool:
        """Whether the host (a name or an address literal) is on the allowlist."""
        ...

    def address_allowed(self, address: IpAddress) -> bool:
        """Whether a resolved address may be connected to."""
        ...


class EgressDeniedError(PermanentConnectorError):
    """A host or an address is not allowed (CG2). Names the service only, never the host
    or the address."""

    code: Final = EGRESS_DENIED

    def __init__(self, service: str) -> None:
        super().__init__(f"{service}: {EGRESS_DENIED}")


async def system_resolver(host: str, port: int) -> list[str]:
    """The addresses of ``host`` from the system resolver, in its order, without repeats."""
    loop = asyncio.get_running_loop()
    try:
        answers = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    found: list[str] = []
    for _family, _type, _proto, _name, sockaddr in answers:
        address = str(sockaddr[0])
        if address not in found:
            found.append(address)
    return found


def _parse_address(raw: str) -> IpAddress | None:
    try:
        return ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return None


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Connects only to checked addresses (CG2).

    For every new connection: the host must pass ``guard.host_allowed``; it is resolved
    once; **every** address must pass ``guard.address_allowed`` (one denied address denies
    the host); the connection is opened to a checked address, never to the name; after the
    connect the peer address must be the checked one. TLS still verifies the certificate
    against the host name (httpcore passes the origin's name as the server name).
    """

    def __init__(
        self,
        guard: EgressGuard,
        *,
        service: str = "http",
        resolver: Resolver | None = None,
        inner: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self._guard = guard
        self._service = service
        self._resolve: Resolver = resolver if resolver is not None else system_resolver
        self._inner = inner if inner is not None else httpcore.AnyIOBackend()

    def __repr__(self) -> str:
        return f"PinnedNetworkBackend(service={self._service!r})"

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore's signature
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        if not self._guard.host_allowed(host):
            raise EgressDeniedError(self._service)
        literal = _parse_address(host)
        raw = [host] if literal is not None else await self._resolve(host, port)
        addresses = [_parse_address(item) for item in raw]
        checked = [address for address in addresses if address is not None]
        if not checked:
            msg = f"{self._service}: no address"
            raise httpcore.ConnectError(msg)
        if len(checked) != len(addresses) or not all(
            self._guard.address_allowed(address) for address in checked
        ):
            raise EgressDeniedError(self._service)
        failure: httpcore.ConnectError | httpcore.ConnectTimeout | None = None
        for address in checked:
            try:
                stream = await self._inner.connect_tcp(
                    str(address),
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as error:
                failure = error
                continue
            await self._check_peer(stream, address)
            return stream
        if failure is None:  # pragma: no cover - checked is never empty here
            msg = f"{self._service}: no address"
            raise httpcore.ConnectError(msg)
        raise failure

    async def _check_peer(self, stream: httpcore.AsyncNetworkStream, address: IpAddress) -> None:
        peer = stream.get_extra_info("server_addr")
        found = _parse_address(str(peer[0])) if isinstance(peer, tuple) and len(peer) >= 2 else None
        if found != address:
            await stream.aclose()
            raise EgressDeniedError(self._service)

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore's signature
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise EgressDeniedError(self._service)

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def connector_ssl_context() -> ssl.SSLContext:
    """What a connector transport trusts: certifi's bundle plus the deployment's CA file
    (``VIBESOAR_CONNECTOR_CA_FILE``, AN-037), never the environment (``trust_env=False``).

    ``ssl.create_default_context``'s checks stay: the hostname, a verified chain, TLS 1.2
    or later. A refused CA file raises ``ConnectorCaFileError``, never falls back."""
    context = httpx.create_ssl_context(trust_env=False)
    bundle = connector_ca()
    if bundle is not None:
        context.load_verify_locations(cadata=bundle.cadata)
    return context


class PinnedTransport(httpx.AsyncHTTPTransport):
    """httpx's own transport over a ``PinnedNetworkBackend``: no proxy from the
    environment, the connector certificate checks (``connector_ssl_context``), connections
    only to checked addresses."""

    def __init__(
        self,
        guard: EgressGuard,
        *,
        service: str = "http",
        resolver: Resolver | None = None,
        inner: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        super().__init__(trust_env=False)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=connector_ssl_context(),
            network_backend=PinnedNetworkBackend(
                guard, service=service, resolver=resolver, inner=inner
            ),
        )

    def __repr__(self) -> str:
        return "PinnedTransport()"


@dataclass(frozen=True)
class HttpPolicy:
    """Limits of one transport. The defaults suit a product on the local network."""

    timeout_seconds: float = 5.0
    """Per attempt. Keep it below the runner's call timeout (10 s) so a retry fits."""
    connect_timeout_seconds: float = 2.0
    max_retries: int = 2
    backoff_seconds: float = 0.2
    max_backoff_seconds: float = 2.0
    max_retry_after_seconds: float = 5.0
    """A longer ``Retry-After`` is not waited for: the call fails as rate limited."""
    max_response_bytes: int = 4 * 1024 * 1024
    max_json_depth: int = 32
    breaker_failure_threshold: int = 5
    breaker_reset_seconds: float = 30.0
    plain_http_hosts: frozenset[str] = DEFAULT_PLAIN_HTTP_HOSTS
    """Single-label service names reachable over plain ``http`` besides ``localhost`` and
    loopback literals (a compose network). Lower case, letters first, never numeric."""

    def __post_init__(self) -> None:
        if self.timeout_seconds <= 0 or self.connect_timeout_seconds <= 0:
            msg = "timeouts must be positive"
            raise ValueError(msg)
        if self.max_retries < 0 or self.backoff_seconds < 0 or self.max_backoff_seconds < 0:
            msg = "retries and backoff must not be negative"
            raise ValueError(msg)
        if self.max_retry_after_seconds < 0:
            msg = "max_retry_after_seconds must not be negative"
            raise ValueError(msg)
        if self.max_response_bytes < 1024 or self.max_json_depth < 2:
            msg = "max_response_bytes must be at least 1024 and max_json_depth at least 2"
            raise ValueError(msg)
        if self.breaker_failure_threshold < 1 or self.breaker_reset_seconds <= 0:
            msg = "breaker_failure_threshold must be >= 1 and breaker_reset_seconds > 0"
            raise ValueError(msg)
        for name in self.plain_http_hosts:
            if not _is_service_name(name):
                msg = "plain_http_hosts must be single-label service names (not numeric)"
                raise ValueError(msg)


class HttpErrorDetail(BaseModel):
    model_config = ConfigDict(extra="ignore")

    code: str = ""
    """Kept only when it matches ``ERROR_CODE_PATTERN``."""
    message: str = ""
    """Never read: product error text stays out of connector errors (LR-11)."""


class HttpErrorBody(BaseModel):
    """The error shape products answer with (Graph style): ``{"error": {code, message}}``."""

    model_config = ConfigDict(extra="ignore")

    error: HttpErrorDetail


@dataclass(frozen=True, repr=False)
class HttpAnswer:
    """A success answer: the parsed JSON, its ``Content-Type`` and the response headers the
    caller asked to keep (by lowercase name). Its ``repr`` shows none of them."""

    body: JsonValue
    content_type: str | None = None
    headers: Mapping[str, str] = dataclass_field(default_factory=dict)

    def __repr__(self) -> str:
        return "HttpAnswer()"


class _UnreachableError(ConnectorUnavailableError):
    """The host was not reached at all. Only this counts against the host's breaker."""


def check_base_url(url: str, *, plain_http_hosts: frozenset[str] = DEFAULT_PLAIN_HTTP_HOSTS) -> str:
    """Validate a product base URL and return it without a trailing slash.

    Raises ``ValueError`` for anything but ``http(s)://host[:port][/path]``, for
    credentials in the URL, and for plain ``http`` to a host that is not ``localhost``, a
    loopback literal or one of ``plain_http_hosts``.
    """
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        msg = "the base URL must be http(s)://host[:port][/path]"
        raise ValueError(msg)
    if parts.username or parts.password or parts.query or parts.fragment:
        msg = "the base URL must not carry credentials, a query or a fragment"
        raise ValueError(msg)
    if parts.scheme == "http" and not _is_local(parts.hostname, plain_http_hosts):
        msg = "plain http is allowed only to local hosts; use https (NFR-09)"
        raise ValueError(msg)
    return url.rstrip("/")


def _is_service_name(name: str) -> bool:
    """A single DNS label that no resolver reads as a number (``134744072``, ``0x08``)."""
    return _SERVICE_NAME.fullmatch(name) is not None and not _NUMERIC_LABEL.fullmatch(name)


def _is_local(host: str, plain_http_hosts: frozenset[str]) -> bool:
    """``localhost``, a loopback literal (``127.0.0.1``, ``::1``) or an allowed service.

    ``urlsplit`` lower-cases the host. Anything the resolver might read differently is
    refused: numeric, hex or octal labels, shortened IPv4 (``127.1``), a trailing dot.
    """
    if host == "localhost":
        return True
    if host in plain_http_hosts:
        return _is_service_name(host)
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _error_code(raw: bytes, content_type: str | None = None) -> str | None:
    """The product's error code when it is a bounded slug; its message is never read.
    Graph style (``{"error": {"code"}}``) first, then a TAXII error object or OpenCTI's
    plain JSON error (``error_code``, AN-030)."""
    try:
        code = HttpErrorBody.model_validate_json(raw).error.code
    except (ValidationError, ValueError):
        taxii = read_taxii_error(content_type, raw)
        return None if taxii is None else taxii.code
    return code if _ERROR_CODE.fullmatch(code) else None


def _check_path(path: str) -> None:
    if not path.startswith("/") or "://" in path or ".." in path.split("/") or "?" in path:
        msg = "a request path must be absolute, without a query and without '..'"
        raise ValueError(msg)


def json_depth_exceeds(value: JsonValue, limit: int) -> bool:
    """Whether objects and arrays in ``value`` nest deeper than ``limit`` (iterative)."""
    stack: list[tuple[JsonValue, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict | list):
            if depth > limit:
                return True
            children = item.values() if isinstance(item, dict) else item
            stack.extend((child, depth + 1) for child in children)
    return False


def _validation_summary(error: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(p) for p in item['loc']) or '<root>'}: {item['msg']}"
        for item in error.errors(include_input=False, include_url=False)
    )[:MAX_MESSAGE_CHARS]


def parse_response[M: BaseModel](model: type[M], value: JsonValue, *, service: str) -> M:
    """Validate a JSON answer. A mismatch is ``InvalidConnectorResponseError`` naming the
    locations only, never the values."""
    try:
        return model.model_validate(value)
    except ValidationError as error:
        msg = f"{service}: invalid response: {_validation_summary(error)}"
        raise InvalidConnectorResponseError(msg) from None


def _retry_after(response: httpx.Response) -> float | None:
    raw = response.headers.get("retry-after")
    if raw is None:
        return None
    try:
        seconds = float(raw)
    except ValueError:
        return None
    return seconds if seconds >= 0 else None


class HttpTransport:
    """Calls one product host. Safe to share between the connectors behind that host.

    The httpx client is created lazily in the running event loop (and again if the loop
    changes, as between tests), so the transport can be built in synchronous wiring code.
    It takes no proxy from the environment (NFR-02). Without the pinned transport, httpx's
    own transport gets the same trust as the pinned one (AN-037).
    """

    def __init__(
        self,
        base_url: str,
        secrets: SecretsProvider,
        *,
        service: str = "http",
        policy: HttpPolicy | None = None,
        transport: AsyncTransport | None = None,
        sleep: Sleep = asyncio.sleep,
        breaker: CircuitBreaker | None = None,
        user_agent: str = "KNOTS-connector/1",
        egress: EgressGuard | None = None,
        resolver: Resolver | None = None,
    ) -> None:
        """``egress`` (the broker, CN-012): the base URL's host must be on the guard's
        allowlist, and without an injected ``transport`` every connection is pinned to a
        checked address (``PinnedTransport``). Without it, nothing changes."""
        self.policy = policy if policy is not None else HttpPolicy()
        self.base_url = check_base_url(base_url, plain_http_hosts=self.policy.plain_http_hosts)
        self.service = service
        self._egress = egress
        self._resolver = resolver
        if egress is not None:
            host = urlsplit(self.base_url).hostname or ""
            if not egress.host_allowed(host):
                raise EgressDeniedError(service)
            if transport is None:
                transport = PinnedTransport(egress, service=service, resolver=resolver)
        self._ssl_context = connector_ssl_context() if transport is None else None
        self.breaker = (
            breaker
            if breaker is not None
            else CircuitBreaker(
                failure_threshold=self.policy.breaker_failure_threshold,
                reset_timeout_seconds=self.policy.breaker_reset_seconds,
            )
        )
        self._secrets = secrets
        self._transport = transport
        self._sleep = sleep
        self._user_agent = user_agent
        self._client: httpx.AsyncClient | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    def __repr__(self) -> str:
        return f"HttpTransport(service={self.service!r})"

    @property
    def secrets(self) -> SecretsProvider:
        return self._secrets

    @property
    def egress(self) -> EgressGuard | None:
        """The guard this transport connects under; ``None`` for today's callers."""
        return self._egress

    @property
    def resolver(self) -> Resolver | None:
        return self._resolver

    def _http(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if self._client is None or self._loop is not loop:
            policy = self.policy
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                transport=self._transport,
                verify=self._ssl_context if self._ssl_context is not None else True,
                timeout=httpx.Timeout(
                    policy.timeout_seconds, connect=policy.connect_timeout_seconds
                ),
                follow_redirects=False,
                trust_env=False,
                headers={"User-Agent": self._user_agent, "Accept": "application/json"},
            )
            self._loop = loop
        return self._client

    async def aclose(self) -> None:
        client, self._client, self._loop = self._client, None, None
        if client is not None:
            await client.aclose()

    async def request(
        self,
        method: Method,
        path: str,
        *,
        token_ref: str | None = None,
        auth: RequestAuth | None = None,
        params: Mapping[str, str] | None = None,
        body: JsonValue = None,
        headers: Mapping[str, str] | None = None,
        idempotency_key: str | None = None,
        idempotent: bool | None = None,
    ) -> JsonValue:
        """One call with retries. Returns the parsed JSON (``None`` for an empty body).
        ``request_answer`` without a media type and without kept headers."""
        answer = await self.request_answer(
            method,
            path,
            token_ref=token_ref,
            auth=auth,
            params=params,
            body=body,
            headers=headers,
            idempotency_key=idempotency_key,
            idempotent=idempotent,
        )
        return answer.body

    async def request_answer(
        self,
        method: Method,
        path: str,
        *,
        token_ref: str | None = None,
        auth: RequestAuth | None = None,
        params: Mapping[str, str] | None = None,
        body: JsonValue = None,
        headers: Mapping[str, str] | None = None,
        idempotency_key: str | None = None,
        idempotent: bool | None = None,
        media_type: str | None = None,
        keep_headers: Iterable[str] = (),
    ) -> HttpAnswer:
        """One call with retries, answered with the body, its ``Content-Type`` and the
        ``keep_headers`` of the response. ``media_type`` replaces ``application/json`` as
        ``Accept`` and, with a body, as ``Content-Type``.

        The credential is either the bearer token of ``token_ref`` (today's callers) or
        whatever ``auth`` attaches (the broker); exactly one of them.

        ``idempotent`` defaults to ``True`` for ``GET``/``DELETE`` and for requests with an
        ``idempotency_key``; only those are retried.

        A timeout counts as a success for the circuit breaker: the host was reached, the
        product hangs.
        """
        if (token_ref is None) == (auth is None):
            msg = "a request carries exactly one of token_ref and auth"
            raise ValueError(msg)
        _check_path(path)
        retry = (
            idempotent
            if idempotent is not None
            else (method in {"GET", "DELETE"} or idempotency_key is not None)
        )
        kept = frozenset(name.lower() for name in keep_headers)
        attempt = 0
        while True:
            if not self.breaker.allow():
                msg = f"{self.service}: circuit open, request not attempted"
                raise CircuitOpenError(msg)
            try:
                async with asyncio.timeout(self.policy.timeout_seconds):
                    result = await self._once(
                        method,
                        path,
                        token_ref,
                        auth,
                        params,
                        body,
                        headers,
                        idempotency_key,
                        media_type,
                        kept,
                    )
            except TimeoutError:
                self.breaker.record_success()
                error: ConnectorError = ConnectorTimeoutError(f"{self.service}: timed out")
            except _UnreachableError as unreachable:
                self.breaker.record_failure(str(unreachable))
                error = ConnectorUnavailableError(str(unreachable))
            except RetryableConnectorError as retryable:
                self.breaker.record_success()
                error = retryable
            except ConnectorError:
                self.breaker.record_success()
                raise
            else:
                self.breaker.record_success()
                return result
            delay = self._delay(error, attempt)
            if not retry or attempt >= self.policy.max_retries or delay is None:
                raise error
            attempt += 1
            await self._sleep(delay)

    def _delay(self, error: ConnectorError, attempt: int) -> float | None:
        policy = self.policy
        backoff = min(policy.max_backoff_seconds, policy.backoff_seconds * 2.0**attempt)
        if isinstance(error, RateLimitedError):
            wait: float | None = error.retry_after_seconds
            if wait is None:
                return backoff
            return wait if wait <= policy.max_retry_after_seconds else None
        return backoff

    async def _once(
        self,
        method: Method,
        path: str,
        token_ref: str | None,
        auth: RequestAuth | None,
        params: Mapping[str, str] | None,
        body: JsonValue,
        headers: Mapping[str, str] | None,
        idempotency_key: str | None,
        media_type: str | None = None,
        kept: frozenset[str] = frozenset(),
    ) -> HttpAnswer:
        sent: dict[str, str] = dict(headers or {})
        if media_type is not None:
            sent["Accept"] = media_type
        if auth is not None:
            sent.update(await auth.headers())
        elif token_ref is not None:
            token = await self._secrets.get(token_ref)
            sent["Authorization"] = f"Bearer {token.get_secret_value()}"
        content: bytes | None = None
        if body is not None:
            content = json.dumps(body, separators=(",", ":")).encode("utf-8")
            sent["Content-Type"] = media_type or "application/json"
        if idempotency_key is not None:
            sent[IDEMPOTENCY_HEADER] = idempotency_key
        client = self._http()
        request = client.build_request(
            method, path, params=dict(params or {}), content=content, headers=sent
        )
        try:
            response = await client.send(request, stream=True)
        except (httpx.ConnectError, httpx.ConnectTimeout) as error:
            msg = f"{self.service}: connection failed ({type(error).__name__})"
            raise _UnreachableError(msg) from None
        except httpx.TimeoutException:
            msg = f"{self.service}: timed out"
            raise ConnectorTimeoutError(msg) from None
        except httpx.TransportError as error:
            msg = f"{self.service}: transport error ({type(error).__name__})"
            raise ConnectorUnavailableError(msg) from None
        try:
            raw = await self._read(response)
        finally:
            await response.aclose()
        status = response.status_code
        if 200 <= status < 300:
            return HttpAnswer(
                body=self._json(raw),
                content_type=response.headers.get("content-type"),
                headers={
                    name: response.headers[name]
                    for name in sorted(kept)
                    if name in response.headers
                },
            )
        if status == 401 and auth is not None:
            auth.rejected()
        raise self._error(response, raw)

    async def _read(self, response: httpx.Response) -> bytes:
        limit = self.policy.max_response_bytes
        declared = response.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > limit:
            msg = f"{self.service}: response larger than {limit} bytes"
            raise InvalidConnectorResponseError(msg)
        chunks: list[bytes] = []
        size = 0
        try:
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > limit:
                    msg = f"{self.service}: response larger than {limit} bytes"
                    raise InvalidConnectorResponseError(msg)
                chunks.append(chunk)
        except httpx.TimeoutException:
            msg = f"{self.service}: timed out"
            raise ConnectorTimeoutError(msg) from None
        except httpx.TransportError as error:
            msg = f"{self.service}: transport error ({type(error).__name__})"
            raise ConnectorUnavailableError(msg) from None
        return b"".join(chunks)

    def _json(self, raw: bytes) -> JsonValue:
        if not raw.strip():
            return None
        try:
            value = _JSON.validate_json(raw)
        except (ValidationError, RecursionError, ValueError):
            msg = f"{self.service}: response is not valid JSON"
            raise InvalidConnectorResponseError(msg) from None
        if json_depth_exceeds(value, self.policy.max_json_depth):
            msg = f"{self.service}: response nests deeper than {self.policy.max_json_depth}"
            raise InvalidConnectorResponseError(msg)
        return value

    def _error(self, response: httpx.Response, raw: bytes) -> ConnectorError:
        """The service, the status and the product's code slug; never its error text, which
        may echo values, URLs or identifiers (LR-11)."""
        status = response.status_code
        code = _error_code(raw, response.headers.get("content-type"))
        message = f"{self.service}: HTTP {status}" + (f" ({code})" if code else "")
        if status == 429:
            return RateLimitedError(message, retry_after_seconds=_retry_after(response))
        if status == 504:
            return ConnectorTimeoutError(message)
        if status >= 500:
            return ConnectorUnavailableError(message)
        return PermanentConnectorError(message)


__all__ = [
    "DEFAULT_PLAIN_HTTP_HOSTS",
    "EGRESS_DENIED",
    "ERROR_CODE_PATTERN",
    "IDEMPOTENCY_HEADER",
    "RETRY_STATUSES",
    "AsyncTransport",
    "EgressDeniedError",
    "EgressGuard",
    "HttpAnswer",
    "HttpErrorBody",
    "HttpErrorDetail",
    "HttpPolicy",
    "HttpTransport",
    "IpAddress",
    "PinnedNetworkBackend",
    "PinnedTransport",
    "RequestAuth",
    "Resolver",
    "check_base_url",
    "connector_ssl_context",
    "json_depth_exceeds",
    "parse_response",
    "system_resolver",
]
