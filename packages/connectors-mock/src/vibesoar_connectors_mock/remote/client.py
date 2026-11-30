"""How the mock world's products are reached over HTTP, after the cut-over (ADR 0018
section 9, step 6; CN-021).

The hand-written client of the content products is gone: KNOTS calls them through their
**connector definitions** (``connectors/<id>/``), interpreted by ``DeclarativeConnector``
and its ``RequestBroker``. Its processes load the **active version** from the database
(``vibesoar_worker.connectors.activation``, ``vibesoar_api.connector_runtime.activation``);
the golden wire log (CN-013) stays as the record that the move changed no byte.

What remains here:

- ``world_transport``: the transport to one mock world, egress-checked for exactly its own
  host (so a definition's broker can run on it);
- ``RemoteConnector``: the code client of the products that **stay code** (K3, CG19): the
  tier-0 ``cyberark`` and ``entra-pim`` (JIT, ADR 0005) and the staff ``portal``. It
  refuses any other product;
- ``connect_suite`` and ``connect_sources``: the mock world's products as a definition
  describes them, for the mock world's own admin (TEST tenants, flow scenarios) and its
  tests: the **shipped baseline** (``VIBESOAR_CONNECTOR_BASELINE_DIR``, default
  ``connectors/`` of the repository) for the content products, ``RemoteConnector`` for
  the code ones. They never read the database: a KNOTS process uses its loader instead.
"""

import ipaddress
import os
from collections.abc import Mapping, Sequence
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Final, Protocol
from urllib.parse import parse_qsl, urlsplit

from vibesoar_connector_sdk import (
    ActionParams,
    Connector,
    ConnectorDescription,
    ConnectorEvent,
    ConnectorRegistry,
    ExecutionResult,
    HealthReport,
    InvalidConnectorResponseError,
    InventoryItem,
    QueryResult,
    SecretsProvider,
)
from vibesoar_connector_sdk.broker import (
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    RequestBroker,
)
from vibesoar_connector_sdk.content import purity_required, read_directory
from vibesoar_connector_sdk.http import AsyncTransport, HttpPolicy, HttpTransport, parse_response
from vibesoar_connector_sdk.plan import CompiledDefinition, Limits
from vibesoar_connectors_mock.base import MockConnector
from vibesoar_connectors_mock.remote.wire import (
    CONNECTOR_PROFILES,
    MAX_PAGE_SIZE,
    PAGE_PARAMS,
    PROD_TENANT,
    SOURCE_PROFILES,
    TENANT_HEADER,
    TRUNCATED_ANNOTATION,
    ActionRequest,
    ProductProfile,
    decode_entity,
    decode_event,
    token_ref,
    valid_tenant,
)
from vibesoar_connectors_mock.sources.mock import SOURCE_CLASSES, SignalSourceMock
from vibesoar_connectors_mock.suite import MOCK_CLASSES
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import CODE_CONNECTORS, ConnectorRole

DEFAULT_WORLD_URL: Final = "http://127.0.0.1:8010"
MAX_PAGES: Final = 200
"""Pages per ``fetch_events``/``fetch_inventory`` call (``MAX_PAGES * MAX_PAGE_SIZE``)."""
QUERIES_ARE_READ_ONLY: Final = True
"""A product query reads only, so the transport may retry it as idempotent."""
WORLD_SERVICE: Final = "mock-world"
WORLD_USER_AGENT: Final = "KNOTS-mock-world-client/1"
BASELINE_DIR_ENV: Final = "VIBESOAR_CONNECTOR_BASELINE_DIR"
REPOSITORY_BASELINE: Final = Path(__file__).resolve().parents[5] / "connectors"
"""``connectors/`` at the repository root (CN-013), where a checkout carries it."""
TOKEN_SLOT: Final = "api-token"  # noqa: S105 - a slot name, not a credential
_LOOPBACK: Final = ("127.0.0.0/8", "::1/128")

_descriptions: dict[tuple[str, str], ConnectorDescription] = {}


class BaselineUnavailableError(LookupError):
    """The shipped baseline definitions are not where this process looks for them."""


def baseline_dir() -> Path:
    """``VIBESOAR_CONNECTOR_BASELINE_DIR``, else ``connectors/`` of the repository."""
    configured = os.environ.get(BASELINE_DIR_ENV, "").strip()
    return Path(configured) if configured else REPOSITORY_BASELINE


@cache
def _compiled(root: Path, connector_id: str) -> CompiledDefinition:
    folder = root / connector_id
    if not folder.is_dir():
        msg = f"no baseline definition for {connector_id}"
        raise BaselineUnavailableError(msg)
    return read_directory(folder).compile().compiled


def baseline_definition(connector_id: str, root: Path | None = None) -> CompiledDefinition:
    """The shipped baseline definition of ``connector_id``, compiled (CN-011's rules)."""
    return _compiled((root or baseline_dir()).resolve(), connector_id)


def baseline_proven(compiled: CompiledDefinition) -> frozenset[str]:
    """The baseline's non-``GET`` reads and native dry runs: proven by the golden wire
    log (CG7, K6)."""
    purity = purity_required(compiled)
    names = set(purity.non_get_reads)
    plan = compiled.connector
    if plan is not None:
        for action_id in purity.native_dry_runs:
            names.update(plan.actions[action_id].request_names())
    return frozenset(names)


def own_host(base_url: str) -> EgressPolicy:
    """An egress policy that allows exactly the mock world's host (CG2)."""
    host = (urlsplit(base_url).hostname or "").lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        entries = [host, *_LOOPBACK] if host == "localhost" else [host]
    else:
        entries = [str(ipaddress.ip_network(address))]
    return EgressPolicy(entries, source="mock world")


def world_transport(
    base_url: str,
    secrets: SecretsProvider,
    *,
    policy: HttpPolicy | None = None,
    transport: AsyncTransport | None = None,
) -> HttpTransport:
    """The transport to one mock world, shared by all its products (one host breaker),
    egress-checked for exactly its host."""
    return HttpTransport(
        base_url,
        secrets,
        service=WORLD_SERVICE,
        policy=policy,
        transport=transport,
        user_agent=WORLD_USER_AGENT,
        egress=own_host(base_url),
    )


def _mock_class(profile: ProductProfile) -> type[MockConnector]:
    classes: Sequence[type[MockConnector]] = (
        MOCK_CLASSES if profile.role == "connector" else SOURCE_CLASSES
    )
    for cls in classes:
        if cls.connector_id == profile.connector_id:
            return cls
    msg = f"no mock class for {profile.connector_id!r}"
    raise KeyError(msg)


async def _describe(profile: ProductProfile) -> ConnectorDescription:
    key = (profile.role, profile.connector_id)
    found = _descriptions.get(key)
    if found is None:
        cls = _mock_class(profile)
        if issubclass(cls, SignalSourceMock):
            mock: MockConnector = cls(generate=False, scheduled_outages=False)
        else:
            mock = cls()
        found = await mock.describe()
        _descriptions[key] = found
    return found


class _Unwrap(Protocol):
    """``Envelope.unwrap`` as a callable."""

    def __call__(
        self, body: JsonValue, *, service: str
    ) -> tuple[list[dict[str, JsonValue]], str | None, dict[str, JsonValue]]: ...


class NamedConnector(Connector, Protocol):
    """A connector that knows its id without a call (every client here)."""

    @property
    def connector_id(self) -> str: ...


class RemoteConnector:
    """A product that stays code (``cyberark``, ``entra-pim``, ``portal``; K3), read and
    driven over the mock world's HTTP routes."""

    def __init__(
        self,
        profile: ProductProfile,
        transport: HttpTransport,
        *,
        tenant: str = PROD_TENANT,
        page_size: int = MAX_PAGE_SIZE,
    ) -> None:
        if profile.connector_id not in CODE_CONNECTORS:
            msg = f"{profile.connector_id} is a content connector: call its definition"
            raise ValueError(msg)
        if not valid_tenant(tenant):
            msg = "invalid tenant id"
            raise ValueError(msg)
        if not 1 <= page_size <= MAX_PAGE_SIZE:
            msg = f"page_size must be between 1 and {MAX_PAGE_SIZE}"
            raise ValueError(msg)
        self.profile = profile
        self.tenant = tenant
        self._transport = transport
        self._page_size = page_size
        self._token_ref = token_ref(profile.connector_id)
        self._service = profile.connector_id

    def __repr__(self) -> str:
        return f"RemoteConnector({self.profile.connector_id!r}, tenant={self.tenant!r})"

    @property
    def connector_id(self) -> str:
        return self.profile.connector_id

    def _headers(self) -> dict[str, str]:
        return {TENANT_HEADER: self.tenant}

    async def _get(self, path: str, params: Mapping[str, str] | None = None) -> JsonValue:
        return await self._transport.request(
            "GET", path, token_ref=self._token_ref, params=params, headers=self._headers()
        )

    async def describe(self) -> ConnectorDescription:
        return await _describe(self.profile)

    async def health(self) -> HealthReport:
        body = await self._get(self.profile.health_path)
        return parse_response(HealthReport, body, service=self._service)

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        records = await self._pages(
            self.profile.events_path,
            self.profile.events.envelope.unwrap,
            {"since": since.isoformat()},
        )
        return [decode_event(record, service=self._service) for record in records]

    async def fetch_inventory(self) -> list[InventoryItem]:
        records = await self._pages(
            self.profile.inventory_path, self.profile.inventory.envelope.unwrap, {}
        )
        return [decode_entity(record, service=self._service) for record in records]

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        body = await self._transport.request(
            "POST",
            self.profile.query_path(kind),
            token_ref=self._token_ref,
            body=dict(params),
            headers=self._headers(),
            idempotent=QUERIES_ARE_READ_ONLY,
        )
        items, _next, rest = self.profile.query.unwrap(body, service=self._service)
        truncated = rest.get(TRUNCATED_ANNOTATION, False)
        if not isinstance(truncated, bool):
            msg = f"{self._service}: invalid response: {TRUNCATED_ANNOTATION} must be a boolean"
            raise InvalidConnectorResponseError(msg)
        return QueryResult(kind=kind, items=items, truncated=truncated)

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        request = ActionRequest(
            parameters=params.model_dump(mode="json"),
            parameters_type=type(params).__name__,
            dry_run=dry_run,
        )
        body = await self._transport.request(
            "POST",
            self.profile.action_path(action_id),
            token_ref=self._token_ref,
            body=request.model_dump(mode="json"),
            headers=self._headers(),
            idempotency_key=idempotency_key,
        )
        return parse_response(ExecutionResult, body, service=self._service)

    async def _pages(
        self, path: str, unwrap: _Unwrap, params: dict[str, str]
    ) -> list[dict[str, JsonValue]]:
        query = {**params, "top": str(self._page_size)}
        found: list[dict[str, JsonValue]] = []
        for _ in range(MAX_PAGES):
            body = await self._get(path, query)
            records, next_link, _rest = unwrap(body, service=self._service)
            found.extend(records)
            if next_link is None:
                return found
            query = self._next(next_link, path)
        msg = f"{self._service}: invalid response: more than {MAX_PAGES} pages"
        raise InvalidConnectorResponseError(msg)

    def _next(self, link: str, path: str) -> dict[str, str]:
        """A next link must stay on the same resource: relative, same path, page params only."""
        parts = urlsplit(link)
        pairs = parse_qsl(parts.query, keep_blank_values=False)
        if (
            parts.scheme
            or parts.netloc
            or parts.path != path
            or parts.fragment
            or any(key not in PAGE_PARAMS for key, _ in pairs)
        ):
            msg = f"{self._service}: invalid response: next link leaves the resource"
            raise InvalidConnectorResponseError(msg)
        return dict(pairs)


def content_connector(
    profile: ProductProfile,
    transport: HttpTransport,
    *,
    tenant: str = PROD_TENANT,
    page_size: int | None = None,
    definitions: Path | None = None,
) -> DeclarativeConnector:
    """One content product of the mock world through its shipped baseline definition, on
    ``transport`` (which must carry an egress guard, as ``world_transport`` does)."""
    if not valid_tenant(tenant):
        msg = "invalid tenant id"
        raise ValueError(msg)
    compiled = baseline_definition(profile.connector_id, definitions)
    proven = baseline_proven(compiled)
    if page_size is not None and page_size != compiled.limits.page_size:
        if not 1 <= page_size <= MAX_PAGE_SIZE:
            msg = f"page_size must be between 1 and {MAX_PAGE_SIZE}"
            raise ValueError(msg)
        compiled = compiled.model_copy(
            update={"limits": Limits(page_size=page_size, max_pages=compiled.limits.max_pages)}
        )
    instance = ConnectorInstance(
        connector_id=profile.connector_id,
        base_url=transport.base_url,
        attributes={"tenant": tenant},
        secret_refs={TOKEN_SLOT: token_ref(profile.connector_id)},
    )
    broker = RequestBroker(instance, compiled, transport.secrets, transport, proven=proven)
    role = ConnectorRole.CONNECTOR if profile.role == "connector" else ConnectorRole.SOURCE
    return DeclarativeConnector(compiled, broker, role=role)


def connect(
    profile: ProductProfile,
    transport: HttpTransport,
    *,
    tenant: str = PROD_TENANT,
    page_size: int | None = None,
    definitions: Path | None = None,
) -> NamedConnector:
    """A code connector's ``RemoteConnector``, else the product's baseline definition."""
    if profile.connector_id in CODE_CONNECTORS:
        return RemoteConnector(
            profile, transport, tenant=tenant, page_size=page_size or MAX_PAGE_SIZE
        )
    return content_connector(
        profile, transport, tenant=tenant, page_size=page_size, definitions=definitions
    )


class RemoteSuite:
    """The mock world's products of one tenant, in the order of the in-process suite."""

    def __init__(self, connectors: Sequence[NamedConnector]) -> None:
        self._connectors = list(connectors)

    def all(self) -> list[NamedConnector]:
        return list(self._connectors)

    def get(self, connector_id: str) -> NamedConnector:
        for connector in self._connectors:
            if connector.connector_id == connector_id:
                return connector
        msg = f"unknown remote connector {connector_id!r}"
        raise KeyError(msg)

    def ids(self) -> list[str]:
        return [connector.connector_id for connector in self._connectors]

    async def register(self, registry: ConnectorRegistry) -> None:
        for connector in self._connectors:
            await registry.register(connector)


def connect_suite(
    transport: HttpTransport,
    *,
    tenant: str = PROD_TENANT,
    page_size: int | None = None,
    definitions: Path | None = None,
) -> RemoteSuite:
    """The thirteen action and context products (``MockSuite`` over HTTP)."""
    order = [cls.connector_id for cls in MOCK_CLASSES]
    profiles = sorted(CONNECTOR_PROFILES, key=lambda p: order.index(p.connector_id))
    return RemoteSuite(
        [
            connect(p, transport, tenant=tenant, page_size=page_size, definitions=definitions)
            for p in profiles
        ]
    )


def connect_sources(
    transport: HttpTransport,
    *,
    tenant: str = PROD_TENANT,
    page_size: int | None = None,
    definitions: Path | None = None,
) -> RemoteSuite:
    """The eight signal sources (``SourceSuite`` over HTTP). Register them in a registry of
    their own: ``defender-office`` is also an action product."""
    order = [cls.connector_id for cls in SOURCE_CLASSES]
    profiles = sorted(SOURCE_PROFILES, key=lambda p: order.index(p.connector_id))
    return RemoteSuite(
        [
            connect(p, transport, tenant=tenant, page_size=page_size, definitions=definitions)
            for p in profiles
        ]
    )


def connect_code(
    transport: HttpTransport, *, tenant: str = PROD_TENANT
) -> dict[str, NamedConnector]:
    """The products that stay code (K3), by id: what a KNOTS loader adds to its content
    connectors."""
    profiles: list[ProductProfile] = [
        p for p in (*CONNECTOR_PROFILES, *SOURCE_PROFILES) if p.connector_id in CODE_CONNECTORS
    ]
    return {p.connector_id: RemoteConnector(p, transport, tenant=tenant) for p in profiles}


__all__ = [
    "BASELINE_DIR_ENV",
    "DEFAULT_WORLD_URL",
    "MAX_PAGES",
    "WORLD_USER_AGENT",
    "BaselineUnavailableError",
    "NamedConnector",
    "RemoteConnector",
    "RemoteSuite",
    "baseline_definition",
    "baseline_dir",
    "baseline_proven",
    "connect",
    "connect_code",
    "connect_sources",
    "connect_suite",
    "content_connector",
    "own_host",
    "world_transport",
]
