"""The client half of ``vibesoar_connectors_mock.remote`` as it was before the cut-over
(CN-021), kept verbatim as the reference the golden wire log was recorded with.

ADR 0018 section 9, step 6: KNOTS calls the content products through their definitions
only, and the hand-written client was deleted from the package. These tests keep it so the
equivalence module can still send every case through both implementations and compare
them with the golden log; no KNOTS process imports it.

HTTP clients of the mock world: one ``RemoteConnector`` per product (LV-010).

A ``RemoteConnector`` implements the SDK ``Connector`` protocol over the mock world's
vendor-shaped routes, so the worker's intake, enrichment, actions and UEBA use it exactly
like the in-process mock. ``describe()`` is answered locally from the mock class (an
``ActionSpec`` carries a Python params model, which no HTTP answer can), so registering a
connector works while the mock world is down and only the calls degrade (NFR-12).
"""

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Final, Protocol
from urllib.parse import parse_qsl, urlsplit

from vibesoar_connector_sdk import (
    ActionParams,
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
from vibesoar_connector_sdk.http import AsyncTransport, HttpPolicy, HttpTransport, parse_response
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

DEFAULT_WORLD_URL: Final = "http://127.0.0.1:8010"
MAX_PAGES: Final = 200
"""Pages per ``fetch_events``/``fetch_inventory`` call (``MAX_PAGES * MAX_PAGE_SIZE``)."""

_descriptions: dict[tuple[str, str], ConnectorDescription] = {}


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


def world_transport(
    base_url: str,
    secrets: SecretsProvider,
    *,
    policy: HttpPolicy | None = None,
    transport: AsyncTransport | None = None,
) -> HttpTransport:
    """The transport to one mock world, shared by all its products (one host breaker)."""
    return HttpTransport(
        base_url,
        secrets,
        service="mock-world",
        policy=policy,
        transport=transport,
        user_agent="KNOTS-mock-world-client/1",
    )


class RemoteConnector:
    """One product of the mock world, read and driven over HTTP."""

    def __init__(
        self,
        profile: ProductProfile,
        transport: HttpTransport,
        *,
        tenant: str = PROD_TENANT,
        page_size: int = MAX_PAGE_SIZE,
    ) -> None:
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
        """A query is read only, so it is idempotent."""
        body = await self._transport.request(
            "POST",
            self.profile.query_path(kind),
            token_ref=self._token_ref,
            body=dict(params),
            headers=self._headers(),
            idempotent=True,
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
        """A dry run changes nothing; a real run is safe to repeat with its key."""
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
        self,
        path: str,
        unwrap: _Unwrap,
        params: dict[str, str],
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


class RemoteSuite:
    """Remote products of one tenant, in the order of the in-process suite."""

    def __init__(self, connectors: Sequence[RemoteConnector]) -> None:
        self._connectors = list(connectors)

    def all(self) -> list[RemoteConnector]:
        return list(self._connectors)

    def get(self, connector_id: str) -> RemoteConnector:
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


def connect_suite(transport: HttpTransport, *, tenant: str = PROD_TENANT) -> RemoteSuite:
    """The thirteen action and context products (``MockSuite`` over HTTP)."""
    order = [cls.connector_id for cls in MOCK_CLASSES]
    profiles = sorted(CONNECTOR_PROFILES, key=lambda p: order.index(p.connector_id))
    return RemoteSuite([RemoteConnector(p, transport, tenant=tenant) for p in profiles])


def connect_sources(transport: HttpTransport, *, tenant: str = PROD_TENANT) -> RemoteSuite:
    """The eight signal sources (``SourceSuite`` over HTTP). Register them in a registry of
    their own: ``defender-office`` is also an action product."""
    order = [cls.connector_id for cls in SOURCE_CLASSES]
    profiles = sorted(SOURCE_PROFILES, key=lambda p: order.index(p.connector_id))
    return RemoteSuite([RemoteConnector(p, transport, tenant=tenant) for p in profiles])
