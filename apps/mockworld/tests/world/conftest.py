"""The mock world under test, and the parametrized suite (in-process and HTTP).

``serve`` builds the app around a ``MockSuite`` and a ``SourceSuite`` the test holds, and
returns remote clients that reach it through ``httpx.ASGITransport``: real HTTP requests
(routing, auth, validation, the vendor envelopes, the SDK transport) without a socket.

The fixtures ``suite``, ``replayed`` and ``registry`` have the names and meaning of the
fixtures in ``packages/connectors-mock/tests/conftest.py``, parametrized over
``inprocess`` and ``http``. In the ``http`` variant each member is a ``Hybrid``: the
``Connector`` protocol goes over HTTP to the mock world, while the test's own inspection
and set-up helpers (``snapshot``, ``inject_failure``, ``isolated``, ...) reach the very
mock instance the world serves. So the existing connector tests run unchanged against the
HTTP clients (``test_connector_suite.py``).

The server is tested through the client half deleted at the cut-over (CN-021), kept in
``reference_client.py``: it sends what it is given, so the world's own refusals (400, 404)
are reached. KNOTS calls the products through their definitions
(``vibesoar_connectors_mock.remote``).
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import cast

import httpx
import pytest

from vibesoar_connector_sdk import (
    ActionParams,
    CircuitBreaker,
    ConnectorDescription,
    ConnectorEvent,
    ConnectorRegistry,
    DevFileSecretsProvider,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
)
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connectors_mock import (
    MockConnector,
    MockSuite,
    ScenarioEngine,
    ServiceNowCmdbMock,
    build_suite,
)
from vibesoar_connectors_mock.devsecrets import ensure_dev_secrets
from vibesoar_connectors_mock.remote import WorldAdmin
from vibesoar_connectors_mock.remote.wire import PROD_TENANT
from vibesoar_connectors_mock.scenario import SEC_INC_48213
from vibesoar_connectors_mock.sources import SourceSuite, build_sources
from vibesoar_contracts.base import JsonValue
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds

from .reference_client import (
    RemoteConnector,
    RemoteSuite,
    connect_sources,
    connect_suite,
    world_transport,
)

BASE_URL = "http://mock-world"
NO_RETRIES = HttpPolicy(max_retries=0, timeout_seconds=30)
"""The parametrized suite checks connector semantics: a retry would hide an injected failure.
The long timeout keeps a loaded CI machine from failing a page; the runner's own timeout
still applies where a test sets one."""
SMALL_PAGES_THAT_EXERCISE_PAGING = 7


class WorldProviders(DevFileSecretsProvider):
    """The connectors' provider (connector tokens, scenario token) that also carries the
    admin token's own provider, as the mock world is deployed: two files (LR-6)."""

    def __init__(self, path: Path, admin_path: Path) -> None:
        super().__init__(path)
        self.admin = DevFileSecretsProvider(admin_path)


@pytest.fixture
def secrets_file(tmp_path: Path) -> Path:
    """The connectors' file: the connector tokens and the scenario token, no admin token."""
    path = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(path)
    ensure_world_secrets(path, tmp_path / "mock-world-admin.json")
    return path


@pytest.fixture
def admin_file(secrets_file: Path) -> Path:
    return secrets_file.with_name("mock-world-admin.json")


@pytest.fixture
def provider(secrets_file: Path, admin_file: Path) -> WorldProviders:
    return WorldProviders(secrets_file, admin_file)


def tokens(path: Path) -> dict[str, str]:
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return {str(k): str(v) for k, v in loaded.items()}


@dataclass
class Served:
    """A running (in-memory) mock world and the clients that reach it."""

    worlds: Worlds
    asgi: httpx.ASGITransport
    transport: HttpTransport
    suite: RemoteSuite
    sources: RemoteSuite
    admin: WorldAdmin

    def http(self) -> httpx.AsyncClient:
        """A raw client, for tests of auth, limits and status codes."""
        return httpx.AsyncClient(transport=self.asgi, base_url=BASE_URL)


def serve(
    provider: DevFileSecretsProvider,
    *,
    suite: MockSuite | None = None,
    sources: SourceSuite | None = None,
    settings: MockWorldSettings | None = None,
    policy: HttpPolicy = NO_RETRIES,
    page_size: int | None = None,
) -> Served:
    world = World(
        PROD_TENANT,
        suite if suite is not None else build_suite(),
        sources if sources is not None else build_sources(generate=False),
        "inventory",
        "off",
    )
    worlds = Worlds(world)
    admin_provider = (
        provider.admin
        if isinstance(provider, WorldProviders)
        else DevFileSecretsProvider(Path("/nonexistent/mock-world-admin.json"))
    )
    app = create_app(
        settings or MockWorldSettings(),
        secrets_provider=provider,
        admin_secrets=admin_provider,
        worlds=worlds,
    )
    asgi = httpx.ASGITransport(app=app)
    transport = world_transport(BASE_URL, provider, policy=policy, transport=asgi)
    remote = connect_suite(transport)
    remote_sources = connect_sources(transport)
    if page_size is not None:
        remote = RemoteSuite(
            [RemoteConnector(c.profile, transport, page_size=page_size) for c in remote.all()]
        )
        remote_sources = RemoteSuite(
            [
                RemoteConnector(c.profile, transport, page_size=page_size)
                for c in remote_sources.all()
            ]
        )
    admin = WorldAdmin(
        BASE_URL, admin_provider, connector_secrets=provider, policy=policy, transport=asgi
    )
    return Served(worlds, asgi, transport, remote, remote_sources, admin)


class Hybrid:
    """The ``Connector`` protocol over HTTP; everything else on the served mock instance."""

    def __init__(self, local: MockConnector, remote: RemoteConnector) -> None:
        self._local = local
        self._remote = remote

    @property
    def connector_id(self) -> str:
        return self._remote.connector_id

    async def describe(self) -> ConnectorDescription:
        return await self._remote.describe()

    async def health(self) -> HealthReport:
        return await self._remote.health()

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        return await self._remote.fetch_events(since)

    async def fetch_inventory(self) -> list[InventoryItem]:
        return await self._remote.fetch_inventory()

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        return await self._remote.query(kind, params)

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        return await self._remote.execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )

    def __getattr__(self, name: str) -> object:
        return getattr(self._local, name)


class HybridSuite:
    def __init__(self, local: MockSuite, remote: RemoteSuite) -> None:
        self._local = local
        self._members = {
            mock.connector_id: Hybrid(mock, remote.get(mock.connector_id)) for mock in local.all()
        }
        self._names = {
            name: getattr(local, name).connector_id for name in local.__dataclass_fields__
        }

    def all(self) -> list[Hybrid]:
        return [self._members[mock.connector_id] for mock in self._local.all()]

    def get(self, connector_id: str) -> Hybrid:
        return self._members[connector_id]

    def ids(self) -> list[str]:
        return self._local.ids()

    async def register(self, registry: ConnectorRegistry) -> None:
        for member in self.all():
            await registry.register(member)

    def __getattr__(self, name: str) -> Hybrid:
        try:
            return self._members[self._names[name]]
        except KeyError:
            raise AttributeError(name) from None


def over_http(local: MockSuite, provider: DevFileSecretsProvider) -> MockSuite:
    """``local`` served by a mock world and reached over HTTP, typed as the suite it wraps."""
    served = serve(provider, suite=local, page_size=SMALL_PAGES_THAT_EXERCISE_PAGING)
    return cast(MockSuite, HybridSuite(local, served.suite))


@pytest.fixture(params=["inprocess", "http"])
def mode(request: pytest.FixtureRequest) -> str:
    value = request.param
    assert isinstance(value, str)
    return value


@pytest.fixture
def suite(mode: str, provider: DevFileSecretsProvider) -> MockSuite:
    """The baseline: inventory only, no incident yet."""
    local = build_suite()
    return local if mode == "inprocess" else over_http(local, provider)


@pytest.fixture
async def replayed(mode: str, provider: DevFileSecretsProvider) -> MockSuite:
    """A suite into which SEC-INC-48213 has been replayed."""
    local = build_suite()
    await ScenarioEngine(local).replay(SEC_INC_48213)
    return local if mode == "inprocess" else over_http(local, provider)


@pytest.fixture
async def registry(mode: str, replayed: MockSuite) -> ConnectorRegistry:
    """A call timeout of 0.5 s like the in-process suite; over HTTP a healthy call can take
    longer on a busy machine (the full make check), so 2 s. The hanging-call tests still
    time out."""
    timeout = 0.5 if mode == "inprocess" else 2.0
    registry = ConnectorRegistry(
        breaker_factory=lambda: CircuitBreaker(failure_threshold=3), call_timeout_seconds=timeout
    )
    await replayed.register(registry)
    return registry


@pytest.fixture
def cmdb(mode: str, provider: DevFileSecretsProvider) -> ServiceNowCmdbMock:
    """The CMDB mock of ``test_servicenow_cmdb.py``, in-process or over HTTP."""
    local = ServiceNowCmdbMock()
    if mode == "inprocess":
        return local
    served = serve(provider, suite=replace(build_suite(), servicenow_cmdb=local), page_size=50)
    return cast(ServiceNowCmdbMock, Hybrid(local, served.suite.get(local.connector_id)))
