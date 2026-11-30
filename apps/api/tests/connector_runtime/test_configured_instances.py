"""FT-062: the API's connector runtime follows the ``connectors`` domain (no database).

- version 1 (the golden snapshot) gives every content connector exactly the instance the
  environment gave the API before, on every deployment's mock world URL;
- the request's version is read first, then the process's (the app's configuration
  runtime, installed by ``connector_runtime.setup``), then the environment; the activation
  loop reads the process's only;
- a promoted version 2 with a new base URL reaches the API's broker: the ``content-baseline``
  loader builds the product's broker again, the ``content`` runtime's connector calls the
  new endpoint in a request bound to it; a refused endpoint (egress) or a missing instance
  is not called;
- a reference the secrets provider cannot resolve degrades that connector only (NFR-12).

The polled reload against a database is ``test_activation.py``'s
``test_a_promoted_connectors_version_moves_the_loaded_broker``.
"""

import json
from collections.abc import AsyncIterator, Iterator
from contextlib import AbstractAsyncContextManager
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api import connector_runtime
from vibesoar_api.config_runtime import STATE_KEY, ConfigRuntime
from vibesoar_api.config_runtime.core.state import Availability, LoadedVersion, Snapshot
from vibesoar_api.connector_runtime import instances
from vibesoar_api.connector_runtime.activation import (
    CONTENT_IDS,
    ActivationSettings,
    ApiActivationRuntime,
    Loaded,
)
from vibesoar_api.connector_runtime.loader import (
    DEFAULT_BASELINE_DIR,
    ConnectorNotLoadedError,
    DefinitionVersion,
    load_baseline_definition,
)
from vibesoar_connector_sdk import (
    Connector,
    ConnectorRegistry,
    DevFileSecretsProvider,
    SecretRedactor,
    SecretsProvider,
)
from vibesoar_connector_sdk.broker import BrokerRefusedError, DeclarativeConnector, EgressPolicy
from vibesoar_connector_sdk.broker.refusals import BrokerRefusal
from vibesoar_connector_sdk.secret_stores.remote import SecretsProviderUnavailableError
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.enums import ConnectorState
from vibesoar_policy.config.connectors.active import use_connectors
from vibesoar_policy.config.connectors.compiled import CompiledConnectors, Endpoint
from vibesoar_policy.config.connectors.compiler import load_compiled

ROOT = Path(__file__).resolve().parents[4]
GOLDEN = ROOT / "packages" / "policy" / "tests" / "golden" / "connectors-2026-11.json"
WORLD_URL = "http://mock-world"
NEW_URL = "https://edr.bank.example"
EGRESS = EgressPolicy(["mock-world", "edr.bank.example"])
CONTENT = connector_runtime.ConnectorSource.CONTENT_BASELINE
DEPLOYMENTS = (WORLD_URL, "http://mock-world:8010", "http://127.0.0.1:8010")
"""The test world, compose and a local run: version 1 is the same instance on each."""


@pytest.fixture(autouse=True)
def no_process_source() -> Iterator[None]:
    instances.install(None)
    yield
    instances.install(None)


def golden() -> CompiledConnectors:
    return load_compiled(GOLDEN.read_text(encoding="utf-8"))


def with_instance(
    compiled: CompiledConnectors,
    cid: str,
    *,
    endpoint: Endpoint | None = None,
    secret_refs: dict[str, str] | None = None,
) -> CompiledConnectors:
    old = compiled.instances[cid]
    new = replace(
        old,
        endpoint=old.endpoint if endpoint is None else endpoint,
        secret_refs=old.secret_refs if secret_refs is None else secret_refs,
    )
    return replace(compiled, instances={**compiled.instances, cid: new})


def moved() -> CompiledConnectors:
    """Version 2: Defender for Endpoint on the bank's own endpoint."""
    return with_instance(golden(), "defender-endpoint", endpoint=Endpoint(url=NEW_URL))


class Product(httpx.AsyncBaseTransport):
    """Every product's health answer; records the host each request reached."""

    def __init__(self) -> None:
        self.hosts: list[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.hosts.append(request.url.host)
        if request.url.path.endswith("/health"):
            return httpx.Response(200, json={"state": "ok", "message": "fine"})
        return httpx.Response(503)


@pytest.mark.parametrize("base_url", DEPLOYMENTS)
def test_version_1_is_the_apis_environment_instance_byte_for_byte(base_url: str) -> None:
    version = golden()
    added_by_demo_version_2 = {"taxii-cti", "taxii-cti-publish"}
    assert set(CONTENT_IDS) - added_by_demo_version_2 <= set(version.instances)
    for cid in version.instances:
        expected = instances.env_instance(cid, base_url=base_url)
        built = instances.configured_instance(version, cid, base_url=base_url)
        assert built.model_dump_json() == expected.model_dump_json(), cid
        with use_connectors(version):
            assert instances.resolve_instance(cid, base_url=base_url) == expected, cid
    exabeam = instances.env_instance("exabeam", base_url=base_url)
    assert exabeam.oauth is not None
    assert exabeam.oauth.grant_encoding == "json", "FT-021: the API's twin knows it too"


def test_the_request_first_then_the_process_then_the_environment() -> None:
    """The request's snapshot is read before the process's; the activation loop reads the
    process's version, never a request's. A TEST tenant of the mock world keeps the
    environment's derivation."""
    env = instances.env_instance("defender-endpoint", base_url=WORLD_URL)
    assert instances.connectors_in_force() is None
    assert instances.resolve_instance("defender-endpoint", base_url=WORLD_URL) == env
    version = moved()
    instances.install(lambda: version)
    assert instances.resolve_instance("defender-endpoint", base_url=WORLD_URL).base_url == NEW_URL
    with use_connectors(golden()):
        assert instances.resolve_instance("defender-endpoint", base_url=WORLD_URL) == env
        loop = instances.process_instance("defender-endpoint", base_url=WORLD_URL)
        assert loop.base_url == NEW_URL
    test = instances.resolve_instance("defender-endpoint", base_url=WORLD_URL, tenant="t-0001")
    assert test == instances.env_instance("defender-endpoint", base_url=WORLD_URL, tenant="t-0001")


def _loaded(compiled: CompiledConnectors) -> LoadedVersion:
    return LoadedVersion(
        version_id=uuid4(),
        version=2,
        compiled_sha256=compiled.sha256(),
        compiled=compiled,
        commit_sha=None,
        domain=ConfigDomainId.CONNECTORS,
    )


def test_the_process_version_is_the_apps_configuration_snapshot() -> None:
    version = moved()
    assert instances.loaded_connectors(Snapshot(Availability.READY)) is None
    rbac_snapshot = Snapshot(Availability.READY, others=(_loaded(version),))
    assert instances.loaded_connectors(rbac_snapshot) == version
    own = Snapshot(Availability.READY, loaded=_loaded(version))
    assert instances.loaded_connectors(own) == version, "a connectors loader's own snapshot"

    class Loaded2(ConfigRuntime):
        def snapshot(self) -> Snapshot:
            return rbac_snapshot

    app = FastAPI()
    setattr(app.state, STATE_KEY, Loaded2(app, lambda _: None))
    connector_runtime.setup(app)
    assert instances.process_connectors() == version
    assert instances.resolve_instance("defender-endpoint", base_url=WORLD_URL).base_url == NEW_URL
    without_configuration_runtime = FastAPI()
    connector_runtime.setup(without_configuration_runtime)
    assert instances.process_connectors() is None


def test_a_product_without_an_instance_or_a_code_connector() -> None:
    version = golden()
    without = replace(
        version, instances={k: v for k, v in version.instances.items() if k != "tenable"}
    )
    with pytest.raises(instances.InstanceNotConfiguredError):
        instances.configured_instance(without, "tenable", base_url=WORLD_URL)
    with pytest.raises(instances.CodeConnectorError):
        instances.configured_instance(version, "cyberark", base_url=WORLD_URL)


def _baseline_loader(
    secrets: SecretsProvider, product: Product
) -> connector_runtime.ConnectorLoader:
    return connector_runtime.ConnectorLoader(
        secrets,
        source=CONTENT,
        base_url=WORLD_URL,
        baseline_dir=DEFAULT_BASELINE_DIR,
        egress=EGRESS,
        transport=product,
    )


def _by_id(found: list[Connector]) -> dict[str, Connector]:
    return {str(getattr(c, "connector_id", "")): c for c in found}


async def test_content_baseline_builds_the_broker_again_on_a_new_base_url(
    secrets_file: Path,
) -> None:
    product = Product()
    built = _baseline_loader(DevFileSecretsProvider(secrets_file), product)
    before = _by_id(built.suite())["defender-endpoint"]
    assert isinstance(before, DeclarativeConnector)
    assert _by_id(built.suite())["defender-endpoint"] is before, "the same instance: kept"
    await before.health()
    assert product.hosts == ["mock-world"]

    loaded_version_2 = moved()
    instances.install(lambda: loaded_version_2)
    after = _by_id(built.suite())["defender-endpoint"]
    assert isinstance(after, DeclarativeConnector)
    assert after is not before, "a new instance: built again"
    assert (await after.health()).state is ConnectorState.OK
    assert product.hosts[-1] == "edr.bank.example"
    office = _by_id(built.suite())["defender-office"]
    await office.health()
    assert product.hosts[-1] == "mock-world", "every other product stays where it was"


async def test_content_baseline_refuses_an_endpoint_outside_the_allowlist(
    secrets_file: Path,
) -> None:
    product = Product()
    built = _baseline_loader(DevFileSecretsProvider(secrets_file), product)
    outside = with_instance(
        golden(), "defender-endpoint", endpoint=Endpoint(url="https://other.bank.example")
    )
    without = replace(
        golden(),
        instances={k: v for k, v in golden().instances.items() if k != "defender-office"},
    )
    with use_connectors(outside):
        endpoint = _by_id(built.suite())["defender-endpoint"]
    assert isinstance(endpoint, connector_runtime.UnavailableConnector)
    assert endpoint.code == "egress_denied"
    with use_connectors(without):
        office = _by_id(built.suite())["defender-office"]
    assert isinstance(office, connector_runtime.UnavailableConnector)
    assert office.code == connector_runtime.NOT_CONFIGURED
    assert product.hosts == []


def _no_database() -> AbstractAsyncContextManager[AsyncSession]:
    raise ConnectionError("no database in this test")


@pytest.fixture
async def runtime(secrets_file: Path) -> AsyncIterator[tuple[ApiActivationRuntime, Product]]:
    """A content runtime whose two products are loaded on version 1's instance (as a poll
    would load them), without a database."""
    product = Product()
    built = ApiActivationRuntime(
        sessions=_no_database,
        secrets=DevFileSecretsProvider(secrets_file),
        base_url=WORLD_URL,
        egress=EGRESS,
        transport=product,
        settings=ActivationSettings(poll_seconds=5.0, first_load_seconds=1.0),
        connector_ids=("defender-endpoint", "defender-office"),
        instance="api:test:62",
    )
    for cid in ("defender-endpoint", "defender-office"):
        definition = load_baseline_definition(DEFAULT_BASELINE_DIR, cid)
        instance = instances.env_instance(cid, base_url=WORLD_URL)
        connector = built._connector(definition.compiled, instance)
        assert isinstance(connector, DeclarativeConnector)
        built.slot(cid).loaded = Loaded(
            uuid4(),
            DefinitionVersion(cid, 1, definition.version.compiled_sha256, "c" * 64),
            connector,
            compiled=definition.compiled,
            instance_key=instances.instance_key(instance),
        )
    try:
        yield built, product
    finally:
        await built.aclose()


async def test_a_request_bound_to_version_2_reaches_the_new_endpoint(
    runtime: tuple[ApiActivationRuntime, Product],
) -> None:
    built, product = runtime
    endpoint = built.connector("defender-endpoint")
    await endpoint.health()
    version_1 = golden()
    with use_connectors(version_1):
        await endpoint.health()
    assert product.hosts == ["mock-world", "mock-world"]
    with use_connectors(moved()):
        assert (await endpoint.health()).state is ConnectorState.OK
        assert product.hosts[-1] == "edr.bank.example"
        await built.connector("defender-office").health()
        assert product.hosts[-1] == "mock-world"
    outside = with_instance(
        golden(), "defender-endpoint", endpoint=Endpoint(url="https://other.bank.example")
    )
    calls = len(product.hosts)
    with use_connectors(outside), pytest.raises(ConnectorNotLoadedError, match="egress_denied"):
        await endpoint.health()
    assert len(product.hosts) == calls, "a refused endpoint is not called"


class OneVaultPathDown:
    """The development file, except one reference whose vault path does not answer."""

    def __init__(self, inner: DevFileSecretsProvider, down: str) -> None:
        self._inner = inner
        self._down = down

    @property
    def redactor(self) -> SecretRedactor:
        return self._inner.redactor

    async def get(self, reference: str) -> SecretStr:
        if reference == self._down:
            msg = "vault: unavailable"
            raise SecretsProviderUnavailableError(msg)
        return await self._inner.get(reference)


def _token_values(secrets_file: Path) -> list[str]:
    data: dict[str, str] = json.loads(secrets_file.read_text())
    return list(data.values())


@pytest.mark.parametrize("cause", ["not_found", "vault_down"])
async def test_an_unresolvable_reference_degrades_that_connector_only(
    secrets_file: Path, cause: str
) -> None:
    dev = DevFileSecretsProvider(secrets_file)
    if cause == "not_found":
        version = with_instance(
            golden(), "defender-endpoint", secret_refs={"api-token": "defender-endpoint/rotated"}
        )
        secrets: DevFileSecretsProvider | OneVaultPathDown = dev
    else:
        version = golden()
        secrets = OneVaultPathDown(dev, "defender-endpoint/api-token")
    product = Product()
    built = _baseline_loader(secrets, product)
    with use_connectors(version):
        found = _by_id(built.suite())
        endpoint, office = found["defender-endpoint"], found["defender-office"]
        assert isinstance(endpoint, DeclarativeConnector), "loaded: references resolve per call"
        assert isinstance(office, DeclarativeConnector)
        registry = ConnectorRegistry()
        endpoint_runner = await registry.register(endpoint)
        office_runner = await registry.register(office)

        with pytest.raises(BrokerRefusedError) as refused:
            await endpoint.health()
        assert refused.value.code is BrokerRefusal.SECRET_UNAVAILABLE
        assert "defender-endpoint/" not in str(refused.value), "no reference in the error"
        down = await endpoint_runner.health()
        assert down.state is ConnectorState.DOWN
        assert "secret_unavailable" in (down.message or "")

        healthy = await office_runner.health()
        assert healthy.state is ConnectorState.OK
    assert product.hosts == ["mock-world"], "only the healthy product was asked"
    assert not any(v in str(down.message) for v in _token_values(secrets_file))


async def test_the_content_runtime_degrades_that_connector_only_too(
    runtime: tuple[ApiActivationRuntime, Product],
) -> None:
    built, product = runtime
    rotated = with_instance(
        golden(), "defender-endpoint", secret_refs={"api-token": "defender-endpoint/rotated"}
    )
    with use_connectors(rotated):
        with pytest.raises(BrokerRefusedError) as refused:
            await built.connector("defender-endpoint").health()
        healthy = await built.connector("defender-office").health()
    assert refused.value.code is BrokerRefusal.SECRET_UNAVAILABLE
    assert healthy.state is ConnectorState.OK
    assert product.hosts == ["mock-world"], "only the healthy product was asked"
