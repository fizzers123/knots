"""FT-061: the worker resolves connector instances from the ``connectors`` domain.

- version 1 (the golden snapshot) gives every content connector exactly the instance the
  environment gave it before, on every deployment's mock world URL, and the seeded step
  providers;
- a reference the secrets provider cannot resolve (missing, or the vault down) degrades
  that connector only: its calls fail ``secret_unavailable``, every other connector of
  the same loader keeps answering (NFR-12);
- a version's own endpoint gets its own egress-checked transport (CG2); a product the
  version has no instance of, or whose instance is off, is not called.
"""

from collections.abc import Iterator
from contextlib import AbstractAsyncContextManager
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk import (
    Connector,
    ConnectorRegistry,
    DevFileSecretsProvider,
    SecretRedactor,
)
from vibesoar_connector_sdk.broker import BrokerRefusedError
from vibesoar_connector_sdk.broker.refusals import BrokerRefusal
from vibesoar_connector_sdk.secret_stores.remote import SecretsProviderUnavailableError
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.connector_content import ConnectorLoadStatus, ConnectorRole
from vibesoar_contracts.enums import ConnectorState
from vibesoar_db.seed.demo.org import STEP_PROVIDERS
from vibesoar_policy.config.connectors.active import use_connectors
from vibesoar_policy.config.connectors.compiled import CompiledConnectors, Endpoint
from vibesoar_policy.config.connectors.compiler import load_compiled
from vibesoar_worker import connectors
from vibesoar_worker.connectors import instances
from vibesoar_worker.connectors.activation import CONTENT_IDS, ActivationRuntime

from .support import EGRESS, WORLD_URL, Recorder, token_values

ROOT = Path(__file__).resolve().parents[4]
GOLDEN = ROOT / "packages" / "policy" / "tests" / "golden" / "connectors-2026-11.json"
CONTENT = connectors.ConnectorSource.CONTENT_BASELINE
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
    enabled: bool | None = None,
) -> CompiledConnectors:
    old = compiled.instances[cid]
    new = replace(
        old,
        endpoint=old.endpoint if endpoint is None else endpoint,
        secret_refs=old.secret_refs if secret_refs is None else secret_refs,
        enabled=old.enabled if enabled is None else enabled,
    )
    return replace(compiled, instances={**compiled.instances, cid: new})


WITHOUT_A_VERSION_1_INSTANCE = {"taxii-cti", "taxii-cti-publish"}
"""taxii-cti (AN-032) and its writer taxii-cti-publish (AN-034) are optional without a
version 1 instance: demo version 2 adds them."""


def test_the_golden_version_covers_every_content_connector() -> None:
    ids = {p.name for p in (ROOT / "connectors").iterdir() if p.is_dir()}
    assert set(golden().instances) == ids - WITHOUT_A_VERSION_1_INSTANCE
    assert set(CONTENT_IDS) <= ids


@pytest.mark.parametrize("base_url", DEPLOYMENTS)
def test_version_1_is_the_environments_instance_byte_for_byte(base_url: str) -> None:
    version = golden()
    for cid in version.instances:
        expected = instances.env_instance(cid, base_url=base_url)
        built = instances.configured_instance(version, cid, base_url=base_url)
        assert built == expected, cid
        assert built.model_dump_json() == expected.model_dump_json(), cid
        with use_connectors(version):
            assert instances.resolve_instance(cid, base_url=base_url) == expected, cid
    lakehouse = instances.configured_instance(version, "databricks-lakehouse", base_url=base_url)
    assert lakehouse.oauth is not None
    exabeam = instances.configured_instance(version, "exabeam", base_url=base_url)
    assert exabeam.oauth is not None
    assert exabeam.oauth.grant_encoding == "json", "FT-021: Exabeam takes its grant as JSON"


def test_version_1_providers_are_the_seeded_rows() -> None:
    version = golden()
    seeded = {(row.capability, row.step): row.provider for row in STEP_PROVIDERS}
    found = {
        (capability, step): provider
        for capability, steps in version.providers.items()
        for step, provider in steps.items()
    }
    assert found == seeded


def test_without_a_version_the_environment_decides_and_a_bound_one_wins() -> None:
    """The job's snapshot is read before the process's. A TEST tenant of the mock world
    keeps the environment's derivation."""
    assert instances.connectors_in_force() is None
    env = instances.env_instance("fortigate", base_url=WORLD_URL)
    assert instances.resolve_instance("fortigate", base_url=WORLD_URL) == env
    moved = with_instance(golden(), "fortigate", endpoint=Endpoint(url="https://fw.bank.example"))
    instances.install(lambda: moved)
    assert instances.resolve_instance("fortigate", base_url=WORLD_URL).base_url == (
        "https://fw.bank.example"
    )
    with use_connectors(golden()):
        assert instances.resolve_instance("fortigate", base_url=WORLD_URL) == env
    test = instances.resolve_instance("fortigate", base_url=WORLD_URL, tenant="t-0001")
    assert test == instances.env_instance("fortigate", base_url=WORLD_URL, tenant="t-0001")


def test_the_process_source_reads_the_configuration_snapshot() -> None:
    from vibesoar_worker.config.core.state import Availability, LoadedVersion, Snapshot

    loaded = LoadedVersion(
        version_id=uuid4(),
        version=1,
        compiled_sha256=golden().sha256(),
        compiled=golden(),
        commit_sha=None,
        domain=ConfigDomainId.CONNECTORS,
    )
    assert instances.loaded_connectors(Snapshot(Availability.READY)) is None
    assert instances.loaded_connectors(Snapshot(Availability.READY, others=(loaded,))) == golden()


def test_a_product_without_an_instance_or_a_code_connector() -> None:
    version = golden()
    without = replace(
        version, instances={k: v for k, v in version.instances.items() if k != "tenable"}
    )
    with pytest.raises(instances.InstanceNotConfiguredError):
        instances.configured_instance(without, "tenable", base_url=WORLD_URL)
    with pytest.raises(instances.CodeConnectorError):
        instances.configured_instance(version, "cyberark", base_url=WORLD_URL)


class OneVaultPathDown:
    """The development file, except one reference whose vault path does not answer: it
    degrades that connector only (NFR-12)."""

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


def _built(
    secrets: DevFileSecretsProvider | OneVaultPathDown, baseline_dir: Path, world: Recorder
) -> tuple[connectors.ConnectorLoader, dict[str, Connector]]:
    built = connectors.ConnectorLoader(
        secrets,
        source=CONTENT,
        base_url=WORLD_URL,
        baseline_dir=baseline_dir,
        egress=EGRESS,
        transport=world,
    )
    found = {getattr(c, "connector_id", ""): c for c in [*built.suite(), *built.sources()]}
    return built, found


@pytest.mark.parametrize("cause", ["not_found", "vault_down"])
async def test_an_unresolvable_reference_degrades_that_connector_only(
    secrets_file: Path, baseline_dir: Path, world: Recorder, cause: str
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
    with use_connectors(version):
        built, found = _built(secrets, baseline_dir, world)
        endpoint, xdr = found["defender-endpoint"], found["defender-xdr"]
        assert isinstance(endpoint, connectors.VersionedConnector)
        assert isinstance(xdr, connectors.VersionedConnector)
        registry = ConnectorRegistry()
        endpoint_runner = await registry.register(endpoint)
        xdr_runner = await registry.register(xdr)

        with pytest.raises(BrokerRefusedError) as refused:
            await endpoint.health()
        assert refused.value.code is BrokerRefusal.SECRET_UNAVAILABLE
        assert "defender-endpoint/" not in str(refused.value), "no reference in the error"
        down = await endpoint_runner.health()
        assert down.state is ConnectorState.DOWN
        assert "secret_unavailable" in (down.message or "")

        healthy = await xdr_runner.health()
        assert healthy.state is ConnectorState.OK
    loaded = {o.connector_id for o in built.outcomes() if o.status is ConnectorLoadStatus.LOADED}
    assert loaded == {"defender-endpoint", "defender-xdr"}, "loaded: references resolve per call"
    assert world.seen, "the healthy connector reached the product"
    assert not any(v in str(down.message) for v in token_values(secrets_file))


async def test_an_endpoint_of_the_version_gets_its_own_transport_under_the_allowlist(
    secrets_file: Path, baseline_dir: Path, world: Recorder
) -> None:
    moved = with_instance(
        golden(), "defender-endpoint", endpoint=Endpoint(url="https://edr.bank.example")
    )
    with use_connectors(moved):
        built, found = _built(DevFileSecretsProvider(secrets_file), baseline_dir, world)
    endpoint = found["defender-endpoint"]
    assert isinstance(endpoint, connectors.UnavailableConnector)
    assert endpoint.code == "egress_denied", "not on VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST"
    assert isinstance(found["defender-xdr"], connectors.VersionedConnector)
    outcomes = {(o.connector_id, o.role): o for o in built.outcomes()}
    assert outcomes["defender-endpoint", ConnectorRole.CONNECTOR].status is (
        ConnectorLoadStatus.REFUSED
    )
    assert world.seen == []


async def test_a_product_the_version_has_no_instance_of_or_switched_off_is_not_called(
    secrets_file: Path, baseline_dir: Path, world: Recorder
) -> None:
    version = golden()
    without = replace(
        version,
        instances={k: v for k, v in version.instances.items() if k != "defender-endpoint"},
    )
    with use_connectors(without):
        _, found = _built(DevFileSecretsProvider(secrets_file), baseline_dir, world)
    endpoint = found["defender-endpoint"]
    assert isinstance(endpoint, connectors.UnavailableConnector)
    assert endpoint.code == instances.NOT_CONFIGURED

    off = with_instance(version, "defender-xdr", enabled=False)
    with use_connectors(off):
        _, found = _built(DevFileSecretsProvider(secrets_file), baseline_dir, world)
    xdr = found["defender-xdr"]
    assert isinstance(xdr, connectors.VersionedConnector)
    with pytest.raises(BrokerRefusedError) as refused:
        await xdr.health()
    assert refused.value.code is BrokerRefusal.INSTANCE_STOPPED
    assert world.seen == []


def test_the_activation_runtime_notices_a_changed_instance(secrets_file: Path) -> None:
    def no_database() -> AbstractAsyncContextManager[AsyncSession]:
        raise AssertionError("resolving an instance reads no table")

    runtime = ActivationRuntime(
        sessions=no_database,
        secrets=DevFileSecretsProvider(secrets_file),
        base_url=WORLD_URL,
    )
    before = runtime._instance_key("defender-endpoint")
    with use_connectors(golden()):
        assert runtime._instance_key("defender-endpoint") == before, "version 1 changes nothing"
    moved = with_instance(
        golden(), "defender-endpoint", endpoint=Endpoint(url="https://edr.example")
    )
    instances.install(lambda: moved)
    assert runtime._instance_key("defender-endpoint") != before
    without = replace(moved, instances={})
    instances.install(lambda: without)
    assert runtime._instance_key("defender-endpoint") == instances.NOT_CONFIGURED
