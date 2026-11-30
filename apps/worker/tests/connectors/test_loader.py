"""The loader builds the active versions' connectors for ``content`` (the default since the
cut-over, CN-021) and the baseline definitions for ``content-baseline``; the tier-0
products and the portal stay code; a definition or instance it refuses is never called
(CG18)."""

import logging
from contextlib import AbstractAsyncContextManager
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk import ConnectorRegistry, DevFileSecretsProvider
from vibesoar_connector_sdk.broker import DeclarativeConnector, EgressPolicy
from vibesoar_connector_sdk.content import read_directory
from vibesoar_connectors_mock import MOCK_CLASSES
from vibesoar_connectors_mock.remote import RemoteConnector, content_connector, world_transport
from vibesoar_connectors_mock.remote.wire import CONNECTOR_PROFILES
from vibesoar_connectors_mock.sources import SOURCE_CLASSES
from vibesoar_contracts.connector_content import (
    ConnectorLoadRefusal,
    ConnectorLoadStatus,
    ConnectorRole,
)
from vibesoar_contracts.enums import ConnectorState
from vibesoar_worker import connectors

from .support import WORLD_URL, Recorder, loader, token_values

CONTENT = connectors.ConnectorSource.CONTENT_BASELINE
PROFILE = next(p for p in CONNECTOR_PROFILES if p.connector_id == "defender-endpoint")


def _ids(found: list[object]) -> list[str]:
    return [str(getattr(c, "connector_id", "")) for c in found]


def test_content_builds_the_active_versions_connectors(
    secrets_file: Path, baseline_dir: Path
) -> None:
    """Nothing is loaded yet, and ``content`` reports its outcomes in ``connector_loads``,
    not in the loader's."""
    from vibesoar_worker.connectors.activation import ActivationRuntime, ActiveConnector

    def no_database() -> AbstractAsyncContextManager[AsyncSession]:
        raise AssertionError("building the connectors reads no table")

    runtime = ActivationRuntime(
        sessions=no_database, secrets=DevFileSecretsProvider(secrets_file), base_url=WORLD_URL
    )
    built = connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=connectors.ConnectorSource.CONTENT,
        base_url=WORLD_URL,
        baseline_dir=baseline_dir,
        runtime=runtime,
    )
    suite, sources = built.suite(), built.sources()
    assert _ids(list(suite)) == [cls.connector_id for cls in MOCK_CLASSES]
    assert _ids(list(sources)) == [cls.connector_id for cls in SOURCE_CLASSES]
    for connector in [*suite, *sources]:
        code = getattr(connector, "connector_id", "") in {"cyberark", "entra-pim", "portal"}
        assert isinstance(connector, RemoteConnector if code else ActiveConnector)
    assert built.outcomes() == []
    assert built.version_of("defender-endpoint") is None
    assert built.version_of("cyberark") is None


def test_the_default_source_is_notebooks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Notebooks since NB-060; content is the rollback, and the code client is gone."""
    monkeypatch.delenv("VIBESOAR_CONNECTOR_SOURCE", raising=False)
    assert connectors.LoaderSettings(_env_file=None).connector_source is (
        connectors.ConnectorSource.NOTEBOOKS
    )
    monkeypatch.setenv("VIBESOAR_CONNECTOR_SOURCE", "content-baseline")
    assert connectors.LoaderSettings(_env_file=None).connector_source is CONTENT
    monkeypatch.setenv("VIBESOAR_CONNECTOR_SOURCE", "code")
    with pytest.raises(ValueError, match="connector_source"):
        connectors.LoaderSettings(_env_file=None)


def test_content_baseline_builds_declarative_connectors_and_keeps_tier0_code(
    secrets_file: Path, baseline_dir: Path
) -> None:
    """A product without a folder here (CN-013 ships them) is refused, never code."""
    built = loader(secrets_file, baseline_dir, None)
    suite = {c.connector_id: c for c in built.suite() if hasattr(c, "connector_id")}
    assert list(suite) == [cls.connector_id for cls in MOCK_CLASSES]
    endpoint = suite["defender-endpoint"]
    assert isinstance(endpoint, connectors.VersionedConnector)
    assert endpoint.role is ConnectorRole.CONNECTOR
    for code in ("cyberark", "entra-pim"):
        assert isinstance(suite[code], RemoteConnector), code
    for cid in ("fortigate", "tenable", "defender-office"):
        assert isinstance(suite[cid], connectors.UnavailableConnector), cid
        assert not isinstance(suite[cid], RemoteConnector)

    sources = {c.connector_id: c for c in built.sources() if hasattr(c, "connector_id")}
    assert list(sources) == [cls.connector_id for cls in SOURCE_CLASSES]
    xdr = sources["defender-xdr"]
    assert isinstance(xdr, DeclarativeConnector)
    assert xdr.role is ConnectorRole.SOURCE
    assert isinstance(sources["portal"], RemoteConnector)


def test_outcomes_name_versions_and_refusals(secrets_file: Path, baseline_dir: Path) -> None:
    """A source has no actions to record, so it has no version to name."""
    built = loader(secrets_file, baseline_dir, None)
    built.suite()
    built.sources()
    outcomes = {(o.connector_id, o.role): o for o in built.outcomes()}
    endpoint = outcomes["defender-endpoint", ConnectorRole.CONNECTOR]
    assert endpoint.status is ConnectorLoadStatus.LOADED
    assert endpoint.version is not None
    assert endpoint.version.version == connectors.BASELINE_VERSION == 1
    folder = read_directory(baseline_dir / "defender-endpoint")
    assert endpoint.version.content_sha256 == folder.content_sha256
    assert endpoint.version.compiled_sha256 == folder.compile().sha256
    assert built.version_of("defender-endpoint") == endpoint.version
    assert outcomes["defender-xdr", ConnectorRole.SOURCE].status is ConnectorLoadStatus.LOADED
    assert built.version_of("defender-xdr") is None

    missing = outcomes["fortigate", ConnectorRole.CONNECTOR]
    assert missing.status is ConnectorLoadStatus.REFUSED
    assert missing.refusal is ConnectorLoadRefusal.UNREADABLE
    assert missing.version is None
    assert built.version_of("fortigate") is None
    assert not any(o.connector_id in {"cyberark", "entra-pim", "portal"} for o in outcomes.values())


def test_the_baseline_proves_its_non_get_reads_and_native_dry_runs(baseline_dir: Path) -> None:
    loaded = connectors.load_baseline_definition(baseline_dir, "defender-endpoint")
    assert loaded.proven == {"query", "action"}
    xdr = connectors.load_baseline_definition(baseline_dir, "defender-xdr")
    assert xdr.proven == frozenset()


@pytest.mark.parametrize(
    ("change", "code", "refusal"),
    [
        (
            ("{ request: action }", "{ request: action, riskClass: low }"),
            "risk_below_floor",
            ConnectorLoadRefusal.KINDS_FAILED,
        ),
        (
            ("path: /health", "path: /../health"),
            "path_traversal",
            ConnectorLoadRefusal.GUARDRAILS_FAILED,
        ),
        (
            ("schemaVersion: 1", "schemaVersion: 1\nunknownKey: x"),
            "unknown_key",
            ConnectorLoadRefusal.UNREADABLE,
        ),
        (("id: defender-endpoint", "id: defender-xdr"), None, ConnectorLoadRefusal.UNREADABLE),
    ],
)
async def test_a_refused_definition_is_never_called(
    secrets_file: Path,
    baseline_dir: Path,
    world: Recorder,
    change: tuple[str, str],
    code: str | None,
    refusal: ConnectorLoadRefusal,
) -> None:
    path = baseline_dir / "defender-endpoint" / "connector.yaml"
    text = path.read_text()
    assert change[0] in text
    path.write_text(text.replace(change[0], change[1], 1))
    built = loader(secrets_file, baseline_dir, world)
    endpoint = {c.connector_id: c for c in built.suite() if hasattr(c, "connector_id")}[
        "defender-endpoint"
    ]
    assert isinstance(endpoint, connectors.UnavailableConnector)
    (outcome,) = [o for o in built.outcomes() if o.connector_id == "defender-endpoint"]
    assert outcome.refusal is refusal
    if code is not None:
        assert outcome.code == code

    registry = ConnectorRegistry()
    runner = await registry.register(endpoint)
    assert runner.description.actions == []
    assert runner.description.query_kinds == []
    health = await runner.health()
    assert health.state is ConnectorState.DOWN
    assert "connector_unavailable" in (health.message or "")
    assert world.seen == [], "a refused definition never reaches the product"


def test_a_symbolic_link_in_the_folder_is_refused(secrets_file: Path, baseline_dir: Path) -> None:
    (baseline_dir / "defender-endpoint" / "fixtures").mkdir()
    (baseline_dir / "defender-endpoint" / "fixtures" / "x.json").symlink_to(secrets_file)
    with pytest.raises(connectors.DefinitionLoadError) as raised:
        connectors.load_baseline_definition(baseline_dir, "defender-endpoint")
    assert raised.value.refusal is ConnectorLoadRefusal.UNREADABLE
    assert str(secrets_file) not in str(raised.value)


def test_a_code_connector_has_no_definition(baseline_dir: Path) -> None:
    (baseline_dir / "cyberark").mkdir()
    with pytest.raises(connectors.DefinitionLoadError) as raised:
        connectors.load_baseline_definition(baseline_dir, "cyberark")
    assert raised.value.code == "code_connector_only"


def test_production_without_an_egress_allowlist_calls_no_content_connector(
    secrets_file: Path, baseline_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unset environment is production."""
    monkeypatch.delenv("VIBESOAR_ENVIRONMENT", raising=False)
    monkeypatch.delenv("VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST", raising=False)
    built = loader(secrets_file, baseline_dir, None, egress=None)
    suite = {c.connector_id: c for c in built.suite() if hasattr(c, "connector_id")}
    assert isinstance(suite["defender-endpoint"], connectors.UnavailableConnector)
    assert suite["defender-endpoint"].code == "egress_denied"
    assert isinstance(suite["cyberark"], RemoteConnector)
    (outcome,) = [o for o in built.outcomes() if o.connector_id == "defender-endpoint"]
    assert outcome.status is ConnectorLoadStatus.REFUSED
    assert outcome.refusal is None, "the definition is fine; the deployment is not"


def test_an_instance_outside_the_allowlist_is_refused(
    secrets_file: Path, baseline_dir: Path
) -> None:
    built = loader(secrets_file, baseline_dir, None, egress=EgressPolicy(["products.bank.example"]))
    endpoint = {c.connector_id: c for c in built.suite() if hasattr(c, "connector_id")}[
        "defender-endpoint"
    ]
    assert isinstance(endpoint, connectors.UnavailableConnector)
    assert endpoint.code == "egress_denied"


def test_the_demo_allowlist_outside_production(
    secrets_file: Path, baseline_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "local")
    monkeypatch.delenv("VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST", raising=False)
    built = loader(secrets_file, baseline_dir, None, egress=None)
    endpoint = {c.connector_id: c for c in built.suite() if hasattr(c, "connector_id")}[
        "defender-endpoint"
    ]
    assert isinstance(endpoint, connectors.VersionedConnector)


def test_logs_carry_ids_and_codes_only(
    secrets_file: Path,
    baseline_dir: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    built = loader(secrets_file, baseline_dir, None)
    suite = built.suite()
    captured = capsys.readouterr()
    text = caplog.text + captured.out + captured.err + repr(built) + repr(built.outcomes())
    text += "".join(repr(c) for c in suite)
    for value in token_values(secrets_file):
        assert value not in text
    assert WORLD_URL not in text
    assert str(baseline_dir) not in text


def test_the_resolver_derives_todays_instance() -> None:
    instance = connectors.resolve_instance("defender-endpoint", base_url=WORLD_URL)
    assert instance.base_url == WORLD_URL
    assert instance.attributes == {"tenant": "prod"}
    assert instance.secret_refs == {"api-token": "defender-endpoint/api-token"}
    assert "api-token" not in repr(instance)
    for code in ("cyberark", "entra-pim", "portal"):
        with pytest.raises(connectors.CodeConnectorError):
            connectors.resolve_instance(code, base_url=WORLD_URL)


def test_the_lakehouse_instance_has_the_hunters_oauth_client() -> None:
    instance = connectors.resolve_instance("databricks-lakehouse", base_url=WORLD_URL)
    assert instance.oauth is not None
    assert instance.oauth.client_id == "sp-knots-hunter"
    assert instance.oauth.token_url == f"{WORLD_URL}/databricks/oidc/v1/token"
    assert instance.oauth.scope == "all-apis"
    test = connectors.resolve_instance("databricks-lakehouse", base_url=WORLD_URL, tenant="t-0001")
    assert test.oauth is not None
    assert test.oauth.token_url == f"{WORLD_URL}/databricks/oidc/tenants/t-0001/v1/token"
    assert connectors.resolve_instance("defender-endpoint", base_url=WORLD_URL).oauth is None


@pytest.mark.parametrize("tenant", ["", "../prod", "PROD", "prod\nx", "a" * 200])
def test_an_invalid_tenant_is_refused_as_the_mock_worlds_client_refuses_it(tenant: str) -> None:
    with pytest.raises(ValueError, match="invalid tenant id"):
        connectors.resolve_instance("defender-endpoint", base_url=WORLD_URL, tenant=tenant)
    with pytest.raises(ValueError, match="invalid tenant id"):
        content_connector(
            PROFILE, world_transport(WORLD_URL, DevFileSecretsProvider()), tenant=tenant
        )


async def test_a_loader_with_an_invalid_tenant_calls_no_content_connector(
    secrets_file: Path, baseline_dir: Path, world: Recorder
) -> None:
    """The code clients (tier 0) refuse the tenant as today."""
    built = connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=CONTENT,
        base_url=WORLD_URL,
        baseline_dir=baseline_dir,
        egress=EgressPolicy(["mock-world"]),
        transport=world,
        tenant="../prod",
    )
    with pytest.raises(ValueError, match="invalid tenant id"):
        built.suite()
    endpoint = built._content("defender-endpoint", ConnectorRole.CONNECTOR)
    assert isinstance(endpoint, connectors.UnavailableConnector)
    assert endpoint.code == "instance_invalid"
    runner = await ConnectorRegistry().register(endpoint)
    assert (await runner.health()).state is ConnectorState.DOWN
    assert world.seen == []
