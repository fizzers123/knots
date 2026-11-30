"""Where each content connector runs in the API: the ``connectors`` domain's instances
(FT-062, the API's twin of ``vibesoar_worker.connectors.instances``, FT-061, ADR 0018 K9).

ADR 0017's ``connectors`` domain (CF-053, ``config/connectors/instances.yaml``) holds the
connector instances as versioned configuration. :func:`resolve_instance` builds the
``ConnectorInstance`` of one product from **the version in force**:

1. the version the request is bound to (``active_connectors()``: the configuration
   runtime's per-request snapshot, ``vibesoar_api.config_runtime``), else
2. the version this process has loaded (:func:`install`: ``connector_runtime.setup``
   passes the app's configuration runtime, for the activation loop that runs outside any
   request), else
3. no version is loaded (before the domain's first activation, or a test without a
   loader): the instance derived from the environment, exactly as before configuration
   (:func:`env_instance`). Version 1 of the domain is byte for byte that instance for every
   content connector (the golden snapshot ``connectors-2026-11.json``), so nothing changes
   on the day the domain is activated.

:func:`process_instance` reads step 2 (then 3) only: the activation loop compares the
instance it built a version's broker on with the process's, never with the request that
happened to start the loop.

From a version:

- the endpoint is a deployment endpoint (``mock-world``: this process's
  ``VIBESOAR_MOCK_WORLD_URL``, the ``base_url`` the loader passes) or the version's own
  ``https`` URL; the loader then builds an egress-checked transport for that URL
  (``VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST``, CG2);
- the attributes are ``tenant`` and the version's further non-secret attributes;
- each slot maps to the secret **reference** of the version, never a value (CG1, CON1);
  the broker resolves it through the ``SecretsProvider`` on every call, so a reference
  the provider cannot resolve makes that connector's calls fail ``secret_unavailable`` and
  nothing else (NFR-12);
- the OAuth client, if any, with its token route below the endpoint or its own URL;
- ``enabled: false`` stops the instance: the broker refuses every call
  (``instance_stopped``).

A product the version has no instance of is not called: :class:`InstanceNotConfiguredError`
(the loader shows it ``instance_not_configured``). A TEST tenant of the mock world
(``tenant`` other than ``prod``) is the mock world's by definition and keeps the
environment's derivation.

The environment's derivation (:func:`env_instance`, the resolver of before):

- the base URL is the mock world's (``VIBESOAR_MOCK_WORLD_URL``);
- the only instance attribute is ``tenant``: ``prod`` (``wire.PROD_TENANT``), which the
  baseline definitions send as ``X-Mock-World-Tenant``. It is checked as
  ``RemoteConnector`` checks it (``wire.valid_tenant``): an invalid one is refused;
- the definition's slot ``api-token`` maps to the secret reference ``<connector id>/api-token``
  (``wire.token_ref``);
- a product the mock world serves with OAuth M2M (the Databricks workspace,
  ``wire.LAKEHOUSE_PROFILES``, LY-030) gets its OAuth client: the principal whose
  credential is the connector id, the workspace's token route (the tenant's own route on a
  TEST tenant) and the scope ``all-apis``. The slot is then the client secret;
- Exabeam (FT-021, ``vibesoar_connectors_mock.exabeam``) gets its API key as the OAuth
  client (``knots-ueba-reader``), its token route (the tenant's own on a TEST tenant) and a
  JSON grant (``grantEncoding: json``), as Exabeam documents ``POST /auth/v1/token``.

The tier-0 products (``cyberark``, ``entra-pim``, ADR 0005, K3) and the staff ``portal``
stay code connectors: they have no instance, and asking for one is an error (CON3 keeps
them out of every version too).
"""

from collections.abc import Callable, Sequence
from typing import Final, Protocol

from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk.broker import ConnectorInstance, OAuthClient
from vibesoar_connectors_mock import exabeam
from vibesoar_connectors_mock.remote import DEFAULT_WORLD_URL, PROD_TENANT
from vibesoar_connectors_mock.remote.wire import (
    LAKEHOUSE_PROFILES,
    LAKEHOUSE_SCOPE,
    token_ref,
    valid_tenant,
)
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.connector_content import CODE_CONNECTORS
from vibesoar_policy.config.connectors.active import active_connectors
from vibesoar_policy.config.connectors.compiled import CompiledConnectors, Instance
from vibesoar_policy.config.connectors.vocabulary import MOCK_WORLD

TOKEN_SLOT: Final = "api-token"  # noqa: S105 - a slot name, not a credential
"""The one slot of every baseline definition (``auth.slot``)."""
NOT_CONFIGURED: Final = "instance_not_configured"
"""The loader's code for a product the version in force has no instance of."""

type InstanceSource = Callable[[], CompiledConnectors | None]


class _Loaded(Protocol):
    @property
    def domain(self) -> ConfigDomainId: ...

    @property
    def compiled(self) -> object: ...


class _Snapshot(Protocol):
    """``vibesoar_api.config_runtime``'s ``Snapshot`` (structurally: the RBAC loader's
    snapshot carries the other domains in ``others``; a domain's own loader in
    ``loaded``)."""

    @property
    def loaded(self) -> _Loaded | None: ...

    @property
    def others(self) -> Sequence[_Loaded]: ...


class InstanceSettings(BaseSettings):
    """Today's environment of the mock world (``VIBESOAR_MOCK_WORLD_URL``)."""

    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    mock_world_url: str = DEFAULT_WORLD_URL


class CodeConnectorError(LookupError):
    """A connector that stays code (K3, CG19) has no content instance."""


class InstanceNotConfiguredError(ValueError):
    """The ``connectors`` version in force has no instance of this product: not called."""


def is_code_connector(connector_id: str) -> bool:
    """``cyberark``, ``entra-pim`` and ``portal`` stay on the code path (K3)."""
    return connector_id in CODE_CONNECTORS


_process_source: InstanceSource | None = None


def install(source: InstanceSource | None) -> None:
    """The process's loaded ``connectors`` version, for code outside a request (the
    connector activation loop). ``connector_runtime.setup`` passes the app's configuration
    runtime; ``None`` uninstalls it."""
    global _process_source
    _process_source = source


def loaded_connectors(snapshot: _Snapshot) -> CompiledConnectors | None:
    """The ``connectors`` version of a configuration snapshot, or ``None``."""
    found = [snapshot.loaded] if snapshot.loaded is not None else []
    for loaded in [*found, *snapshot.others]:
        if loaded.domain is ConfigDomainId.CONNECTORS and isinstance(
            loaded.compiled, CompiledConnectors
        ):
            return loaded.compiled
    return None


def process_connectors() -> CompiledConnectors | None:
    """The version this process has loaded (:func:`install`), or ``None``."""
    return None if _process_source is None else _process_source()


def connectors_in_force() -> CompiledConnectors | None:
    """The request's version, else the process's, else ``None`` (the env decides)."""
    bound = active_connectors()
    return bound if bound is not None else process_connectors()


def mock_world_oauth(connector_id: str, *, base_url: str, tenant: str) -> OAuthClient | None:
    """The OAuth client of a product the mock world serves with OAuth M2M (LY-030), or
    ``None`` for a bearer product."""
    if connector_id == exabeam.EXABEAM_ID:
        path = exabeam.TOKEN_PATH if tenant == PROD_TENANT else exabeam.tenant_token_path(tenant)
        return OAuthClient(
            token_url=base_url.rstrip("/") + path,
            client_id=exabeam.CLIENT_ID,
            grant_encoding="json",
        )
    for profile in LAKEHOUSE_PROFILES:
        for principal in profile.principals:
            if principal.credential != connector_id:
                continue
            path = (
                profile.token_path if tenant == PROD_TENANT else profile.tenant_token_path(tenant)
            )
            return OAuthClient(
                token_url=base_url.rstrip("/") + path,
                client_id=principal.client_id,
                scope=LAKEHOUSE_SCOPE,
            )
    return None


def _check(connector_id: str, tenant: str) -> None:
    if is_code_connector(connector_id):
        msg = f"{connector_id} stays a code connector"
        raise CodeConnectorError(msg)
    if not valid_tenant(tenant):
        msg = "invalid tenant id"
        raise ValueError(msg)


def env_instance(
    connector_id: str, *, base_url: str, tenant: str = PROD_TENANT
) -> ConnectorInstance:
    """The instance of ``connector_id`` derived from the environment (the resolver of
    before configuration, K9). Raises ``CodeConnectorError`` for a code connector and
    ``ValueError`` for an invalid tenant (as ``RemoteConnector``) or an id or URL the model
    refuses."""
    _check(connector_id, tenant)
    return ConnectorInstance(
        connector_id=connector_id,
        base_url=base_url,
        attributes={"tenant": tenant},
        secret_refs={TOKEN_SLOT: token_ref(connector_id)},
        oauth=mock_world_oauth(connector_id, base_url=base_url, tenant=tenant),
    )


def endpoint_url(instance: Instance, *, base_url: str) -> str:
    """The base URL of a configured instance: the deployment's mock world URL for
    ``mock-world``, else the version's own ``https`` URL. A deployment endpoint this code
    does not know has no URL and is refused."""
    if instance.endpoint.deployment == MOCK_WORLD:
        return base_url
    if instance.endpoint.url is None:
        msg = "unknown deployment endpoint"
        raise InstanceNotConfiguredError(msg)
    return instance.endpoint.url


def configured_instance(
    compiled: CompiledConnectors, connector_id: str, *, base_url: str
) -> ConnectorInstance:
    """The PROD instance of ``connector_id`` in ``compiled``. ``base_url`` is the
    deployment's mock world URL. Raises ``CodeConnectorError``, ``InstanceNotConfiguredError``
    or ``ValueError`` (a value the model refuses)."""
    found = compiled.instance(connector_id)
    if found is None:
        if is_code_connector(connector_id):
            msg = f"{connector_id} stays a code connector"
            raise CodeConnectorError(msg)
        msg = f"{connector_id}: {NOT_CONFIGURED}"
        raise InstanceNotConfiguredError(msg)
    _check(connector_id, found.tenant)
    url = endpoint_url(found, base_url=base_url)
    oauth = found.oauth
    return ConnectorInstance(
        connector_id=connector_id,
        base_url=url,
        attributes={"tenant": found.tenant, **found.attributes},
        secret_refs=dict(found.secret_refs),
        oauth=None
        if oauth is None
        else OAuthClient(
            token_url=oauth.token_url
            if oauth.token_url is not None
            else url.rstrip("/") + (oauth.token_path or ""),
            client_id=oauth.client_id,
            scope=oauth.scope,
            grant_encoding=oauth.grant_encoding,
        ),
        enabled=found.enabled,
    )


def instance_of(
    compiled: CompiledConnectors | None,
    connector_id: str,
    *,
    base_url: str,
    tenant: str = PROD_TENANT,
) -> ConnectorInstance:
    """The instance of ``connector_id`` in ``compiled``; the environment's without a
    version or on a TEST tenant of the mock world."""
    if compiled is None or tenant != PROD_TENANT:
        return env_instance(connector_id, base_url=base_url, tenant=tenant)
    return configured_instance(compiled, connector_id, base_url=base_url)


def resolve_instance(
    connector_id: str, *, base_url: str, tenant: str = PROD_TENANT
) -> ConnectorInstance:
    """The instance of ``connector_id`` in force for the caller (the request's version,
    else the process's; see the module docstring). ``base_url``: the deployment's mock
    world URL. Raises ``CodeConnectorError`` for a code connector,
    ``InstanceNotConfiguredError`` for a product the version has no instance of and
    ``ValueError`` for an invalid tenant or a value the model refuses."""
    return instance_of(connectors_in_force(), connector_id, base_url=base_url, tenant=tenant)


def process_instance(
    connector_id: str, *, base_url: str, tenant: str = PROD_TENANT
) -> ConnectorInstance:
    """:func:`resolve_instance` from the process's version only (the activation loop)."""
    return instance_of(process_connectors(), connector_id, base_url=base_url, tenant=tenant)


def instance_key(instance: ConnectorInstance) -> str:
    """A process-local key of everything an instance decides, to notice that the version
    in force changed it. Never logged: it holds the references."""
    return instance.model_dump_json()


class InstanceResolver:
    """``resolve_instance`` bound to the environment of this process."""

    def __init__(self, settings: InstanceSettings | None = None) -> None:
        self._settings = settings if settings is not None else InstanceSettings()

    @property
    def base_url(self) -> str:
        return self._settings.mock_world_url

    def __call__(self, connector_id: str) -> ConnectorInstance:
        return resolve_instance(connector_id, base_url=self._settings.mock_world_url)

    def __repr__(self) -> str:
        return "InstanceResolver()"


__all__ = [
    "NOT_CONFIGURED",
    "TOKEN_SLOT",
    "CodeConnectorError",
    "InstanceNotConfiguredError",
    "InstanceResolver",
    "InstanceSettings",
    "configured_instance",
    "connectors_in_force",
    "endpoint_url",
    "env_instance",
    "install",
    "instance_key",
    "instance_of",
    "is_code_connector",
    "loaded_connectors",
    "mock_world_oauth",
    "process_connectors",
    "process_instance",
    "resolve_instance",
]
