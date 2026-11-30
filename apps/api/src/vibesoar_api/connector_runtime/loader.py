"""The API's connector loader (ADR 0018 section 9, CN-014): the same as the worker's
(``vibesoar_worker.connectors``), for the connectors the API process uses (the action
catalog and health, JIT access, the firewall module).

``VIBESOAR_CONNECTOR_SOURCE`` picks the implementation of every product the API reaches
over HTTP (``VIBESOAR_DEMO_CONNECTORS=http``):

- ``content`` (the default from the cut-over, CN-021, to NB-060; the break-glass rollback
  for one release since): the **active version** of each definition from the database,
  verified in this process and swapped behind the runner
  (``vibesoar_api.connector_runtime.activation``);
- ``content-baseline``: a ``DeclarativeConnector`` per product from the shipped baseline
  definition (``connectors/<id>/``, ``VIBESOAR_CONNECTOR_BASELINE_DIR``), no database;
- ``notebooks`` (the default since NB-060) and ``notebooks-baseline`` (NB-022, ND17): a
  ``KernelBridgeConnector``
  per product over the definition of ``content`` or ``content-baseline``: the queries of
  a source whose requests notebook is in PROD go to its kernel through ``kernel_calls``
  (the database's PROD notebooks, or the shipped ``capabilities/``,
  ``VIBESOAR_NOTEBOOKS_BASELINE_DIR``); ``health`` stays broker-direct (ND7)
  (``vibesoar_api.connector_runtime.kernel_bridge``).

``cyberark`` and ``entra-pim`` (JIT, ADR 0005, K3) stay code connectors
(``RemoteConnector``); the hand-written client of the content products is gone.

**Definitions only, never scripts (K4).** The API interprets definitions: a declarative
connector sends named requests through the broker, and it refuses to run a script
implementation (``definition_unsupported``). Nothing here starts a sandbox; scripts run in
the worker only (CN-023).

**Fail closed (CG18).** A definition that does not pass CN-011's folder rules, the
compiler, ``verify_compiled`` and the declarative connector's kind checks, or an instance
outside the egress allowlist (CG2), is not called: an ``UnavailableConnector`` takes its
place, offers no action and fails every call with ``connector_unavailable``. No fallback
to code.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Final

import structlog
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_runtime import act_versions
from vibesoar_api.connector_runtime.act_versions import PlannedVersion
from vibesoar_api.connector_runtime.instances import (
    NOT_CONFIGURED,
    InstanceNotConfiguredError,
    instance_key,
    is_code_connector,
    resolve_instance,
)
from vibesoar_api.connector_runtime.kernel_bridge import (
    BridgeSettings,
    DatabaseRequestsCatalog,
    DirectoryRequestsCatalog,
    KernelBridgeConnector,
    QueryTicks,
    RequestsCatalog,
    process_client,
    stopped_gate,
)
from vibesoar_connector_sdk import (
    ActionParams,
    Connector,
    ConnectorDescription,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    PermanentConnectorError,
    QueryResult,
    SecretsProvider,
)
from vibesoar_connector_sdk.broker import (
    BrokerRefusedError,
    ConnectorInstance,
    DeclarativeConnector,
    EgressConfigError,
    EgressPolicy,
    RequestBroker,
)
from vibesoar_connector_sdk.content import (
    DefinitionRefusedError,
    purity_required,
    read_directory,
    verify_compiled,
)
from vibesoar_connector_sdk.http import AsyncTransport, EgressDeniedError, HttpPolicy, HttpTransport
from vibesoar_connector_sdk.models import ConnectorEvent
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock.remote import (
    DEFAULT_WORLD_URL,
    PROD_TENANT,
    connect_code,
    world_transport,
)
from vibesoar_connectors_mock.suite import MOCK_CLASSES
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import (
    OPTIONAL_CONNECTORS,
    ConnectorCheckKind,
    ConnectorLoadRefusal,
    ConnectorLoadStatus,
    ConnectorProcessKind,
    ConnectorRole,
)
from vibesoar_contracts.enums import Capability

if TYPE_CHECKING:
    from vibesoar_api.connector_runtime.activation import ApiActivationRuntime

log = structlog.get_logger("vibesoar.api.connector_runtime")

PROCESS_KIND: Final = ConnectorProcessKind.API
DEFAULT_BASELINE_DIR: Final = Path(__file__).resolve().parents[5] / "connectors"
"""``connectors/`` at the repository root (CN-013), next to ``flows/``."""
DEFAULT_NOTEBOOKS_DIR: Final = Path(__file__).resolve().parents[5] / "capabilities"
"""``capabilities/`` at the repository root (NB-020), the notebooks of ``notebooks-baseline``."""
WORLD_USER_AGENT: Final = "KNOTS-mock-world-client/1"
"""The user agent of ``world_transport``: the content transport sends the same bytes."""
WORLD_SERVICE: Final = "mock-world"
INSTANCE_USER_AGENT: Final = "KNOTS-connector/1"
"""The user agent towards an instance outside the mock world (the ``connectors`` domain)."""
INSTANCE_SERVICE: Final = "connector-instance"
BASELINE_VERSION: Final = 1
"""The shipped baseline is version 1 of every definition (ADR 0018 section 9, step 5)."""

SUITE_IDS: Final = tuple(cls.connector_id for cls in MOCK_CLASSES)
"""The products the API uses, in the order of ``MockSuite``."""
_PRODUCTS: Final[Mapping[str, tuple[str, tuple[Capability, ...]]]] = {
    cls.connector_id: (cls.product, tuple(cls.capabilities)) for cls in MOCK_CLASSES
}

_CHECK_REFUSAL: Final = {
    ConnectorCheckKind.SCHEMA: ConnectorLoadRefusal.UNREADABLE,
    ConnectorCheckKind.COMPILE: ConnectorLoadRefusal.UNREADABLE,
    ConnectorCheckKind.KINDS: ConnectorLoadRefusal.KINDS_FAILED,
    ConnectorCheckKind.GUARDRAILS: ConnectorLoadRefusal.GUARDRAILS_FAILED,
}


class ConnectorSource(StrEnum):
    CONTENT = "content"
    """The active versions of the database (the default from the cut-over to NB-060)."""
    CONTENT_BASELINE = "content-baseline"
    """The shipped baseline, no database."""
    NOTEBOOKS = "notebooks"
    """``content``'s definitions; the queries of a source with a PROD requests notebook go
    to its kernel (NB-022)."""
    NOTEBOOKS_BASELINE = "notebooks-baseline"
    """``content-baseline``'s definitions; the queries of a source with a requests notebook
    in the shipped ``capabilities/`` go to its kernel (NB-022)."""


DATABASE_SOURCES: Final = frozenset({ConnectorSource.CONTENT, ConnectorSource.NOTEBOOKS})
"""The sources whose definitions are the active versions of the database."""
NOTEBOOK_SOURCES: Final = frozenset({ConnectorSource.NOTEBOOKS, ConnectorSource.NOTEBOOKS_BASELINE})


DEFAULT_SOURCE: Final = ConnectorSource.NOTEBOOKS
"""``VIBESOAR_CONNECTOR_SOURCE`` when it is not set: the PROD notebooks since NB-060 (ADR 0021
section 9 step 5); ``content`` stays the break-glass rollback for one release (ND17)."""


class RuntimeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    connector_source: ConnectorSource = DEFAULT_SOURCE
    connector_baseline_dir: Path = DEFAULT_BASELINE_DIR
    notebooks_baseline_dir: Path = DEFAULT_NOTEBOOKS_DIR
    """``VIBESOAR_NOTEBOOKS_BASELINE_DIR``: the folder NB-015's baseline reads too."""
    mock_world_url: str = DEFAULT_WORLD_URL


@dataclass(frozen=True)
class DefinitionVersion:
    connector_id: str
    version: int
    compiled_sha256: str
    content_sha256: str


@dataclass(frozen=True)
class LoadedDefinition:
    compiled: CompiledDefinition
    version: DefinitionVersion
    proven: frozenset[str]


@dataclass(frozen=True)
class LoadOutcome:
    """What the API process loaded for one content connector (``connector_loads`` shape)."""

    connector_id: str
    status: ConnectorLoadStatus
    code: str
    refusal: ConnectorLoadRefusal | None = None
    version: DefinitionVersion | None = None
    process_kind: ConnectorProcessKind = PROCESS_KIND


class DefinitionLoadError(Exception):
    def __init__(self, connector_id: str, code: str, refusal: ConnectorLoadRefusal | None) -> None:
        super().__init__(f"{connector_id}: {code}")
        self.connector_id = connector_id
        self.code = code
        self.refusal = refusal


def baseline_proven(compiled: CompiledDefinition) -> frozenset[str]:
    """The baseline's non-``GET`` reads and the requests of its native dry runs (K6)."""
    purity = purity_required(compiled)
    names = set(purity.non_get_reads)
    plan = compiled.connector
    if plan is not None:
        for action_id in purity.native_dry_runs:
            names.update(plan.actions[action_id].request_names())
    return frozenset(names)


def load_baseline_definition(root: Path, connector_id: str) -> LoadedDefinition:
    """Folder rules, compile, ``verify_compiled`` (CG18). Raises ``DefinitionLoadError``."""
    if is_code_connector(connector_id):
        raise DefinitionLoadError(
            connector_id, "code_connector_only", ConnectorLoadRefusal.KINDS_FAILED
        )
    try:
        folder = read_directory(root / connector_id)
        compilation = folder.compile()
        compiled = verify_compiled(compilation.canonical_json, compilation.sha256)
    except DefinitionRefusedError as error:
        first = error.refusals[0]
        refusal = (
            ConnectorLoadRefusal.HASH_MISMATCH
            if first.reason.value == ConnectorLoadRefusal.HASH_MISMATCH.value
            else _CHECK_REFUSAL.get(first.check, ConnectorLoadRefusal.UNREADABLE)
        )
        raise DefinitionLoadError(connector_id, first.reason.value, refusal) from None
    except OSError:
        raise DefinitionLoadError(
            connector_id, "unreadable", ConnectorLoadRefusal.UNREADABLE
        ) from None
    version = DefinitionVersion(
        connector_id, BASELINE_VERSION, compilation.sha256, folder.content_sha256
    )
    return LoadedDefinition(compiled, version, baseline_proven(compiled))


class ConnectorNotLoadedError(PermanentConnectorError):
    """The product has no loadable definition in this process: it is not called (CG18)."""


class UnavailableConnector:
    """Stands in for a product this process refused; no action, no query, no call."""

    def __init__(self, connector_id: str, code: str) -> None:
        self._id = connector_id
        self.code = code
        product, capabilities = _PRODUCTS.get(connector_id, (connector_id, (Capability.DETECTION,)))
        self._product = product
        self._capabilities = list(capabilities) or [Capability.DETECTION]

    def __repr__(self) -> str:
        return f"UnavailableConnector({self._id!r}, code={self.code!r})"

    @property
    def connector_id(self) -> str:
        return self._id

    def _error(self) -> ConnectorNotLoadedError:
        return ConnectorNotLoadedError(f"{self._id}: connector_unavailable ({self.code})")

    async def describe(self) -> ConnectorDescription:
        return ConnectorDescription(
            id=self._id, product=self._product, capabilities=self._capabilities
        )

    async def health(self) -> HealthReport:
        raise self._error()

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        raise self._error()

    async def fetch_inventory(self) -> list[InventoryItem]:
        raise self._error()

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        raise self._error()

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        raise self._error()


class ConnectorLoader:
    """Builds the API process's connectors to the mock world for its source."""

    _content_transports: dict[str, HttpTransport | str]
    """One egress-checked transport per base URL (CG2: one per instance endpoint)."""
    _built: dict[str, tuple[str, Connector]]
    """Per product: the key of the instance it was built on (FT-062), and the connector."""

    def __init__(
        self,
        secrets: SecretsProvider,
        *,
        source: ConnectorSource = ConnectorSource.CONTENT,
        base_url: str = DEFAULT_WORLD_URL,
        baseline_dir: Path = DEFAULT_BASELINE_DIR,
        egress: EgressPolicy | None = None,
        policy: HttpPolicy | None = None,
        transport: AsyncTransport | None = None,
        tenant: str = PROD_TENANT,
        runtime: "ApiActivationRuntime | None" = None,
        notebooks_dir: Path | None = None,
        requests_catalog: RequestsCatalog | None = None,
        kernel_client: QueryTicks | None = None,
        bridge_settings: BridgeSettings | None = None,
    ) -> None:
        """``runtime``: the activation runtime of ``content`` (default: the process's).
        ``notebooks_dir``, ``requests_catalog``, ``kernel_client`` and ``bridge_settings``:
        the notebook sources' (default: ``VIBESOAR_NOTEBOOKS_BASELINE_DIR`` or the
        database's PROD notebooks, and the process's kernel client)."""
        self.source = source
        self._secrets = secrets
        self._base_url = base_url
        self._baseline_dir = baseline_dir
        self._egress = egress
        self._policy = policy
        self._transport = transport
        self._tenant = tenant
        self._runtime = runtime
        self._code: dict[str, Connector] | None = None
        self._content_transports = {}
        self._outcomes: dict[str, LoadOutcome] = {}
        self._definitions: dict[str, LoadedDefinition | DefinitionLoadError] = {}
        self._built = {}
        self._notebooks_dir = notebooks_dir
        self._catalog = requests_catalog
        self._kernel_client = kernel_client
        self._bridge_settings = bridge_settings
        self._bridges: dict[str, KernelBridgeConnector] = {}

    @classmethod
    def from_settings(
        cls, secrets: SecretsProvider, settings: RuntimeSettings | None = None
    ) -> "ConnectorLoader":
        settings = settings if settings is not None else RuntimeSettings()
        return cls(
            secrets,
            source=settings.connector_source,
            base_url=settings.mock_world_url,
            baseline_dir=settings.connector_baseline_dir,
            notebooks_dir=settings.notebooks_baseline_dir,
        )

    def __repr__(self) -> str:
        return f"ConnectorLoader(source={self.source.value}, process=api)"

    def code_connectors(self) -> dict[str, Connector]:
        """``cyberark`` and ``entra-pim``: code clients of the mock world (K3)."""
        if self._code is None:
            found = connect_code(
                world_transport(
                    self._base_url, self._secrets, policy=self._policy, transport=self._transport
                ),
                tenant=self._tenant,
            )
            self._code = dict[str, Connector](found)
        return dict(self._code)

    def runtime(self) -> "ApiActivationRuntime":
        """The activation runtime behind ``content`` (the process's, created on first use)."""
        if self._runtime is None:
            from vibesoar_api.connector_runtime.activation import process_runtime

            self._runtime = process_runtime(self._secrets, base_url=self._base_url)
        return self._runtime

    def suite(self) -> list[Connector]:
        """The products the API uses, in ``MockSuite`` order."""
        found: list[Connector] = []
        for cid in SUITE_IDS:
            if is_code_connector(cid):
                found.append(self.code_connectors()[cid])
            elif self.source is ConnectorSource.CONTENT:
                found.append(self.runtime().connector(cid))
            elif self.source in NOTEBOOK_SOURCES:
                found.append(self.bridge(cid))
            else:
                found.append(self._content(cid))
        return found

    def optional(self) -> list[Connector]:
        """The optional products (``OPTIONAL_CONNECTORS``, the lakehouse of LY-032) for the
        sources whose definitions come from the database; none for the baselines."""
        if self.source is ConnectorSource.CONTENT:
            return [self.runtime().connector(cid) for cid in sorted(OPTIONAL_CONNECTORS)]
        if self.source is ConnectorSource.NOTEBOOKS:
            return [self.bridge(cid) for cid in sorted(OPTIONAL_CONNECTORS)]
        return []

    def bridge(self, connector_id: str) -> KernelBridgeConnector:
        """The kernel bridge of a content product (``notebooks``, ``notebooks-baseline``)."""
        if self.source not in NOTEBOOK_SOURCES or is_code_connector(connector_id):
            msg = f"{connector_id} has no kernel bridge with {self.source.value}"
            raise KeyError(msg)
        found = self._bridges.get(connector_id)
        if found is None:
            if self.source is ConnectorSource.NOTEBOOKS:
                runtime = self.runtime()
                definition: Connector = runtime.connector(connector_id)

                async def stopped(cid: str = connector_id) -> bool:
                    await runtime.ensure_started()
                    return runtime.slot(cid).stopped

                gate = stopped_gate(stopped)
            else:
                definition = self._content(connector_id)
                gate = stopped_gate(_never_stopped)
            found = KernelBridgeConnector(
                definition,
                source_id=connector_id,
                catalog=self.requests_catalog(),
                client=self._ticks,
                gate=gate,
                settings=self._bridge_settings,
            )
            self._bridges[connector_id] = found
        return found

    def requests_catalog(self) -> RequestsCatalog:
        """Which sources answer through a kernel: the database's PROD requests notebooks
        (``notebooks``) or the shipped ``capabilities/`` (``notebooks-baseline``)."""
        if self._catalog is None:
            if self.source is ConnectorSource.NOTEBOOKS:
                from vibesoar_api.connector_runtime.activation import (
                    _engine_sessions,
                )

                self._catalog = DatabaseRequestsCatalog(_engine_sessions, self._bridge_settings)
            else:
                root = self._notebooks_dir
                if root is None:
                    root = RuntimeSettings().notebooks_baseline_dir
                self._catalog = DirectoryRequestsCatalog(root)
        return self._catalog

    def _ticks(self) -> QueryTicks:
        return (
            self._kernel_client
            if self._kernel_client is not None
            else process_client(self._bridge_settings)
        )

    def outcomes(self) -> list[LoadOutcome]:
        return [self._outcomes[key] for key in sorted(self._outcomes)]

    def version_of(self, connector_id: str) -> DefinitionVersion | None:
        """The definition version of ``connector_id`` (with the notebook sources too: its
        actions and its hunt templates are still the definition's)."""
        if self.source in DATABASE_SOURCES:
            return (
                None if is_code_connector(connector_id) else self.runtime().version_of(connector_id)
            )
        outcome = self._outcomes.get(connector_id)
        return outcome.version if outcome is not None else None

    def _transport_for_content(self, base_url: str | None = None) -> HttpTransport | str:
        """One transport per base URL of this loader's content products (the mock world's
        by default, an instance's own endpoint from the ``connectors`` domain, FT-062),
        under the egress policy; or the refusal code when the deployment does not allow
        the instance (CG2)."""
        url = self._base_url if base_url is None else base_url
        found = self._content_transports.get(url)
        if found is None:
            world = url == self._base_url
            try:
                egress = self._egress if self._egress is not None else EgressPolicy.from_env()
                found = HttpTransport(
                    url,
                    self._secrets,
                    service=WORLD_SERVICE if world else INSTANCE_SERVICE,
                    policy=self._policy,
                    transport=self._transport,
                    user_agent=WORLD_USER_AGENT if world else INSTANCE_USER_AGENT,
                    egress=egress,
                )
            except (EgressConfigError, EgressDeniedError):
                found = "egress_denied"
            except ValueError:
                found = "instance_invalid"
            self._content_transports[url] = found
        return found

    def _instance(self, connector_id: str) -> ConnectorInstance | str:
        """The instance in force for the caller (``instances.resolve_instance``: the
        request's ``connectors`` version, else the process's, else the environment), or
        a refusal code."""
        try:
            return resolve_instance(connector_id, base_url=self._base_url, tenant=self._tenant)
        except InstanceNotConfiguredError:
            return NOT_CONFIGURED
        except ValueError:
            return "instance_invalid"

    def _content(self, connector_id: str) -> Connector:
        """The product's connector on the instance in force, built again when the
        ``connectors`` domain changed that instance (FT-062); the same object otherwise."""
        found = self._instance(connector_id)
        key = found if isinstance(found, str) else instance_key(found)
        cached = self._built.get(connector_id)
        if cached is not None and cached[0] == key:
            return cached[1]
        built = self._build(connector_id, found)
        self._built[connector_id] = (key, built)
        return built

    def _definition(self, connector_id: str) -> LoadedDefinition | DefinitionLoadError:
        found = self._definitions.get(connector_id)
        if found is None:
            try:
                found = load_baseline_definition(self._baseline_dir, connector_id)
            except DefinitionLoadError as error:
                found = error
            self._definitions[connector_id] = found
        return found

    def _build(
        self, connector_id: str, instance: ConnectorInstance | str | None = None
    ) -> Connector:
        loaded = self._definition(connector_id)
        if isinstance(loaded, DefinitionLoadError):
            return self._refuse(connector_id, loaded.code, loaded.refusal)
        found = self._instance(connector_id) if instance is None else instance
        if isinstance(found, str):
            return self._refuse(connector_id, found, None)
        transport = self._transport_for_content(found.base_url)
        if isinstance(transport, str):
            return self._refuse(connector_id, transport, None)
        try:
            broker = RequestBroker(
                found,
                loaded.compiled,
                self._secrets,
                transport,
                proven=loaded.proven,
            )
            connector = DeclarativeConnector(loaded.compiled, broker, role=ConnectorRole.CONNECTOR)
        except BrokerRefusedError as error:
            refusal = (
                None if error.code.value == "egress_denied" else ConnectorLoadRefusal.KINDS_FAILED
            )
            return self._refuse(connector_id, error.code.value, refusal)
        except ValueError:
            return self._refuse(connector_id, "instance_invalid", None)
        self._outcomes[connector_id] = LoadOutcome(
            connector_id, ConnectorLoadStatus.LOADED, "loaded", version=loaded.version
        )
        log.info(
            "connector.loaded",
            connector=connector_id,
            version=loaded.version.version,
            compiled_sha256=loaded.version.compiled_sha256,
            process=PROCESS_KIND.value,
        )
        return connector

    def _refuse(
        self, connector_id: str, code: str, refusal: ConnectorLoadRefusal | None
    ) -> UnavailableConnector:
        self._outcomes[connector_id] = LoadOutcome(
            connector_id, ConnectorLoadStatus.REFUSED, code, refusal
        )
        log.warning(
            "connector.load_refused",
            connector=connector_id,
            code=code,
            refusal=refusal.value if refusal is not None else None,
            process=PROCESS_KIND.value,
        )
        return UnavailableConnector(connector_id, code)


async def _never_stopped() -> bool:
    """The baselines read no database: there is no emergency stop to see (as before)."""
    return False


_active: ConnectorLoader | None = None


def activate(loader: ConnectorLoader | None) -> None:
    """The loader whose connectors this API process uses (the demo wiring sets it)."""
    global _active
    _active = loader


def active_version(connector_id: str) -> DefinitionVersion | None:
    """The definition version this process runs ``connector_id`` with; ``None``: code."""
    return _active.version_of(connector_id) if _active is not None else None


async def planned_version(
    session: AsyncSession, connector_id: str, action_id: str
) -> PlannedVersion | None:
    """The version a run of ``action_id`` is planned on (NB-050b, CG16): under
    ``notebooks`` the PROD version of the action's Act notebook, which executes it
    (NB-050); otherwise, and without one, ``active_version(connector_id)``. The worker
    answers the same (``act_versions`` is the same file in both apps)."""
    base = active_version(connector_id)
    return await act_versions.planned_version(
        session,
        connector_id,
        action_id,
        act_notebooks=(
            _active is not None
            and _active.source is ConnectorSource.NOTEBOOKS
            and not is_code_connector(connector_id)
        ),
        base_version=base.version if base is not None else None,
    )


__all__ = [
    "BASELINE_VERSION",
    "DATABASE_SOURCES",
    "DEFAULT_BASELINE_DIR",
    "DEFAULT_NOTEBOOKS_DIR",
    "INSTANCE_SERVICE",
    "INSTANCE_USER_AGENT",
    "NOTEBOOK_SOURCES",
    "PROCESS_KIND",
    "SUITE_IDS",
    "WORLD_USER_AGENT",
    "ConnectorLoader",
    "ConnectorNotLoadedError",
    "ConnectorSource",
    "DefinitionLoadError",
    "DefinitionVersion",
    "LoadOutcome",
    "LoadedDefinition",
    "RuntimeSettings",
    "UnavailableConnector",
    "activate",
    "active_version",
    "baseline_proven",
    "load_baseline_definition",
    "planned_version",
]
