"""One loader for the worker's connectors to the mock world (ADR 0018 section 9).

``VIBESOAR_CONNECTOR_SOURCE`` picks the implementation of every content product the worker
reaches over HTTP (``VIBESOAR_DEMO_CONNECTORS=http``):

- ``content`` (the default from the cut-over, CN-021, to NB-060; the break-glass rollback
  for one release since): the **active version** of each definition from the database,
  loaded and verified in this process and swapped behind the runner
  (``vibesoar_worker.connectors.activation``);
- ``content-baseline``: a ``DeclarativeConnector`` per product, built from the shipped
  baseline definition in ``connectors/<id>/`` (``VIBESOAR_CONNECTOR_BASELINE_DIR``), its
  broker and the instance of the env-derived resolver (K9); no database (CN-014, the CI
  job ``connectors:content-equivalence``);
- ``notebooks`` (the default since NB-060) and ``notebooks-baseline`` (ADR 0021, ND17,
  NB-021): the reads of every
  product with a Bronze intake or requests notebook run in kernels, sealed into Bronze
  first (``vibesoar_worker.connectors.notebooks``): ``notebooks`` the PROD notebook
  versions of the database over ``content``'s connectors, ``notebooks-baseline`` the
  shipped notebooks of ``capabilities/`` (``VIBESOAR_NOTEBOOKS_BASELINE_DIR``) over
  ``content-baseline``'s. Health, describe and actions stay the connector definition's
  (ND7; Act notebooks are NB-050's). A product without a Bronze notebook is unchanged; one
  whose notebook is refused or whose kernel does not answer is unavailable for that read,
  never read by its definition instead.

The tier-0 products (``cyberark``, ``entra-pim``) and the staff ``portal`` stay code
connectors (K3): ``RemoteConnector`` of ``vibesoar_connectors_mock.remote``. The hand-written
client of the content products is gone (the cut-over); the in-process mocks
(``VIBESOAR_DEMO_CONNECTORS=mock``) are test fixtures and stay as they are.

**Fail closed (CG18).** Every definition is read with CN-011's folder rules, compiled, and
then verified the way a process verifies a compiled value before it loads it
(``verify_compiled``: hash, structure, canonical form, guardrail suite). The declarative
connector checks the definition against the kinds again. If any step refuses, or the
instance is not on the egress allowlist (CG2), the product is **not called**: an
``UnavailableConnector`` takes its place. It describes the product without actions or
query kinds, and every call fails with ``connector_unavailable``, so its sections show
unavailable while the rest of the process works. There is no fallback to code.

The baseline's ``POST /query/{kind}`` reads and its native dry runs are passed to the
broker as proven (CG7, K6): their purity is what the golden wire log of CN-013 shows
(the requests are byte for byte today's). Any other version needs CN-022's proof.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal

import structlog
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk import (
    ActionParams,
    Connector,
    ConnectorDescription,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    PermanentConnectorError,
    QueryResult,
    RateLimitedError,
    SecretsProvider,
)
from vibesoar_connector_sdk.broker import (
    BrokerRefusedError,
    ConnectorInstance,
    DeclarativeConnector,
    EgressConfigError,
    EgressPolicy,
    RequestBroker,
    ScriptRunner,
)
from vibesoar_connector_sdk.broker.refusals import BrokerRefusal
from vibesoar_connector_sdk.content import (
    DefinitionRefusedError,
    purity_required,
    read_directory,
    verify_compiled,
)
from vibesoar_connector_sdk.errors import ConnectorError
from vibesoar_connector_sdk.http import AsyncTransport, EgressDeniedError, HttpPolicy, HttpTransport
from vibesoar_connector_sdk.models import ConnectorEvent
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock.remote import (
    DEFAULT_WORLD_URL,
    PROD_TENANT,
    connect_code,
    world_transport,
)
from vibesoar_connectors_mock.sources import SOURCE_CLASSES
from vibesoar_connectors_mock.suite import MOCK_CLASSES
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import (
    OPTIONAL_CONNECTORS,
    ConnectorCheckKind,
    ConnectorLoadRefusal,
    ConnectorLoadStatus,
    ConnectorRole,
)
from vibesoar_contracts.enums import Capability, ConnectorImplementation
from vibesoar_worker.connectors.instances import (
    NOT_CONFIGURED,
    InstanceNotConfiguredError,
    instance_key,
    is_code_connector,
    resolve_instance,
)
from vibesoar_worker.connectors.versions import (
    BASELINE_VERSION,
    DefinitionVersion,
    note_execution,
)

if TYPE_CHECKING:
    from vibesoar_worker.connectors.activation import ActivationRuntime
    from vibesoar_worker.connectors.notebooks import NotebookRuntime

log = structlog.get_logger("vibesoar.connectors.loader")

DEFAULT_BASELINE_DIR: Final = Path(__file__).resolve().parents[5] / "connectors"
"""``connectors/`` at the repository root (CN-013), next to ``flows/``."""
DEFAULT_NOTEBOOKS_DIR: Final = Path(__file__).resolve().parents[5] / "capabilities"
"""``capabilities/`` at the repository root (ADR 0021, NB-020)."""
WORLD_USER_AGENT: Final = "KNOTS-mock-world-client/1"
"""The user agent of ``world_transport``: the content transport sends the same bytes."""
WORLD_SERVICE: Final = "mock-world"
INSTANCE_USER_AGENT: Final = "KNOTS-connector/1"
"""The user agent towards an instance outside the mock world (the ``connectors`` domain)."""
INSTANCE_SERVICE: Final = "connector-instance"

SUITE_IDS: Final = tuple(cls.connector_id for cls in MOCK_CLASSES)
"""The action and context products, in the order of ``MockSuite``."""
SOURCE_ORDER: Final = tuple(cls.connector_id for cls in SOURCE_CLASSES)
"""The signal sources, in the order of ``SourceSuite``."""

_PRODUCTS: Final[Mapping[str, tuple[str, tuple[Capability, ...]]]] = {
    **{cls.connector_id: (cls.product, tuple(cls.capabilities)) for cls in SOURCE_CLASSES},
    **{cls.connector_id: (cls.product, tuple(cls.capabilities)) for cls in MOCK_CLASSES},
}
"""Name and capabilities of each product (code facts), for an unavailable connector."""


class ReadTransport(HttpTransport):
    """The transport of the Bronze reads (NB-094): every other error is retried as by
    ``HttpTransport``, but a 429 never is, with or without ``Retry-After``. The sealing
    port decides under the source's rate budget (``SealingPort._collect``): it waits out
    a ``Retry-After`` that fits and resends once under a new slot; otherwise it closes the
    budget (``Slot.throttled``) and the read degrades, its cursor kept."""

    def _delay(self, error: ConnectorError, attempt: int) -> float | None:
        if isinstance(error, RateLimitedError):
            return None
        return super()._delay(error, attempt)


class ConnectorSource(StrEnum):
    CONTENT = "content"
    """The active versions of the database (the default from the cut-over to NB-060)."""
    CONTENT_BASELINE = "content-baseline"
    """The shipped baseline, no database (CN-014's equivalence job)."""
    NOTEBOOKS = "notebooks"
    """The PROD Bronze notebooks of the database, over ``content`` (ND17)."""
    NOTEBOOKS_BASELINE = "notebooks-baseline"
    """The shipped Bronze notebooks of ``capabilities/``, over ``content-baseline``."""


NOTEBOOK_SOURCES: Final = frozenset({ConnectorSource.NOTEBOOKS, ConnectorSource.NOTEBOOKS_BASELINE})


DEFAULT_SOURCE: Final = ConnectorSource.NOTEBOOKS
"""``VIBESOAR_CONNECTOR_SOURCE`` when it is not set: the PROD notebooks since NB-060 (ADR 0021
section 9 step 5); ``content`` stays the break-glass rollback for one release (ND17)."""


class LoaderSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    connector_source: ConnectorSource = DEFAULT_SOURCE
    connector_baseline_dir: Path = DEFAULT_BASELINE_DIR
    notebooks_baseline_dir: Path = DEFAULT_NOTEBOOKS_DIR
    mock_world_url: str = DEFAULT_WORLD_URL


class DefinitionLoadError(Exception):
    """A definition this process does not load. Carries codes, never a value."""

    def __init__(self, connector_id: str, code: str, refusal: ConnectorLoadRefusal | None) -> None:
        super().__init__(f"{connector_id}: {code}")
        self.connector_id = connector_id
        self.code = code
        self.refusal = refusal


@dataclass(frozen=True)
class LoadedDefinition:
    compiled: CompiledDefinition
    version: DefinitionVersion
    proven: frozenset[str]
    """The requests passed to the broker as proven (CG7, K6)."""


_CHECK_REFUSAL: Final = {
    ConnectorCheckKind.SCHEMA: ConnectorLoadRefusal.UNREADABLE,
    ConnectorCheckKind.COMPILE: ConnectorLoadRefusal.UNREADABLE,
    ConnectorCheckKind.KINDS: ConnectorLoadRefusal.KINDS_FAILED,
    ConnectorCheckKind.GUARDRAILS: ConnectorLoadRefusal.GUARDRAILS_FAILED,
}


def _refused(connector_id: str, error: DefinitionRefusedError) -> DefinitionLoadError:
    first = error.refusals[0]
    if first.reason.value == ConnectorLoadRefusal.HASH_MISMATCH.value:
        refusal = ConnectorLoadRefusal.HASH_MISMATCH
    else:
        refusal = _CHECK_REFUSAL.get(first.check, ConnectorLoadRefusal.UNREADABLE)
    return DefinitionLoadError(connector_id, first.reason.value, refusal)


def _proven_names(compiled: CompiledDefinition) -> frozenset[str]:
    """A PROD version's requests that passed the purity proof at its gate (CG7)."""
    from vibesoar_worker.connectors.replay import proven_names

    return proven_names(compiled)


def baseline_proven(compiled: CompiledDefinition) -> frozenset[str]:
    """The baseline's non-``GET`` reads and the requests of its native dry runs."""
    purity = purity_required(compiled)
    names = set(purity.non_get_reads)
    plan = compiled.connector
    if plan is not None:
        for action_id in purity.native_dry_runs:
            names.update(plan.actions[action_id].request_names())
    return frozenset(names)


def load_baseline_definition(root: Path, connector_id: str) -> LoadedDefinition:
    """Read ``root/<id>/`` (CN-011's folder rules), compile it, verify the compiled value
    as a process does before loading it (CG18). Raises ``DefinitionLoadError``."""
    if is_code_connector(connector_id):
        raise DefinitionLoadError(
            connector_id, "code_connector_only", ConnectorLoadRefusal.KINDS_FAILED
        )
    try:
        folder = read_directory(root / connector_id)
        compilation = folder.compile()
        compiled = verify_compiled(compilation.canonical_json, compilation.sha256)
    except DefinitionRefusedError as error:
        raise _refused(connector_id, error) from None
    except OSError:
        raise DefinitionLoadError(
            connector_id, "unreadable", ConnectorLoadRefusal.UNREADABLE
        ) from None
    version = DefinitionVersion(
        connector_id=connector_id,
        version=BASELINE_VERSION,
        compiled_sha256=compilation.sha256,
        content_sha256=folder.content_sha256,
    )
    return LoadedDefinition(compiled, version, baseline_proven(compiled))


class VersionedConnector(DeclarativeConnector):
    """A declarative connector that knows its definition version and notes it when it
    executes an action (CG16)."""

    def __init__(
        self,
        compiled: CompiledDefinition,
        broker: RequestBroker,
        *,
        role: ConnectorRole,
        version: DefinitionVersion,
        scripts: ScriptRunner | None = None,
    ) -> None:
        """``scripts``: the worker's sandbox runner of this version's script actions
        (CN-023's ``SandboxScriptRunner``); without it a script action is refused."""
        super().__init__(compiled, broker, role=role, scripts=scripts)
        self._version = version
        plan = compiled.connector
        self._implementations: dict[str, ConnectorImplementation] = (
            {a: i.implementation for a, i in plan.actions.items()} if plan is not None else {}
        )

    @property
    def version(self) -> DefinitionVersion:
        return self._version

    def implementation_of(self, action_id: str) -> ConnectorImplementation | None:
        return self._implementations.get(action_id)

    async def execute(
        self,
        action_id: str,
        params: ActionParams,
        *,
        dry_run: bool,
        idempotency_key: str,
    ) -> ExecutionResult:
        implementation = self._implementations.get(action_id)
        if implementation is not None:
            note_execution(self._version, implementation)
        return await super().execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )


class ConnectorNotLoadedError(PermanentConnectorError):
    """The product has no loadable definition in this process: it is not called (CG18)."""


class UnavailableConnector:
    """Stands in for a product whose definition or instance this process refused. It
    offers no action and no query, and every call fails without reaching the product."""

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


@dataclass(frozen=True)
class LoadOutcome:
    """What this process loaded for one content connector, in the shape of
    ``connector_loads`` (written from CN-021 on, when versions exist in the database)."""

    connector_id: str
    role: ConnectorRole
    status: ConnectorLoadStatus
    code: str
    """``loaded``, or the refusal code (a CN-011 reason, a broker code, ``egress_denied``)."""
    refusal: ConnectorLoadRefusal | None = None
    """Set when the definition itself was refused; ``None`` when only the instance was."""
    version: DefinitionVersion | None = None


class ConnectorLoader:
    """Builds the connectors of one process (or of one part of it) for its source."""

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
        runtime: "ActivationRuntime | None" = None,
        notebooks_dir: Path | None = None,
        notebooks: "NotebookRuntime | None" = None,
    ) -> None:
        """``egress``: the deployment's policy (default ``EgressPolicy.from_env()``, read
        when the first content connector is built). ``transport``: a test transport.
        ``runtime``: the activation runtime of ``content`` (default: the process's).
        ``notebooks_dir``: ``capabilities/`` (default ``VIBESOAR_NOTEBOOKS_BASELINE_DIR``);
        ``notebooks``: the notebook runtime of ``notebooks*`` (default: the process's).

        ``_read_transports`` holds one egress-checked transport per base URL (CG2: one per
        instance endpoint); ``_brokers`` holds, per connector, the instance key it was built
        for and the broker."""
        self.source = source
        self._secrets = secrets
        self._base_url = base_url
        self._baseline_dir = baseline_dir
        self._egress = egress
        self._policy = policy
        self._transport = transport
        self._tenant = tenant
        self._runtime = runtime
        self._notebooks_dir = notebooks_dir
        self._notebooks = notebooks
        self._code: dict[str, Connector] | None = None
        self._content_transports: dict[str, HttpTransport | str] = {}
        self._read_transports: dict[str, HttpTransport | str] = {}
        self._definitions: dict[str, LoadedDefinition | DefinitionLoadError] = {}
        self._brokers: dict[str, tuple[str, RequestBroker]] = {}
        self._outcomes: dict[tuple[str, ConnectorRole], LoadOutcome] = {}

    @classmethod
    def from_settings(
        cls, secrets: SecretsProvider, settings: LoaderSettings | None = None
    ) -> "ConnectorLoader":
        settings = settings if settings is not None else LoaderSettings()
        return cls(
            secrets,
            source=settings.connector_source,
            base_url=settings.mock_world_url,
            baseline_dir=settings.connector_baseline_dir,
            notebooks_dir=settings.notebooks_baseline_dir,
        )

    def __repr__(self) -> str:
        return f"ConnectorLoader(source={self.source.value})"

    def code_connectors(self) -> dict[str, Connector]:
        """``cyberark``, ``entra-pim`` and ``portal``: code clients of the mock world."""
        if self._code is None:
            found = connect_code(
                world_transport(
                    self._base_url, self._secrets, policy=self._policy, transport=self._transport
                ),
                tenant=self._tenant,
            )
            self._code = dict[str, Connector](found)
        return dict(self._code)

    def runtime(self) -> "ActivationRuntime":
        """The activation runtime behind ``content`` (the process's, created on first use)."""
        if self._runtime is None:
            from vibesoar_worker.connectors.activation import process_runtime

            self._runtime = process_runtime(self._secrets, base_url=self._base_url)
        return self._runtime

    def notebooks(self) -> "NotebookRuntime":
        """The notebook runtime behind ``notebooks*`` (the process's, created on first use)."""
        if self._notebooks is None:
            from vibesoar_worker.connectors import notebooks

            mode: Literal["baseline", "prod"] = (
                "prod" if self.source is ConnectorSource.NOTEBOOKS else "baseline"
            )
            directory = (
                self._notebooks_dir
                if self._notebooks_dir is not None
                else LoaderSettings().notebooks_baseline_dir
            )
            self._notebooks = notebooks.process_runtime(
                mode,
                self.notebook_broker,
                notebooks_dir=directory,
                candidate_brokers=self.candidate_broker,
                read_brokers=self.read_broker,
            )
        return self._notebooks

    def candidate_broker(
        self, compiled: CompiledDefinition, proven: frozenset[str]
    ) -> RequestBroker:
        """A read-only broker for a Bronze notebook candidate in TEST (NB-023's shadows):
        it never writes, and a non-``GET`` read counts as proven only when it is in
        ``proven`` (what the candidate's own read purity check proved, NB-025) and in the
        definition's own proof list (CG7): every other one is refused ``read_not_proven``
        (K7)."""
        found = self.notebook_broker(
            compiled, read_only=True, proven=proven & _proven_names(compiled), reads=True
        )
        if isinstance(found, str):
            raise BrokerRefusedError(compiled.id, None, BrokerRefusal.EGRESS_DENIED)
        return found

    def read_broker(self, compiled: CompiledDefinition) -> RequestBroker | str:
        """The broker of a Bronze notebook's PROD reads (NB-094): as
        :meth:`notebook_broker`, on a transport that never resends a 429 itself, so the
        sealing port resends it under the source's rate budget and counts it."""
        return self.notebook_broker(compiled, reads=True)

    def notebook_broker(
        self,
        compiled: CompiledDefinition,
        *,
        read_only: bool = False,
        proven: frozenset[str] = frozenset(),
        reads: bool = False,
    ) -> RequestBroker | str:
        """A broker for a Bronze notebook's compiled definition on this loader's instance
        (the same transport, egress and instance as its connector definition's).
        ``proven``: a read-only broker's proven requests (a candidate's, NB-025).
        ``reads``: the transport of the Bronze reads, which waits out no ``Retry-After``
        itself (the sealing port does, under the rate budget, NB-094)."""
        try:
            instance = resolve_instance(compiled.id, base_url=self._base_url, tenant=self._tenant)
        except InstanceNotConfiguredError:
            return NOT_CONFIGURED
        except ValueError:
            return "instance_invalid"
        transport = self._transport_for_content(instance.base_url, reads=reads)
        if isinstance(transport, str):
            return transport
        proven = (
            proven & _proven_names(compiled)
            if read_only
            else baseline_proven(compiled)
            if self.source is ConnectorSource.NOTEBOOKS_BASELINE
            else _proven_names(compiled)
        )
        try:
            return RequestBroker(
                instance,
                compiled,
                self._secrets,
                transport,
                proven=proven,
                read_only=read_only,
            )
        except BrokerRefusedError as error:
            return error.code.value
        except ValueError:
            return "instance_invalid"

    def _one(self, connector_id: str, role: ConnectorRole) -> Connector:
        if is_code_connector(connector_id):
            return self.code_connectors()[connector_id]
        if self.source in NOTEBOOK_SOURCES:
            return self._notebook(connector_id, role)
        if self.source is ConnectorSource.CONTENT:
            return self.runtime().connector(connector_id, role)
        return self._content(connector_id, role)

    def _notebook(self, connector_id: str, role: ConnectorRole) -> Connector:
        """The product's connector of its definition, its reads on Bronze notebooks."""
        from vibesoar_worker.connectors.notebooks import NotebookConnector

        runtime = self.notebooks()
        if self.source is ConnectorSource.NOTEBOOKS:
            content = self.runtime()
            base: Connector = content.connector(connector_id, role)

            def compiled() -> CompiledDefinition | None:
                loaded = content.slot(connector_id).loaded
                return loaded.compiled if loaded is not None else None

            def stopped() -> bool:
                return content.slot(connector_id).stopped

            def intake_reads() -> bool:
                found = compiled()
                return role is ConnectorRole.SOURCE or found is None or found.source is None

            return NotebookConnector(
                runtime,
                base,
                connector_id,
                base_compiled=compiled,
                stopped=stopped,
                intake_reads=intake_reads,
            )
        base = self._content(connector_id, role)
        if connector_id not in runtime.sources():
            return base
        definition = self._definitions.get(connector_id)
        fixed = definition.compiled if isinstance(definition, LoadedDefinition) else None
        reads = role is ConnectorRole.SOURCE or fixed is None or fixed.source is None
        return NotebookConnector(
            runtime, base, connector_id, base_compiled=lambda: fixed, intake_reads=lambda: reads
        )

    def optional(self, connector_id: str) -> Connector:
        """An optional definition's connector (``OPTIONAL_CONNECTORS``, AN-034): the content
        runtime's active version under ``content`` and ``notebooks`` (never a kernel
        bridge, never an Act notebook), the shipped definition under the baselines.
        ``KeyError`` for any other id."""
        if connector_id not in OPTIONAL_CONNECTORS:
            msg = f"{connector_id} is not an optional connector"
            raise KeyError(msg)
        if self.source in (ConnectorSource.CONTENT, ConnectorSource.NOTEBOOKS):
            return self.runtime().connector(connector_id, ConnectorRole.CONNECTOR)
        return self._content(connector_id, ConnectorRole.CONNECTOR)

    def suite(self) -> list[Connector]:
        """The action and context products, in ``MockSuite`` order."""
        return [self._one(cid, ConnectorRole.CONNECTOR) for cid in SUITE_IDS]

    def sources(self) -> list[Connector]:
        """The signal sources, in ``SourceSuite`` order."""
        return [self._one(cid, ConnectorRole.SOURCE) for cid in SOURCE_ORDER]

    def outcomes(self) -> list[LoadOutcome]:
        """``content-baseline``: one outcome per content connector and role built so far,
        sorted (``content`` writes ``connector_loads`` instead)."""
        return [self._outcomes[key] for key in sorted(self._outcomes)]

    def executes_act_notebooks(self) -> bool:
        """``notebooks``: an action with an Act notebook in PROD executes through it
        (NB-050), and a run is planned on that version (NB-050b)."""
        return self.source is ConnectorSource.NOTEBOOKS

    def version_of(self, connector_id: str) -> DefinitionVersion | None:
        """The loaded version of ``connector_id``'s actions (the ``connector`` role);
        ``None`` for a code connector or a refused one."""
        if self.source in (ConnectorSource.CONTENT, ConnectorSource.NOTEBOOKS):
            return (
                None if is_code_connector(connector_id) else self.runtime().version_of(connector_id)
            )
        outcome = self._outcomes.get((connector_id, ConnectorRole.CONNECTOR))
        return outcome.version if outcome is not None else None

    def _definition(self, connector_id: str) -> LoadedDefinition | DefinitionLoadError:
        found = self._definitions.get(connector_id)
        if found is None:
            try:
                found = load_baseline_definition(self._baseline_dir, connector_id)
            except DefinitionLoadError as error:
                found = error
            self._definitions[connector_id] = found
        return found

    def _transport_for_content(
        self, base_url: str | None = None, *, reads: bool = False
    ) -> HttpTransport | str:
        """One transport per base URL of this loader's content products (the mock world's
        by default, an instance's own endpoint from the ``connectors`` domain, FT-061),
        under the egress policy; or the refusal code when the deployment does not allow
        the instance (CG2). ``reads``: the Bronze reads' own transport
        (:class:`ReadTransport`, NB-094), which raises a 429 at once, with or without
        ``Retry-After``: the sealing port resends it under the rate budget, so no resend
        escapes the budget. Actions, health and describe keep the other transport."""
        url = self._base_url if base_url is None else base_url
        cache = self._read_transports if reads else self._content_transports
        found = cache.get(url)
        if found is None:
            kind = ReadTransport if reads else HttpTransport
            world = url == self._base_url
            try:
                egress = self._egress if self._egress is not None else EgressPolicy.from_env()
                found = kind(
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
            cache[url] = found
        return found

    def _broker(self, loaded: LoadedDefinition, instance: ConnectorInstance) -> RequestBroker | str:
        """The connector's broker on ``instance`` (the version in force), built again when
        the ``connectors`` domain changed the instance; or a refusal code."""
        connector_id = loaded.compiled.id
        key = instance_key(instance)
        cached = self._brokers.get(connector_id)
        if cached is not None and cached[0] == key:
            return cached[1]
        transport = self._transport_for_content(instance.base_url)
        if isinstance(transport, str):
            return transport
        broker = RequestBroker(
            instance, loaded.compiled, self._secrets, transport, proven=loaded.proven
        )
        self._brokers[connector_id] = (key, broker)
        return broker

    def _content(self, connector_id: str, role: ConnectorRole) -> Connector:
        loaded = self._definition(connector_id)
        if isinstance(loaded, DefinitionLoadError):
            return self._refuse(connector_id, role, loaded.code, loaded.refusal)
        try:
            instance = resolve_instance(connector_id, base_url=self._base_url, tenant=self._tenant)
        except InstanceNotConfiguredError:
            return self._refuse(connector_id, role, NOT_CONFIGURED, None)
        except ValueError:
            return self._refuse(connector_id, role, "instance_invalid", None)
        try:
            broker = self._broker(loaded, instance)
            if isinstance(broker, str):
                return self._refuse(connector_id, role, broker, None)
            connector = VersionedConnector(
                loaded.compiled,
                broker,
                role=role,
                version=loaded.version,
            )
        except BrokerRefusedError as error:
            refusal = (
                None if error.code.value == "egress_denied" else ConnectorLoadRefusal.KINDS_FAILED
            )
            return self._refuse(connector_id, role, error.code.value, refusal)
        except ValueError:
            return self._refuse(connector_id, role, "instance_invalid", None)
        if (connector_id, role) not in self._outcomes:
            self._outcomes[connector_id, role] = LoadOutcome(
                connector_id, role, ConnectorLoadStatus.LOADED, "loaded", version=loaded.version
            )
            log.info(
                "connector.loaded",
                connector=connector_id,
                version=loaded.version.version,
                compiled_sha256=loaded.version.compiled_sha256,
                role=role.value,
            )
        return connector

    def _refuse(
        self,
        connector_id: str,
        role: ConnectorRole,
        code: str,
        refusal: ConnectorLoadRefusal | None,
    ) -> UnavailableConnector:
        if (connector_id, role) not in self._outcomes:
            self._outcomes[connector_id, role] = LoadOutcome(
                connector_id, role, ConnectorLoadStatus.REFUSED, code, refusal
            )
            log.warning(
                "connector.load_refused",
                connector=connector_id,
                role=role.value,
                code=code,
                refusal=refusal.value if refusal is not None else None,
            )
        return UnavailableConnector(connector_id, code)


__all__ = [
    "DEFAULT_BASELINE_DIR",
    "DEFAULT_NOTEBOOKS_DIR",
    "NOTEBOOK_SOURCES",
    "SOURCE_ORDER",
    "SUITE_IDS",
    "WORLD_USER_AGENT",
    "ConnectorLoader",
    "ConnectorNotLoadedError",
    "ConnectorSource",
    "DefinitionLoadError",
    "LoadOutcome",
    "LoadedDefinition",
    "LoaderSettings",
    "UnavailableConnector",
    "VersionedConnector",
    "baseline_proven",
    "load_baseline_definition",
]
