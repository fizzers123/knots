"""The API calls the kernel host (NB-022, ADR 0021 section 4, ND6, ND7, ADR 0018 K4).

``VIBESOAR_CONNECTOR_SOURCE=notebooks`` or ``notebooks-baseline``: every content product
the API calls is a :class:`KernelBridgeConnector`. The API never runs a kernel, a sandbox
or a process (K4): a query of a source whose requests notebook is in PROD becomes a
``tick`` kernel call (``vibesoar_layers.calls``) to ``requests:<source>``, which the
worker holding that kernel's lease answers (NB-014). Everything else stays where it is:

- ``health`` is the declared request the broker sends directly, without a notebook (ND7):
  the topology probe and ``/readyz`` never wait on a kernel;
- ``describe`` and ``execute`` stay on the source's connector definition until its Act
  notebooks exist (NB-050): the catalog, the risk classes and the approvals do not move;
- ``fetch_inventory`` and ``fetch_events`` stay on the definition too: a tick of an intake
  kernel belongs to the intake that commits its cursor and the outcomes of its sealed
  items (ND5, NB-021); an API read there would leave sealed items without an outcome;
- ``cyberark`` and ``entra-pim`` never get a bridge (K3, CG19), and a ``tier0`` query kind
  is never answered by a notebook.

**No fallback.** A source with a requests notebook in PROD is asked only through its
kernel. A call that finds no live lease holder fails at once, one that is not answered in
time expires; both fail as ``connector_unavailable (kernel_unavailable)`` (a retryable
``ConnectorUnavailableError``), so the caller degrades one section (NFR-12). A source
without a requests notebook in PROD keeps its definition, as with ``content``.

**The scope of a call.** The API's transactions on ``kernel_calls`` are never in system
scope: the clearance is the call's classification (``confidential``), no ticket grants,
so the transaction may insert its pending call and read back exactly that call (migration
0027). The lease check reads ``kernel_leases`` only.

**Validation.** The answer crosses a process boundary: the tick is parsed with Pydantic,
the query params are checked against the kind's params model before the call, and every
record against the kind's result model after it (CG8), cut at ``maxItems``. Log lines and
errors carry kernel ids, call ids, query kinds, counts and codes, never params or records.
"""

import asyncio
import re
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Final, Literal, Protocol
from uuid import UUID

import structlog
from knots.connector.protocol import UNAVAILABLE_CODES
from prometheus_client import Counter
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from pydantic import JsonValue as PydanticJson
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ActionParams,
    Connector,
    ConnectorDescription,
    ConnectorEvent,
    ConnectorUnavailableError,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    PermanentConnectorError,
    QueryResult,
)
from vibesoar_connector_sdk.broker import BrokerRefusal, BrokerRefusedError, BrokerResponseError
from vibesoar_connector_sdk.content import (
    DEFAULT_KINDS,
    DefinitionRefusedError,
    KindRegistry,
    verify_compiled,
)
from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_connector_sdk.content.notebooks import NotebookRefusedError as FolderRefusedError
from vibesoar_connector_sdk.content.notebooks import kinds_for
from vibesoar_connector_sdk.kinds import QueryKind
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import CONNECTOR_IN_PROD_STATUSES
from vibesoar_contracts.enums import Capability, Classification
from vibesoar_contracts.notebooks import (
    KIND_FOLDERS,
    KIND_PREFIXES,
    REQUESTS_SUFFIX,
    NotebookKind,
    kind_of_stem,
    notebook_id,
)
from vibesoar_db import models as db
from vibesoar_layers.calls import (
    ANSWERS_CHANNEL,
    LEASE_TTL,
    CallClient,
    CallRefusedError,
    CallResult,
    CallStatus,
    Notifications,
    listen_connect,
)

log = structlog.get_logger("vibesoar.api.kernel_bridge")

TICK_OPERATION: Final = "tick"
"""The kernel call operation the host serves (``vibesoar_worker.kernels.host``)."""
QUERY_OPERATION: Final = "query"
"""``knots.protocol.TickOperation.QUERY``: a requests kernel answers one query kind."""
KERNEL_PREFIX: Final = "requests:"
STORAGE_SEPARATOR: Final = "--"
"""``<capability>--<stem>``: a request notebook's ``connector_versions`` id (NB-015)."""
CALL_CLASSIFICATION: Final = Classification.CONFIDENTIAL
"""The classification of the API's calls: who may read one back from the table. The
answers hold business data (devices, users, rules), never more than the API itself may
see; the API's transaction is cleared for exactly this, never for system scope."""

KERNEL_UNAVAILABLE: Final = "kernel_unavailable"
KERNEL_BUSY: Final = "kernel_busy"
KERNEL_STOPPED: Final = "kernel_stopped"
NOTEBOOK_INVALID: Final = "notebook_invalid"
ANSWER_MISSING: Final = "answer_missing"
STOPPED: Final = "connector_stopped"
KEPT_CODES: Final = frozenset({KERNEL_BUSY, KERNEL_STOPPED})
"""Host codes a caller sees as they are; every other way a call can fail (no holder, the
deadline, a lost kernel or lease, a refused operation, a broken answer, the database) is
``kernel_unavailable``."""
CODE: Final = re.compile(r"^[a-z][a-z0-9_]{0,59}$")

CALL_SCOPE_SQL: Final = text(
    "SELECT set_config('vibesoar.max_classification', :clearance, true), "
    "set_config('vibesoar.ticket_grants', '', true), "
    "set_config('vibesoar.system_scope', '', true)"
)
HOLDER_SQL: Final = text(
    "SELECT holder FROM kernel_leases WHERE kernel_id = :kernel_id "
    "AND heartbeat_at > now() - make_interval(secs => :ttl)"
)
"""A live lease holder (the worker's ``lease.holder_of``; the API does not import it)."""

CALLS: Final = Counter(
    "knots_api_kernel_calls",
    "Kernel calls of the API process, by source and outcome",
    ["source", "outcome"],
)


class BridgeSettings(BaseSettings):
    """``VIBESOAR_CONNECTOR_KERNEL_*``: the API's side of the kernel calls."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CONNECTOR_KERNEL_", env_file=".env", extra="ignore", frozen=True
    )

    call_seconds: float = Field(default=8.0, gt=0, le=600)
    """The deadline of one query call. Below the runner's 10 s, so an unanswered call
    expires in the table and fails as ``kernel_unavailable`` before the runner cuts it."""
    catalog_seconds: float = Field(default=5.0, gt=0, le=60)
    """How long the PROD requests notebooks read from the database are reused (the
    activation poll's 5 s)."""
    listen: bool = True
    """Wake on ``NOTIFY knots_kernel_answers`` (else the client polls every 0.2 s)."""


class KernelUnavailableError(ConnectorUnavailableError):
    """The kernel could not answer: ``<source>: connector_unavailable (<code>)``. Retryable,
    so the runner's breaker counts it and the caller degrades its one section (NFR-12)."""

    def __init__(self, source_id: str, code: str) -> None:
        self.source_id = source_id
        self.code = code if CODE.fullmatch(code) else KERNEL_UNAVAILABLE
        super().__init__(f"{source_id}: connector_unavailable ({self.code})")


class NotebookUnavailableError(PermanentConnectorError):
    """The source's requests notebook cannot be used (it does not verify), or the source is
    stopped: ``<source>: connector_unavailable (<code>)``. Nothing was asked."""

    def __init__(self, source_id: str, code: str) -> None:
        self.source_id = source_id
        self.code = code
        super().__init__(f"{source_id}: connector_unavailable ({code})")


class NotebookRefusedError(PermanentConnectorError):
    """The notebook's tick failed with a guardrail or a product refusal (its code only)."""

    def __init__(self, source_id: str, code: str) -> None:
        self.source_id = source_id
        self.code = code if CODE.fullmatch(code) else "notebook_error"
        super().__init__(f"{source_id}: query refused ({self.code})")


class ProductUnavailableError(ConnectorUnavailableError):
    """The notebook ran, but the product did not answer (a broker ``Unavailable`` code)."""

    def __init__(self, source_id: str, code: str) -> None:
        self.source_id = source_id
        self.code = code
        super().__init__(f"{source_id}: query unavailable ({code})")


@dataclass(frozen=True)
class Route:
    """A source whose requests notebook is in PROD: its kernel and the kinds it answers."""

    source_id: str
    notebook_id: str
    version: int
    kinds: Mapping[str, QueryKind]
    """By query name (``device``): the kind whose params and result models apply."""

    @property
    def kernel_id(self) -> str:
        return f"{KERNEL_PREFIX}{self.source_id}"


@dataclass(frozen=True)
class RouteRefused:
    """A requests notebook exists for the source but cannot be used: fail closed (CG18)."""

    source_id: str
    code: str = NOTEBOOK_INVALID


class RequestsCatalog(Protocol):
    """Which sources answer their queries through a kernel."""

    async def route(self, source_id: str) -> Route | RouteRefused | None:
        """``None``: no requests notebook in PROD; the definition answers, as today."""
        ...


def requests_stem(source_id: str) -> str:
    return f"{KIND_PREFIXES[NotebookKind.BRONZE_REQUESTS]}{source_id}{REQUESTS_SUFFIX}"


def requests_source(stem: str) -> str | None:
    """The source of a ``bronze-<source>-requests`` stem, else ``None``."""
    if kind_of_stem(stem) is not NotebookKind.BRONZE_REQUESTS:
        return None
    return stem[len(KIND_PREFIXES[NotebookKind.BRONZE_REQUESTS]) : -len(REQUESTS_SUFFIX)]


def resolve_kinds(compiled: CompiledDefinition, kinds: KindRegistry) -> dict[str, QueryKind]:
    """The query kind of each query name the compiled requests notebook answers, among the
    notebook's narrowed kinds (``kinds_for``). An ambiguous name and a ``tier0`` kind are
    left out: never answered by a notebook (K3, CG19)."""
    plan = compiled.connector
    found: dict[str, QueryKind] = {}
    for name in plan.queries if plan is not None else {}:
        candidates = [k for k in kinds.queries.values() if k.name == name]
        if len(candidates) == 1 and not candidates[0].tier0:
            found[name] = candidates[0]
    return found


def source_namespaces(source_id: str) -> frozenset[str]:
    """The action namespaces a requests notebook's query kinds resolve with while its
    source has no Act notebook (NB-015's ``NAMESPACES``, the sync's own)."""
    from vibesoar_api.notebooks.content import NAMESPACES

    return NAMESPACES.get(source_id, frozenset())


type Sessions = Callable[[], AbstractAsyncContextManager[AsyncSession]]


@dataclass
class _Cached:
    at: float
    routes: dict[str, Route | RouteRefused]


class DatabaseRequestsCatalog:
    """``notebooks``: a source's requests notebook is in PROD when its ``connector_versions``
    row (``<capability>--bronze-<source>-requests``) is ``in_prod`` or ``degraded`` (NB-015).
    Its compiled value is verified again (hash, structure, kinds, guardrails) before its
    kinds are trusted; one that does not verify makes the source's queries unavailable."""

    def __init__(self, sessions: Sessions, settings: BridgeSettings | None = None) -> None:
        self._sessions = sessions
        self._settings = settings if settings is not None else BridgeSettings()
        self._cached: _Cached | None = None
        self._verified: dict[tuple[str, str], dict[str, QueryKind] | None] = {}
        self._lock: asyncio.Lock | None = None

    def __repr__(self) -> str:
        return "DatabaseRequestsCatalog()"

    async def route(self, source_id: str) -> Route | RouteRefused | None:
        return (await self.routes()).get(source_id)

    async def routes(self) -> dict[str, Route | RouteRefused]:
        now = asyncio.get_running_loop().time()
        cached = self._cached
        if cached is not None and now - cached.at < self._settings.catalog_seconds:
            return cached.routes
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            cached = self._cached
            if cached is not None and now - cached.at < self._settings.catalog_seconds:
                return cached.routes
            routes = await self._read()
            self._cached = _Cached(asyncio.get_running_loop().time(), routes)
            return routes

    def forget(self) -> None:
        """Read the table again on the next call (tests, a promotion seen elsewhere)."""
        self._cached = None

    async def _read(self) -> dict[str, Route | RouteRefused]:
        """The rows are ordered by version, so the newest version in PROD wins."""
        pattern = f"%{STORAGE_SEPARATOR}{requests_stem('%')}"
        async with self._sessions() as session:
            rows = (
                await session.execute(
                    select(db.ConnectorVersion)
                    .where(
                        db.ConnectorVersion.connector_id.like(pattern),
                        db.ConnectorVersion.status.in_(sorted(CONNECTOR_IN_PROD_STATUSES)),
                    )
                    .order_by(db.ConnectorVersion.connector_id, db.ConnectorVersion.version)
                )
            ).scalars()
            routes: dict[str, Route | RouteRefused] = {}
            for row in rows:
                parsed = _storage(row.connector_id)
                if parsed is None:
                    continue
                capability, stem, source_id = parsed
                kinds = self._kinds(row, source_id)
                routes[source_id] = (
                    RouteRefused(source_id)
                    if kinds is None
                    else Route(source_id, notebook_id(capability, stem), row.version, kinds)
                )
            await session.rollback()
        return routes

    def _kinds(self, row: db.ConnectorVersion, source_id: str) -> dict[str, QueryKind] | None:
        sha256 = row.compiled_sha256 or ""
        key = (row.connector_id, sha256)
        if key not in self._verified:
            self._verified[key] = _verify(row, source_id)
            if self._verified[key] is None:
                log.warning(
                    "kernel_bridge.notebook_refused",
                    notebook=row.connector_id,
                    version=row.version,
                    code=NOTEBOOK_INVALID,
                )
        return self._verified[key]


def _storage(connector_id: str) -> tuple[Capability, str, str] | None:
    head, separator, stem = connector_id.partition(STORAGE_SEPARATOR)
    if not separator:
        return None
    try:
        capability = Capability(head)
    except ValueError:
        return None
    source_id = requests_source(stem)
    return (capability, stem, source_id) if source_id else None


def _verify(row: db.ConnectorVersion, source_id: str) -> dict[str, QueryKind] | None:
    from vibesoar_api.connector_runtime.activation import canonical

    data = canonical(row)
    if data is None or not row.compiled_sha256:
        return None
    kinds = kinds_for(source_namespaces(source_id), DEFAULT_KINDS)
    try:
        compiled = verify_compiled(data, row.compiled_sha256, kinds=kinds)
    except DefinitionRefusedError:
        return None
    if compiled.id != source_id or compiled.connector is None:
        return None
    return resolve_kinds(compiled, kinds)


class DirectoryRequestsCatalog:
    """``notebooks-baseline``: the requests notebooks of the shipped ``capabilities/``
    (``VIBESOAR_NOTEBOOKS_BASELINE_DIR``), as ``content-baseline`` reads ``connectors/``.
    Each capability folder passes NB-011's folder rules and compiler; a requests notebook
    the folder refuses makes its source's queries unavailable (CG18). Version 1."""

    def __init__(self, root: Path) -> None:
        self._root = root
        self._routes: dict[str, Route | RouteRefused] | None = None

    def __repr__(self) -> str:
        return "DirectoryRequestsCatalog()"

    async def route(self, source_id: str) -> Route | RouteRefused | None:
        return self.routes().get(source_id)

    def routes(self) -> dict[str, Route | RouteRefused]:
        if self._routes is None:
            self._routes = self._read()
        return self._routes

    def _read(self) -> dict[str, Route | RouteRefused]:
        from vibesoar_api.notebooks.content import NAMESPACES

        routes: dict[str, Route | RouteRefused] = {}
        folders = (
            sorted(p for p in self._root.iterdir() if (p / "capability.yaml").is_file())
            if self._root.is_dir()
            else []
        )
        if not folders:
            log.warning("kernel_bridge.baseline_missing", folders=0)
        for directory in folders:
            for stem in _requests_stems(directory):
                source_id = requests_source(stem)
                if source_id:
                    routes[source_id] = RouteRefused(source_id)
            try:
                folder = read_capability_directory(directory, report_unreadable=True)
                compilation = folder.compile(namespaces=NAMESPACES)
            except FolderRefusedError:
                log.warning("kernel_bridge.folder_refused", capability=directory.name)
                continue
            for entry in folder.unavailable:
                log.warning("kernel_bridge.file_unreadable", path=entry.path, reason=entry.reason)
            for stem, compiled in compilation.notebooks.items():
                source_id = requests_source(stem)
                value = compiled.compiled
                if (
                    source_id is None
                    or value is None
                    or compiled.kind is not (NotebookKind.BRONZE_REQUESTS)
                ):
                    continue
                routes[source_id] = Route(
                    source_id,
                    compiled.notebook_id,
                    1,
                    resolve_kinds(value, compiled.kinds),
                )
        refused = sorted(s for s, r in routes.items() if isinstance(r, RouteRefused))
        if refused:
            log.warning("kernel_bridge.notebooks_refused", sources=refused, code=NOTEBOOK_INVALID)
        return routes


def _requests_stems(directory: Path) -> list[str]:
    """The requests notebooks of a shipped capability folder, where ``layout`` places them
    (``bronze/bronze-<source>-requests.ipynb``, FT-012)."""
    pattern = f"{KIND_FOLDERS[NotebookKind.BRONZE_REQUESTS]}/*.ipynb"
    return sorted(p.stem for p in directory.glob(pattern) if requests_source(p.stem) is not None)


class _WireModel(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True, frozen=True)


class WireError(_WireModel):
    type: str = Field(max_length=81)
    cell: int | None = None
    line: int | None = None
    code: str = Field(pattern=r"^[a-z][a-z0-9_]{0,59}$")


class WireAnswer(_WireModel):
    records: list[dict[str, PydanticJson]] = Field(max_length=10_000)
    refs: list[str] = Field(default_factory=list, max_length=64)
    truncated: bool = False


class WireTick(_WireModel):
    """``vibesoar_worker.kernels.tick.TickOutcome.to_json`` (what the API reads of it)."""

    status: Literal["done", "failed", "not_run"]
    code: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_]{0,59}$")
    error: WireError | None = None
    answer: WireAnswer | None = None


@dataclass(frozen=True)
class KernelAnswer:
    """A query answered by a requests notebook: the records, the sealed item ids it cites
    (ND8; ids only, for lineage, NB-024) and the call."""

    result: QueryResult
    refs: tuple[str, ...]
    call_id: UUID
    notebook_id: str
    version: int


def tick_params(kind: str, params: Mapping[str, JsonValue]) -> dict[str, PydanticJson]:
    """The params of a ``tick`` kernel call for one query (``TickRequest.to_json``)."""
    query: dict[str, PydanticJson] = {"kind": kind, "params": dict(params)}
    return {"operation": QUERY_OPERATION, "since": None, "query": query}


class QueryTicks(Protocol):
    """Submits a query tick to a kernel and waits for the call's final status."""

    async def query(
        self,
        kernel_id: str,
        params: Mapping[str, PydanticJson],
        timeout: float,  # noqa: ASYNC109 - the call's deadline, stored in its row
    ) -> CallResult | str:
        """The call's result, or the code of why it was never submitted."""
        ...


def call_scope(
    clearance: Classification = CALL_CLASSIFICATION,
) -> Callable[[AsyncSession], Awaitable[None]]:
    """The API's transaction on ``kernel_calls``: cleared for the call, never system scope."""

    async def scope(session: AsyncSession) -> None:
        await session.execute(CALL_SCOPE_SQL, {"clearance": clearance.value})

    return scope


class KernelClient:
    """The API process's kernel calls (one per process): a live lease holder first, then
    ``CallClient.submit`` in the call scope. Database errors become ``kernel_unavailable``."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        *,
        process: str,
        answers: Callable[[], Notifications] | None = None,
    ) -> None:
        self._sessions = sessions
        self._process = process
        self._answers = answers
        self._listener: Notifications | None = None
        self._listener_loop: asyncio.AbstractEventLoop | None = None
        self._clients: dict[int, CallClient] = {}
        self._scope = call_scope()

    def __repr__(self) -> str:
        return f"KernelClient(process={self._process})"

    @property
    def process(self) -> str:
        return self._process

    async def _client(self) -> CallClient:
        """A ``CallClient`` woken by this event loop's ``LISTEN`` connection, if any."""
        loop = asyncio.get_running_loop()
        if self._answers is not None and self._listener_loop is not loop:
            self._listener = self._answers()
            self._listener_loop = loop
            await self._listener.start()
            self._clients.clear()
        client = self._clients.get(id(loop))
        if client is None:
            client = CallClient(self._sessions, process=self._process, answers=self._listener)
            self._clients = {id(loop): client}
        return client

    async def holder(self, kernel_id: str) -> str | None:
        async with self._sessions() as session, session.begin():
            await self._scope(session)
            row = (
                await session.execute(
                    HOLDER_SQL, {"kernel_id": kernel_id, "ttl": LEASE_TTL.total_seconds()}
                )
            ).one_or_none()
        return None if row is None else str(row[0])

    async def query(
        self,
        kernel_id: str,
        params: Mapping[str, PydanticJson],
        timeout: float,  # noqa: ASYNC109 - the call's deadline, stored in its row
    ) -> CallResult | str:
        try:
            if await self.holder(kernel_id) is None:
                return KERNEL_UNAVAILABLE
            client = await self._client()
            return await client.submit(
                kernel_id,
                TICK_OPERATION,
                params,
                timeout,
                classification=CALL_CLASSIFICATION,
                scope=self._scope,
            )
        except CallRefusedError as error:
            return error.code.value
        except (SQLAlchemyError, OSError) as error:
            log.warning(
                "kernel_bridge.call_failed", kernel_id=kernel_id, error=type(error).__name__
            )
            return KERNEL_UNAVAILABLE

    async def aclose(self) -> None:
        listener, self._listener = self._listener, None
        self._listener_loop = None
        self._clients.clear()
        if listener is not None:
            await listener.stop()


_client: QueryTicks | None = None


def process_client(settings: BridgeSettings | None = None) -> QueryTicks:
    """The API process's client on its engine (created on first use)."""
    global _client
    if _client is None:
        from vibesoar_api.connector_runtime.activation import (
            ActivationSettings,
            process_instance,
        )
        from vibesoar_api.kernel.db import get_engine

        engine = get_engine()
        listen = (settings if settings is not None else BridgeSettings()).listen
        _client = KernelClient(
            async_sessionmaker(engine, expire_on_commit=False),
            process=process_instance(ActivationSettings().process_instance),
            answers=(lambda: Notifications(listen_connect(engine), ANSWERS_CHANNEL))
            if listen
            else None,
        )
    return _client


def install_client(client: QueryTicks | None) -> None:
    """Set (or reset) the process's client; for tests."""
    global _client
    _client = client


Gate = Callable[[], Awaitable[str | None]]
"""A refusal code before any call (``connector_stopped``: the source's emergency stop)."""


async def _open() -> str | None:
    return None


@dataclass
class _Last:
    refs: tuple[str, ...] = ()
    call_id: UUID | None = None


@dataclass
class _Stats:
    answered: int = 0
    failed: int = 0
    last: _Last = field(default_factory=_Last)


class KernelBridgeConnector:
    """The ``Connector`` of one content product with ``notebooks``: its queries through
    the kernel of its requests notebook, everything else on its definition (see the module
    docstring). Always called through a ``ConnectorRunner``."""

    def __init__(
        self,
        definition: Connector,
        *,
        source_id: str,
        catalog: RequestsCatalog,
        client: Callable[[], QueryTicks],
        gate: Gate = _open,
        settings: BridgeSettings | None = None,
    ) -> None:
        self._definition = definition
        self._id = source_id
        self._catalog = catalog
        self._client = client
        self._gate = gate
        self._settings = settings if settings is not None else BridgeSettings()
        self.stats = _Stats()

    def __repr__(self) -> str:
        return f"KernelBridgeConnector({self._id!r}, process=api)"

    @property
    def connector_id(self) -> str:
        return self._id

    @property
    def definition(self) -> Connector:
        return self._definition

    async def describe(self) -> ConnectorDescription:
        return await self._definition.describe()

    async def health(self) -> HealthReport:
        """The declared ``health`` request, sent by the broker directly (ND7)."""
        return await self._definition.health()

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        return await self._definition.fetch_events(since)

    async def fetch_inventory(self) -> list[InventoryItem]:
        return await self._definition.fetch_inventory()

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        return await self._definition.execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        route = await self._catalog.route(self._id)
        if route is None:
            return await self._definition.query(kind, params)
        return (await self._answer(route, kind, params)).result

    async def query_answered(self, kind: str, params: Mapping[str, JsonValue]) -> KernelAnswer:
        """``query`` through the kernel with the cited sealed item ids (NB-024's lineage).
        Refused (``not_offered``) for a source that has no requests notebook in PROD."""
        route = await self._catalog.route(self._id)
        if route is None:
            raise BrokerRefusedError(self._id, None, BrokerRefusal.NOT_OFFERED)
        return await self._answer(route, kind, params)

    async def _answer(
        self, route: Route | RouteRefused, kind: str, params: Mapping[str, JsonValue]
    ) -> KernelAnswer:
        if isinstance(route, RouteRefused):
            raise NotebookUnavailableError(self._id, route.code)
        stopped = await self._gate()
        if stopped is not None:
            raise NotebookUnavailableError(self._id, stopped)
        query_kind = route.kinds.get(kind)
        if query_kind is None:
            raise BrokerRefusedError(self._id, None, BrokerRefusal.NOT_OFFERED)
        try:
            query_kind.params_model.model_validate(dict(params))
        except ValidationError:
            raise BrokerRefusedError(self._id, kind, BrokerRefusal.PARAMS_REFUSED) from None
        outcome = await self._client().query(
            route.kernel_id, tick_params(kind, params), self._settings.call_seconds
        )
        try:
            answer = self._read(route, kind, query_kind, outcome)
        except Exception as error:
            self.stats.failed += 1
            CALLS.labels(self._id, getattr(error, "code", type(error).__name__)).inc()
            raise
        self.stats.answered += 1
        self.stats.last = _Last(answer.refs, answer.call_id)
        CALLS.labels(self._id, "answered").inc()
        return answer

    def _read(
        self, route: Route, kind: str, query_kind: QueryKind, outcome: CallResult | str
    ) -> KernelAnswer:
        if isinstance(outcome, str):
            self._log(route, kind, None, outcome)
            refused_before_sent = outcome != KERNEL_UNAVAILABLE and outcome not in KEPT_CODES
            if refused_before_sent:
                raise NotebookRefusedError(self._id, outcome)
            raise KernelUnavailableError(self._id, outcome)
        if outcome.status is not CallStatus.ANSWERED or outcome.answer is None:
            code = outcome.error_code if outcome.status is CallStatus.FAILED else None
            self._log(route, kind, outcome.call_id, code or outcome.status.value)
            raise KernelUnavailableError(self._id, _kept(code))
        try:
            tick = WireTick.model_validate(outcome.answer.get("tick"))
        except ValidationError:
            self._log(route, kind, outcome.call_id, "answer_invalid")
            raise KernelUnavailableError(self._id, KERNEL_UNAVAILABLE) from None
        if tick.status == "not_run":
            self._log(route, kind, outcome.call_id, tick.code or "not_run")
            raise KernelUnavailableError(self._id, _kept(tick.code))
        if tick.status == "failed":
            code = tick.error.code if tick.error is not None else "notebook_error"
            self._log(route, kind, outcome.call_id, code)
            if code in UNAVAILABLE_CODES:
                raise ProductUnavailableError(self._id, code)
            raise NotebookRefusedError(self._id, code)
        if tick.answer is None:
            self._log(route, kind, outcome.call_id, ANSWER_MISSING)
            raise NotebookRefusedError(self._id, ANSWER_MISSING)
        records = [_json_object(r) for r in tick.answer.records]
        result_model = query_kind.result_model
        if result_model is not None:
            for record in records:
                try:
                    result_model.model_validate(record)
                except ValidationError as error:
                    loc = error.errors(include_input=False, include_url=False)[0]["loc"]
                    self._log(route, kind, outcome.call_id, "record_invalid")
                    raise BrokerResponseError(
                        self._id, kind, BrokerRefusal.RECORD_INVALID, str(loc[0]) if loc else None
                    ) from None
        truncated = tick.answer.truncated or len(records) > query_kind.max_items
        result = QueryResult(kind=kind, items=records[: query_kind.max_items], truncated=truncated)
        log.info(
            "kernel_bridge.answered",
            kernel_id=route.kernel_id,
            call_id=str(outcome.call_id),
            kind=kind,
            items=len(result.items),
            refs=len(outcome.refs),
            notebook=route.notebook_id,
            version=route.version,
        )
        return KernelAnswer(
            result, tuple(outcome.refs), outcome.call_id, route.notebook_id, route.version
        )

    def _log(self, route: Route, kind: str, call_id: UUID | None, code: str) -> None:
        log.warning(
            "kernel_bridge.not_answered",
            kernel_id=route.kernel_id,
            call_id=str(call_id) if call_id is not None else None,
            kind=kind,
            code=code if CODE.fullmatch(code) else "invalid_code",
        )


def _kept(code: str | None) -> str:
    return code if code in KEPT_CODES else KERNEL_UNAVAILABLE


def _json_object(value: Mapping[str, PydanticJson]) -> dict[str, JsonValue]:
    """A record of the answer as the contracts' JSON type (both are JSON values)."""
    return {key: _json(item) for key, item in value.items()}


def _json(value: PydanticJson) -> JsonValue:
    if isinstance(value, dict):
        return {key: _json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json(item) for item in value]
    return value


def stopped_gate(stopped: Callable[[], Awaitable[bool]]) -> Gate:
    async def gate() -> str | None:
        return STOPPED if await stopped() else None

    return gate


__all__ = [
    "CALL_CLASSIFICATION",
    "KERNEL_UNAVAILABLE",
    "TICK_OPERATION",
    "BridgeSettings",
    "DatabaseRequestsCatalog",
    "DirectoryRequestsCatalog",
    "KernelAnswer",
    "KernelBridgeConnector",
    "KernelClient",
    "KernelUnavailableError",
    "NotebookRefusedError",
    "NotebookUnavailableError",
    "ProductUnavailableError",
    "QueryTicks",
    "RequestsCatalog",
    "Route",
    "RouteRefused",
    "WireTick",
    "call_scope",
    "install_client",
    "process_client",
    "requests_source",
    "requests_stem",
    "resolve_kinds",
    "stopped_gate",
    "tick_params",
]
