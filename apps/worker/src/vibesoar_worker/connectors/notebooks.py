"""Bronze on notebooks in the worker (ADR 0021 sections 3 and 4, ND3, ND5 to ND8, ND17;
NB-021).

``VIBESOAR_CONNECTOR_SOURCE=notebooks`` (the PROD notebook versions of the database) and
``notebooks-baseline`` (the shipped notebooks of ``capabilities/``,
``VIBESOAR_NOTEBOOKS_BASELINE_DIR``, as ``content-baseline`` reads ``connectors/``): every
content product with a Bronze intake or requests notebook is a :class:`NotebookConnector`.

- **Reads go through kernels.** ``fetch_events(since)`` and ``fetch_inventory()`` tick the
  source's intake kernel (``intake:<source>``), ``query(kind, params)`` its requests kernel
  (``requests:<source>``), through the process's kernel host (NB-014): where the lease is
  held here the tick runs with this process's port, elsewhere it is a kernel call and the
  holder's port serves it.
- **The port seals first** (:class:`SealingPort`): a notebook's ``knots.fetch`` is the
  declared request sent by the broker of the notebook's compiled definition (the source's
  manifest plus the notebook's requests, ND1), every page split by the declared envelope,
  every item checked (``transport_schema``, ``too_deep``, ``oversize``) and **sealed into
  Bronze** (step ``intake`` or ``request``) before the kernel gets anything. A failed seal
  fails the tick (``seal_failed``); ``knots.advance(to)`` beyond the newest sealed item (or
  the tick's ``since`` when nothing was sealed) is refused (``cursor_ahead``).
- **The server's cursor** (AN-062): an ``events`` read with ``taxii`` paging reports the
  server's own cursor (``Collected.cursor``, the newest ``X-TAXII-Date-Added-Last``) in the
  tick's summary as ``sourceCursor``: the time, or ``None`` when no page's header moved it
  past the tick's ``since``. The scheduled read stores it (``capability_data.runtime``).
- **What the caller gets is the sealed set, never the notebook's list.** An intake read
  returns every item the tick sealed and delivered, whatever the notebook did with them; its
  :class:`SealedTick` (the receipts, the transport rejects, the proposed cursor) is handed
  to the caller through :func:`recording_seal`, so the intake and detection write each
  item's outcome into ``bronze_outcomes`` and no second Bronze row. A tick that ran in
  another process comes back with ids, hashes and states only (``TickPort.summary``); the
  values are then read back from their seals (``bronze_events``), and a seal without its
  payload (Bronze off, the byte budget) fails the read (``sealed_payload_unavailable``).
- **Steps.** An ``events`` tick seals with step ``intake`` (the intake or detection's tap
  decides every delivered item, ``bronze_outcomes``); a query and an ``inventory`` read are
  answered on demand (UEBA, enrichment) and seal with step ``request``: they take no
  outcome (ND3, ND8), so NB-023's unaccounted scan never counts them.
- **Drop controls and shadows** (NB-023): every PROD intake tick goes to
  ``StaleSources.observe`` and, when it delivered, to the read shadow
  (``connectors.shadow.after_tick``); the host counts fetches
  (``accounting.counting``) and hands requests answers to the request shadow
  (``kernels.shadow.observe_requests``). The process's runtime installs ``Accounting`` and
  ``NotebookShadows`` when its host starts and, each catalog poll, refreshes the
  candidates and scans for unaccounted items (every ``scan_seconds``) over the sources
  whose intake lease it holds.
- **Requests** (ND8): the answer must cite only items sealed in its tick (the host checks
  it, and so does this module), and every record must fit the query kind's result model
  (CG8, ``record_invalid``); at most ``maxItems`` records are returned.
- **Health stays broker-direct** (ND7): ``health`` and ``describe`` are the base
  connector's, the declarative connector of the source's connector definition. ``/readyz``
  and the topology never wait on a kernel.
- **Actions** (NB-050, ND9): under ``notebooks`` an action executes through the PROD version
  of its Act notebook (:class:`LoadedAct`, verified as a Bronze version is, plus a script
  form's code hash): declarative through its broker, a script form in the action sandbox,
  a fresh process per run. Without an Act notebook in PROD for the action, and under
  ``notebooks-baseline``, the base connector executes it as before; a PROD Act version
  that does not load is unavailable.
- **No fallback** (CG18, NFR-12): a source whose notebook is refused, stopped, not yet
  verifiable or whose kernel does not answer is ``connector_unavailable`` for that read;
  its sections degrade, the base connector is never asked to read instead. A product
  without any Bronze notebook keeps its base connector unchanged.

``notebooks``: each poll of the host's catalog reads the newest switch of every
``<capability>--<stem>`` chain of ``connector_versions`` (NB-015's storage) for a Bronze
stem, and loads a PROD version only after the checks pass here: the version is in PROD,
the audit record of exactly that switch states its compiled hash, the stored value hashes
to it and passes today's kinds and guardrails (``verify_compiled`` with the source's
namespaces), and the notebook file (the shipped baseline, or the commit in the content
repository) hashes to the version's content hash and passes the kernel's lint. A source
stop (the connector stop row of the source id) takes its kernels out of the catalog.

Logs, errors and summaries carry ids, versions, hashes, counts and codes, never a value.
"""

import asyncio
import contextlib
import contextvars
import json
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal
from uuid import UUID

import structlog
from knots.notebook import sha256 as notebook_sha256
from knots.protocol import TickOperation
from pydantic import JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ActionParams,
    ActionSpec,
    Connector,
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    PermanentConnectorError,
    QueryResult,
)
from vibesoar_connector_sdk.broker import BrokerRefusedError, DeclarativeConnector, RequestBroker
from vibesoar_connector_sdk.broker.broker import Collected, error_code
from vibesoar_connector_sdk.broker.channel import param_allowed
from vibesoar_connector_sdk.broker.refusals import BrokerRefusal, BrokerResponseError
from vibesoar_connector_sdk.broker.render import Inputs
from vibesoar_connector_sdk.broker.seal import (
    SealCandidate,
    SealedEntry,
    Sealer,
    SealFailedError,
    SealSink,
    SealState,
    TransportReject,
    event_candidate,
    inventory_candidate,
    raw_candidate,
)
from vibesoar_connector_sdk.content import DefinitionRefusedError, resolve_query_kind
from vibesoar_connector_sdk.content.capability import (
    FolderUnreadableError,
    read_capability_directory,
    read_manifest,
)
from vibesoar_connector_sdk.content.layout import candidates, path_of
from vibesoar_connector_sdk.content.notebooks import NotebookRefusedError, kinds_for
from vibesoar_connector_sdk.errors import (
    CircuitOpenError,
    ConnectorError,
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    RateLimitedError,
)
from vibesoar_connector_sdk.kinds import ACTION_KINDS, QueryKind
from vibesoar_connector_sdk.plan import (
    CompiledDefinition,
    PagingStrategy,
    RecordMapping,
    ScriptImplementation,
)
from vibesoar_contracts.base import JsonValue as ContractJson
from vibesoar_contracts.connector_content import (
    AUDIT_BREAK_GLASS,
    CONNECTOR_IN_PROD_STATUSES,
    SWITCH_KINDS,
    ConnectorActivationKind,
    ConnectorRole,
    ConnectorVersionOrigin,
)
from vibesoar_contracts.enums import Capability, ConnectorImplementation
from vibesoar_contracts.layers import MAX_ITEM_BYTES, BronzeStep
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_BASELINE_ACTIVATED,
    AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
    AUDIT_NOTEBOOK_ROLLED_BACK,
    NotebookKind,
    SourceManifest,
    SourceRateLimit,
    act_stem,
    kind_of_stem,
)
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.sealing import ItemOutcome, record_outcomes
from vibesoar_worker.connectors import budgets as rate_budgets
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.instances import is_code_connector
from vibesoar_worker.connectors.loader import ConnectorNotLoadedError
from vibesoar_worker.connectors.versions import DefinitionVersion, note_execution
from vibesoar_worker.kernels.accounting import (
    Accounting,
    CountingPort,
    StaleSources,
    UnaccountedScanner,
    counting,
)
from vibesoar_worker.kernels.accounting import current as accounting_current
from vibesoar_worker.kernels.accounting import install as accounting_install
from vibesoar_worker.kernels.shadow import NotebookShadows, observe_requests
from vibesoar_worker.kernels.spec import KernelKind, KernelSpec, SpecError
from vibesoar_worker.kernels.tick import (
    Code,
    Fetched,
    JsonObject,
    PortRefusedError,
    Query,
    TickOutcome,
    TickPort,
    TickRequest,
    TickStatus,
)

if TYPE_CHECKING:
    from vibesoar_worker.capability_data.runtime import GoldRuntime
    from vibesoar_worker.kernels.host import KernelHost

log = structlog.get_logger("vibesoar.connectors.notebooks")

type Sessions = Callable[[], AbstractAsyncContextManager[AsyncSession]]

NOTEBOOK_KINDS: Final = {
    NotebookKind.BRONZE_INTAKE: KernelKind.INTAKE,
    NotebookKind.BRONZE_REQUESTS: KernelKind.REQUESTS,
}
"""The notebook kinds this module runs (Gold is NB-034's, Act NB-050's)."""
NAMESPACES: Final[Mapping[str, frozenset[str]]] = {
    "active-directory": frozenset({"directory"}),
    "entra-id": frozenset({"entra"}),
    "citrix": frozenset({"citrix"}),
}
"""The action namespaces a requests notebook's ambiguous query kinds need while its source
has no Act notebook (NB-011; the same values as the API's ``notebooks.content``; a manifest
field would make this data, ``SourceManifest.kindNamespaces``)."""
STORAGE_SEPARATOR: Final = "--"
"""``connector_versions.connector_id`` of a notebook: ``<capability>--<stem>`` (NB-015)."""
NOTEBOOK_RECORDS: Final = (
    AUDIT_NOTEBOOK_BASELINE_ACTIVATED,
    AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
    AUDIT_NOTEBOOK_ROLLED_BACK,
    AUDIT_BREAK_GLASS,
)
"""The audit records that state the compiled hash of a notebook version's switch."""
SWITCHES: Final = sorted(SWITCH_KINDS | {ConnectorActivationKind.BASELINE})
CAPABILITIES_DIR: Final = "capabilities"
SUMMARY_ENTRIES: Final = 4000
"""Sealed entries a remote tick's summary carries at most (a ``kernel_calls`` answer holds
1 MiB); the rest of a larger read is read again by the next poll, as the intake's cursor
keeps everything after the last item it processed."""
CURSOR_AHEAD: Final = "cursor_ahead"
SOURCE_CURSOR: Final = "sourceCursor"
"""The summary key of a ``taxii`` events read's server cursor (AN-062)."""
RECORD_PENDING: Final = "record_pending"
PAYLOAD_UNAVAILABLE: Final = "sealed_payload_unavailable"
ANSWER_MISSING: Final = "answer_missing"
ANSWER_REF_UNKNOWN: Final = "answer_ref_unknown"
STOPPED: Final = "connector_stopped"
UNREADABLE: Final = "content_unreadable"
ACT_VERSION_CHANGED: Final = "act_version_changed"
"""An action's PROD Act lookup gave another answer than when its run's approvals were
re-checked (NB-050b, CN-R7): the run is not executed on a version nobody checked."""


def _utc_text(moment: datetime) -> str:
    return moment.isoformat()


def _moment(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        found = datetime.fromisoformat(value)
    except ValueError:
        return None
    return found if found.tzinfo is not None else None


def moved_cursor(since: datetime | None, cursor: datetime | None) -> datetime | None:
    """The server's cursor of a ``taxii`` read (AN-062) when a page's
    ``X-TAXII-Date-Added-Last`` moved it past the read's ``since``, else ``None``: the pager
    starts its cursor at ``since``, and an empty read or one without the header must not
    move the stored cursor."""
    if cursor is None or (since is not None and cursor <= since):
        return None
    return cursor


def storage_id(notebook_id: str) -> str:
    capability, _, stem = notebook_id.partition("/")
    return f"{capability}{STORAGE_SEPARATOR}{stem}"


def kernel_of_stem(stem: str) -> tuple[KernelKind, str] | None:
    """``bronze-<source>`` -> (intake, source), ``bronze-<source>-requests`` -> (requests,
    source); ``None`` for any other stem."""
    kind = kind_of_stem(stem)
    if kind not in NOTEBOOK_KINDS:
        return None
    if kind is NotebookKind.BRONZE_REQUESTS:
        return KernelKind.REQUESTS, stem.removeprefix("bronze-").removesuffix("-requests")
    return KernelKind.INTAKE, stem.removeprefix("bronze-")


def act_of_stem(stem: str) -> tuple[str, str] | None:
    """``act-<source>-<action>`` (ND15) -> (source, action id), by the action kinds; ``None``
    for any other stem."""
    if kind_of_stem(stem) is not NotebookKind.ACT:
        return None
    for action_id in sorted(ACTION_KINDS, key=len, reverse=True):
        suffix = "-" + action_id.replace(".", "-").replace("_", "-")
        source = stem.removeprefix("act-").removesuffix(suffix)
        if stem.endswith(suffix) and source and act_stem(source, action_id) == stem:
            return source, action_id
    return None


def _act_of_storage(connector_id: str) -> tuple[str, str] | None:
    """(source, action) of an Act notebook's ``<capability>--<stem>`` chain."""
    capability, separator, stem = connector_id.partition(STORAGE_SEPARATOR)
    if not separator:
        return None
    try:
        Capability(capability)
    except ValueError:
        return None
    found = act_of_stem(stem)
    if found is None or is_code_connector(found[0]):
        return None
    return found


@dataclass(frozen=True)
class LoadedAct:
    """An Act notebook version in PROD this process may run (NB-050, ADR 0021 ND9): its
    compiled definition (one action, verified as a Bronze version is) and its file."""

    notebook_id: str
    source_id: str
    action_id: str
    version: int
    compiled: CompiledDefinition = field(repr=False)
    notebook: bytes = field(repr=False)
    compiled_sha256: str
    content_sha256: str

    @property
    def content_path(self) -> str:
        """Its file in its kind's folder (FT-012): the path a script-form run names."""
        capability, _, stem = self.notebook_id.partition("/")
        return path_of(Capability(capability), stem)

    @property
    def script_form(self) -> bool:
        plan = self.compiled.connector
        return plan is not None and isinstance(
            plan.actions.get(self.action_id), ScriptImplementation
        )

    @property
    def definition_version(self) -> DefinitionVersion:
        """What an action run records as executed (CG16): the notebook's chain and version."""
        return DefinitionVersion(
            connector_id=storage_id(self.notebook_id),
            version=self.version,
            compiled_sha256=self.compiled_sha256,
            content_sha256=self.content_sha256,
        )


def _act_key(found: LoadedAct | str | None) -> tuple[str, int, str] | str | None:
    if isinstance(found, LoadedAct):
        return (found.notebook_id, found.version, found.compiled_sha256)
    return found


@dataclass(frozen=True)
class ActAtExecution:
    """What the PROD Act lookup of one action gave when the action engine re-checked a
    run's approvals (NB-050b, CN-R7): the Act version that executes the run and its action
    as that version describes it, a refusal code, or ``None`` (the base connector
    executes)."""

    source_id: str
    action_id: str
    found: LoadedAct | str | None
    spec: ActionSpec | None
    """The action as the loaded Act version describes it (``None`` unless one is loaded)."""

    @property
    def version(self) -> DefinitionVersion | None:
        return self.found.definition_version if isinstance(self.found, LoadedAct) else None


_PINNED: contextvars.ContextVar[ActAtExecution | None] = contextvars.ContextVar(
    "vibesoar_executing_act", default=None
)


@contextlib.contextmanager
def executing_act(at: ActAtExecution | None) -> Iterator[None]:
    """Inside the block the action of ``at`` executes only on what ``at`` found (see
    ``NotebookRuntime.act``); ``None`` pins nothing."""
    token = _PINNED.set(at)
    try:
        yield
    finally:
        _PINNED.reset(token)


async def act_at_execution(connector_id: str, action_id: str) -> ActAtExecution | None:
    """The PROD Act lookup of this process's runtime for an action about to execute
    (``notebooks`` only; ``None`` otherwise): the same lookup ``NotebookConnector.execute``
    makes, with the executing version's own description of the action."""
    runtime = current()
    if runtime is None or runtime.mode != "prod":
        return None
    await runtime.ensure_refreshed()
    found = runtime.act(connector_id, action_id)
    spec: ActionSpec | None = None
    if isinstance(found, LoadedAct):
        connector = runtime.act_connector(found)
        if not isinstance(connector, str):
            description = await connector.describe()
            spec = next((a for a in description.actions if a.id == action_id), None)
    return ActAtExecution(connector_id, action_id, found, spec)


@dataclass(frozen=True, slots=True)
class SealedRef:
    """The seal of one delivered item: the key of its ``bronze_outcomes`` row."""

    received_at: datetime
    item_id: UUID
    state: SealState


@dataclass(frozen=True, slots=True)
class SealedReject:
    """A transport reject of the tick, sealed as metadata only and never delivered. An
    events read's ``too_deep`` and ``oversize`` items keep their id and time (the record
    mapped), a ``transport_schema`` item has neither."""

    reason: TransportReject
    state: SealState
    transport_id: str | None = field(default=None, repr=False)
    occurred_at: datetime | None = None
    event_kind: str | None = None


@dataclass
class SealedTick:
    """One intake tick as its caller sees it: the delivered values in fetch order, the seal
    of each by transport id (the last wins, as the intake keeps the last of an id), the
    transport rejects and the proposed cursor."""

    source_id: str
    kernel_id: str
    version: int
    events: list[ConnectorEvent] = field(default_factory=list, repr=False)
    inventory: list[InventoryItem] = field(default_factory=list, repr=False)
    refs: dict[str, SealedRef] = field(default_factory=dict, repr=False)
    rejects: list[SealedReject] = field(default_factory=list, repr=False)
    advanced: str | None = None
    limit: datetime | None = None
    """How far a cursor may go: the newest delivered ``occurredAt``, else the tick's since."""
    passed: frozenset[str] = frozenset()
    """Delivered items the intake's cursor had passed already (read again): they take
    ``duplicate``, as their first seal was decided before."""

    def __repr__(self) -> str:
        return (
            f"SealedTick({self.kernel_id!r}, version={self.version}, items={len(self.refs)}, "
            f"rejects={len(self.rejects)})"
        )

    def cursor_ahead(self) -> bool:
        """The notebook proposed a cursor beyond what the tick sealed (ND5)."""
        if self.advanced is None:
            return False
        proposed = _moment(self.advanced)
        return proposed is None or self.limit is None or proposed > self.limit

    def ref(self, transport_id: str) -> SealedRef | None:
        return self.refs.get(transport_id)


class Recording:
    """What :func:`recording_seal` collects: the sealed tick of the read made inside it,
    and the sealed item ids every requests notebook's answer inside it cited (ND8; the
    context section's lineage, NB-024), in the order cited."""

    def __init__(self) -> None:
        self.tick: SealedTick | None = None
        self.refs: list[str] = []


_recording: contextvars.ContextVar[Recording | None] = contextvars.ContextVar(
    "vibesoar_notebook_seal", default=None
)


@contextlib.contextmanager
def recording_seal() -> Iterator[Recording]:
    """Collect the :class:`SealedTick` of the intake read made inside the block (``None``
    after a read of a connector that does not seal: a code or declarative connector)."""
    recording = Recording()
    token = _recording.set(recording)
    try:
        yield recording
    finally:
        _recording.reset(token)


def _note(tick: SealedTick) -> None:
    recording = _recording.get()
    if recording is not None:
        recording.tick = tick


def note_refs(refs: Sequence[str]) -> None:
    """Add the sealed item ids an answer cited to the open :func:`recording_seal`."""
    recording = _recording.get()
    if recording is not None:
        recording.refs.extend(r for r in refs if r not in recording.refs)


@dataclass(frozen=True)
class LoadedNotebook:
    """A Bronze notebook version this process may run: its kernel spec and its compiled
    definition (the broker's)."""

    notebook_id: str
    kind: KernelKind
    source_id: str
    version: int
    compiled: CompiledDefinition = field(repr=False)
    notebook: bytes = field(repr=False)
    namespaces: frozenset[str] = frozenset()
    rate_limits: Mapping[str, SourceRateLimit] = field(default_factory=dict, repr=False)
    """The source's declared rate budgets (its manifest's ``rateLimits``, NB-094)."""

    @property
    def kernel_id(self) -> str:
        return f"{self.kind.value}:{self.source_id}"

    def spec(self) -> KernelSpec:
        return KernelSpec(
            notebook_id=self.notebook_id, version=self.version, notebook=self.notebook
        )

    @property
    def base_path(self) -> str:
        """The base path of the notebook's requests: the source block's (intake), else the
        connector block's (a requests notebook). The compiler gives every Bronze notebook a
        block, so the error is never raised."""
        if self.compiled.source is not None:
            return self.compiled.source.base_path
        plan = self.compiled.connector
        if plan is None:
            raise ValueError("the compiled notebook has no block")
        return plan.base_path

    @property
    def health_request(self) -> str | None:
        if self.compiled.source is not None:
            return self.compiled.source.health
        plan = self.compiled.connector
        return plan.health if plan is not None else None

    @property
    def events_request(self) -> str | None:
        """The declared request of the notebook's events read (detection's poll draws
        from its budget)."""
        for block in (self.compiled.source, self.compiled.connector):
            if block is not None and block.events is not None:
                return block.events.request
        return None

    def record_of(self, name: str) -> tuple[Literal["events", "inventory"], RecordMapping] | None:
        """The declared record mapping of an events or inventory read ``name`` (ND2)."""
        for block in (self.compiled.source, self.compiled.connector):
            if block is None:
                continue
            if block.events is not None and block.events.request == name:
                return "events", block.events.record
            if block.inventory is not None and block.inventory.request == name:
                return "inventory", block.inventory.record
        return None


class NotebookLoadError(Exception):
    """A notebook this process does not run. Carries a code, never a value."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _refusal_kernel(file: str) -> str | None:
    """The kernel id of a refused notebook file (``capabilities/<c>/<stem>.ipynb``)."""
    name = file.rsplit("/", 1)[-1]
    if not name.endswith(".ipynb"):
        return None
    found = kernel_of_stem(name.removesuffix(".ipynb"))
    return f"{found[0].value}:{found[1]}" if found is not None else None


@dataclass
class BaselineNotebooks:
    loaded: dict[str, LoadedNotebook] = field(default_factory=dict)
    """By kernel id."""
    refused: dict[str, str] = field(default_factory=dict)
    """Kernel id -> code, for a notebook that does not load (its source is unavailable)."""


def load_baseline_notebooks(root: Path) -> BaselineNotebooks:
    """The Bronze notebooks of ``root/<capability>/`` (NB-011's folder rules, compiled and
    verified as a process verifies a compiled value before it loads it, CG18). A folder
    that does not read refuses every Bronze notebook it holds; a code connector's notebook
    is ignored (K3). Building each notebook's kernel spec runs the kernel's lint, which
    fails closed."""
    found = BaselineNotebooks()
    if root.is_symlink() or not root.is_dir():
        return found
    for directory in sorted(root.iterdir()):
        try:
            Capability(directory.name)
        except ValueError:
            continue
        stems = [p.stem for p in directory.glob("*/*.ipynb") if kernel_of_stem(p.stem)]
        try:
            folder = read_capability_directory(directory, report_unreadable=True)
            compilation = folder.compile(namespaces=NAMESPACES)
        except NotebookRefusedError as error:
            code = UNREADABLE if isinstance(error, FolderUnreadableError) else "folder_refused"
            for stem in stems:
                kernel = _refusal_kernel(f"{stem}.ipynb")
                if kernel is not None:
                    found.refused.setdefault(kernel, code)
            continue
        for stem in stems:
            unreadable = folder.unreadable(stem)
            kernel = _refusal_kernel(f"{stem}.ipynb")
            if unreadable is not None and kernel is not None:
                log.warning("notebook baseline file unreadable", path=unreadable.path)
                found.refused.setdefault(kernel, UNREADABLE)
        for refusal in compilation.refused:
            kernel = _refusal_kernel(refusal.file)
            if kernel is not None:
                found.refused.setdefault(kernel, "notebook_refused")
        for stem, notebook in sorted(compilation.notebooks.items()):
            kind = NOTEBOOK_KINDS.get(notebook.kind)
            source = notebook.meta.source
            if kind is None or source is None or is_code_connector(source):
                continue
            kernel_id = f"{kind.value}:{source}"
            try:
                result = notebook.compilation
                if result is None:
                    raise NotebookLoadError("not_compiled")
                compiled = notebook.verify(result.canonical_json, result.sha256)
                loaded = LoadedNotebook(
                    notebook_id=notebook.notebook_id,
                    kind=kind,
                    source_id=source,
                    version=1,
                    compiled=compiled,
                    notebook=folder.notebook(stem),
                    namespaces=notebook.namespaces,
                    rate_limits=_declared_limits(folder.manifest.manifest.sources, source),
                )
                loaded.spec()
            except (DefinitionRefusedError, NotebookLoadError, SpecError, ValueError):
                found.refused.setdefault(kernel_id, "notebook_refused")
                continue
            if kernel_id in found.loaded:
                found.refused[kernel_id] = "notebook_twice"
                continue
            found.loaded[kernel_id] = loaded
    for kernel_id in list(found.refused):
        found.loaded.pop(kernel_id, None)
    return found


@dataclass(frozen=True)
class _Sealed:
    """One fetch of a tick: per raw record, its candidate, receipt and value."""

    request: str
    truncated: bool
    candidates: tuple[SealCandidate, ...]
    entries: tuple[SealedEntry, ...]
    values: tuple[ConnectorEvent | InventoryItem | dict[str, ContractJson] | None, ...]


def _wire_record(value: ConnectorEvent | InventoryItem | dict[str, ContractJson]) -> JsonValue:
    if isinstance(value, ConnectorEvent):
        dumped = value.model_dump(mode="json", by_alias=True)
        dumped.pop("payload", None)
        return dumped
    if isinstance(value, InventoryItem):
        found: JsonValue = value.model_dump(mode="json", by_alias=True)
        return found
    return None


class SealingPort(TickPort):
    """The broker's side of one tick of a Bronze kernel: every fetch sealed before the
    kernel sees it; ``advance`` checked against what was sealed.

    ``_budgets`` are the process's rate budgets: every declared request takes its slot
    first (NB-094). ``step`` is ``intake`` for an events tick, whose items the intake (or
    detection's tap) decides; ``request`` for a query and for an inventory read: those are
    answered on demand (UEBA, enrichment) and take no outcome (ND3, ND8).
    ``source_paged`` says whether an ``events`` read of this tick used ``taxii`` paging
    (AN-062).

    ND5: the cursor is KNOTS'. A ``since`` of the notebook's own (a window it skips, a time
    ahead) would leave items unfetched, so unsealed and unseen by every drop control
    (NB-080); a guardrail code fails the tick even when the notebook catches the refusal.
    A fetch notes its cursor only once its items are sealed."""

    def __init__(
        self,
        notebook: LoadedNotebook,
        request: TickRequest,
        broker: RequestBroker,
        sealer: Sealer,
        *,
        budgets: rate_budgets.RateBudgets | None = None,
    ) -> None:
        self.notebook = notebook
        self.request = request
        self._broker = broker
        self._sealer = sealer
        self._budgets = budgets if budgets is not None else rate_budgets.current()
        self.step = (
            BronzeStep.INTAKE
            if notebook.kind is KernelKind.INTAKE and request.operation is TickOperation.EVENTS
            else BronzeStep.REQUEST
        )
        self.reads: list[_Sealed] = []
        self.advanced: str | None = None
        self.used = False
        self.source_paged = False
        self.source_cursor: datetime | None = None

    def __repr__(self) -> str:
        return f"SealingPort({self.notebook.kernel_id!r}, reads={len(self.reads)})"

    def _inputs(self, name: str, params: JsonObject) -> Inputs:
        spec = self.notebook.compiled.requests[name]
        since: datetime | None = None
        declared: dict[str, str] = {}
        for key, value in params.items():
            if key == "since" and self.notebook.kind is KernelKind.INTAKE:
                since = _moment(value) if isinstance(value, str) else None
                if since is None:
                    raise PortRefusedError("input_refused")
                if since != _moment(self.request.since):
                    raise PortRefusedError(CURSOR_AHEAD)
                continue
            rule = spec.params.get(key)
            if rule is None or not isinstance(value, str) or not param_allowed(rule, value):
                raise PortRefusedError("input_refused")
            declared[key] = value
        query = self.request.query
        if query is not None:
            return Inputs(params=dict(query.params), query_kind=query.kind, declared=declared)
        return Inputs(cursor_since=since, declared=declared)

    def _build(
        self, name: str, record: Mapping[str, ContractJson]
    ) -> tuple[SealCandidate, ConnectorEvent | InventoryItem | dict[str, ContractJson] | None]:
        data = dict(record)
        mapped = self.notebook.record_of(name) if self.notebook.kind is KernelKind.INTAKE else None
        limit = self._sealer.max_item_bytes
        if mapped is not None and mapped[0] == "events":
            return event_candidate(mapped[1], data, max_bytes=limit)
        if mapped is not None:
            return inventory_candidate(mapped[1], data, max_bytes=limit)
        kind = self.request.query.kind if self.request.query is not None else name
        return raw_candidate(kind, data, max_bytes=limit)

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        self.used = True
        if name not in self.notebook.compiled.requests or name == self.notebook.health_request:
            raise PortRefusedError("request_undeclared")
        if self.notebook.kind is KernelKind.INTAKE and self.notebook.record_of(name) is None:
            raise PortRefusedError("request_undeclared")
        inputs = self._inputs(name, params)
        query = self.request.query
        kind = query.kind if query is not None else None
        try:
            slot = await self._budgets.slot(self.notebook.source_id, name, kind)
        except rate_budgets.RateBudgetSkippedError:
            raise PortRefusedError(rate_budgets.RATE_BUDGET) from None
        try:
            collected, slot = await self._collect(name, inputs, kind, slot)
            slot.pages(collected.pages)
            built = [self._build(name, record) for record in collected.items]
            context = self._sealer.context(self.notebook.source_id, name, self.step)
            receipts = await self._sealer.seal(context, [c for c, _ in built])
            self._note_cursor(name, inputs, collected)
        except rate_budgets.RateBudgetSkippedError:
            raise PortRefusedError(rate_budgets.RATE_BUDGET) from None
        except SealFailedError:
            raise PortRefusedError("seal_failed") from None
        except ConnectorError as error:
            raise PortRefusedError(error_code(error)) from None
        entries = tuple(
            SealedEntry(
                item_id=receipt.item_id,
                received_at=receipt.received_at,
                sha256=receipt.sha256,
                size=receipt.size,
                state=receipt.state,
                reject=candidate.reject,
                occurred_at=candidate.occurred_at,
                delivered=value is not None,
            )
            for (candidate, value), receipt in zip(built, receipts, strict=True)
        )
        self.reads.append(
            _Sealed(
                request=name,
                truncated=collected.truncated,
                candidates=tuple(c for c, _ in built),
                entries=entries,
                values=tuple(v for _, v in built),
            )
        )
        items: list[JsonObject] = []
        for raw, entry, (_, value) in zip(collected.items, entries, built, strict=True):
            if value is None:
                continue
            data: JsonValue = dict(raw)
            items.append(
                {
                    "id": str(entry.item_id),
                    "sha256": entry.sha256,
                    "request": name,
                    "data": data,
                    "record": _wire_record(value),
                }
            )
        return Fetched(items=items, truncated=collected.truncated)

    async def _collect(
        self, name: str, inputs: Inputs, kind: str | None, slot: rate_budgets.Slot
    ) -> tuple[Collected, rate_budgets.Slot]:
        """The broker's read. The product's 429 closes the budget for its ``Retry-After``
        for every caller (NB-094); a ``Retry-After`` within the wait is waited out here and
        the read is sent once more, under a new slot, so every resend is counted (the read
        brokers' transport never resends a 429 itself, ``notebook_broker(reads=True)``).
        """
        settings = self._budgets.settings
        for attempt in (1, 2):
            try:
                found = await self._broker.reader().collect(
                    name, inputs, base_path=self.notebook.base_path
                )
            except RateLimitedError as error:
                slot.throttled(error.retry_after_seconds)
                wait = error.retry_after_seconds
                if attempt == 2 or wait is None or wait > settings.max_wait_seconds:
                    raise
                slot = await self._budgets.after_throttle(self.notebook.source_id, name, kind, wait)
                continue
            return found, slot
        raise AssertionError("unreachable")  # pragma: no cover the loop returns or raises

    def _note_cursor(self, name: str, inputs: Inputs, collected: Collected) -> None:
        """AN-062: keep the newest server cursor of the tick's ``taxii`` events reads."""
        spec = self.notebook.compiled.requests[name]
        if self.step is not BronzeStep.INTAKE or spec.paging.strategy is not PagingStrategy.TAXII:
            return
        self.source_paged = True
        moved = moved_cursor(inputs.cursor_since, collected.cursor)
        if moved is not None and (self.source_cursor is None or moved > self.source_cursor):
            self.source_cursor = moved

    def limit(self) -> datetime | None:
        times = [
            e.occurred_at
            for read in self.reads
            for e in read.entries
            if e.delivered and e.occurred_at is not None
        ]
        return max(times) if times else _moment(self.request.since)

    async def advance(self, to: str) -> None:
        proposed = _moment(to)
        limit = self.limit()
        if proposed is None or limit is None or proposed > limit:
            raise PortRefusedError(CURSOR_AHEAD)
        self.advanced = to

    def sealed_ids(self) -> frozenset[str]:
        return frozenset(str(e.item_id) for read in self.reads for e in read.entries)

    def summary(self) -> JsonObject:
        """Ids, hashes, states and times only: what a caller in another process needs to
        deliver the sealed set (and read the values back from their seals)."""
        rows: list[JsonValue] = []
        cut = False
        for read in self.reads:
            for candidate, entry in zip(read.candidates, read.entries, strict=True):
                if len(rows) >= SUMMARY_ENTRIES:
                    cut = True
                    break
                rows.append(
                    [
                        read.request,
                        entry.received_at.isoformat(),
                        str(entry.item_id),
                        entry.state.value,
                        entry.reject.value if entry.reject is not None else None,
                        entry.occurred_at.isoformat() if entry.occurred_at else None,
                        entry.delivered,
                        candidate.event_kind if entry.reject is not None else None,
                    ]
                )
        limit = self.limit()
        found: JsonObject = {
            "entries": rows,
            "cut": cut,
            "limit": limit.isoformat() if limit is not None else None,
            "advanced": self.advanced,
            "truncated": any(read.truncated for read in self.reads),
        }
        if self.source_paged:
            cursor = self.source_cursor
            found[SOURCE_CURSOR] = cursor.isoformat() if cursor is not None else None
        return found


CandidateBrokers = Callable[[CompiledDefinition, frozenset[str]], RequestBroker]
"""A candidate's read-only broker (raises when the deployment refuses it)."""
HostFactory = Callable[["NotebookRuntime"], Awaitable["KernelHost"]]
"""Builds and starts the process's kernel host for a runtime (tests pass their own)."""
BrokerFactory = Callable[[CompiledDefinition], RequestBroker | str]
"""A broker for a compiled definition on the process's instance, or a refusal code."""


class NotebookRuntime:
    """The Bronze notebooks of one worker process, their brokers and sealers, and the
    kernel host that runs them. It is the host's catalog and port factory."""

    def __init__(
        self,
        *,
        mode: Literal["baseline", "prod"],
        brokers: BrokerFactory,
        sink: Callable[[], SealSink],
        host: HostFactory,
        notebooks_dir: Path,
        sessions: Sessions | None = None,
        repository: Path | None = None,
        branch: str = "main",
        max_item_bytes: int = MAX_ITEM_BYTES,
        candidate_brokers: CandidateBrokers | None = None,
        controls: bool = False,
        budgets: rate_budgets.RateBudgets | None = None,
        read_brokers: BrokerFactory | None = None,
    ) -> None:
        """``sink``: makes the Bronze seal writer (called on first use).
        ``sessions``: system-scope transactions (``prod``: the versions; and the read back
        of a remote tick's seals). ``repository``: the content repository (``prod``, and
        the candidates' commits). ``controls``: install this process's drop controls and
        notebook shadows when the host starts (NB-023; the process's runtime does, tests
        name it); ``candidate_brokers``: a candidate's read-only broker. ``budgets``: the
        rate budgets (NB-094) it declares from each loaded notebook's manifest; the process
        runtime passes the process's, any other runtime has its own.
        ``read_brokers``: the brokers of the Bronze reads (default ``brokers``); the
        loader's never resend a 429 themselves, so the port counts every resend.

        ``budgets`` are the ones this runtime declares and its ports draw from: the
        process's for the process runtime (:func:`process_runtime`), else its own (a test's
        runtime never declares budgets into the process's, where a later test's poll would
        meet them). ``acts`` holds the PROD Act notebooks by (source, action) (``notebooks``
        only, NB-050); ``act_refused`` an Act notebook in PROD that does not load: its
        action is unavailable. ``gold`` is the Gold runtime on this runtime's host (NB-034),
        once the host runs."""
        self.mode = mode
        self._read_brokers = read_brokers if read_brokers is not None else brokers
        self.budgets = budgets if budgets is not None else rate_budgets.RateBudgets()
        self._brokers = brokers
        self._sink_factory = sink
        self._sink: SealSink | None = None
        self._host_factory = host
        self.notebooks_dir = notebooks_dir
        self._sessions = sessions
        self._repository = repository
        self._branch = branch
        self._max_item_bytes = max(1024, min(max_item_bytes, MAX_ITEM_BYTES))
        self.loaded: dict[str, LoadedNotebook] = {}
        self.refused: dict[str, str] = {}
        self.acts: dict[tuple[str, str], LoadedAct] = {}
        self.act_refused: dict[tuple[str, str], str] = {}
        self._rejected_acts: dict[tuple[str, str], tuple[int, str]] = {}
        self._act_connectors: dict[tuple[str, int], DeclarativeConnector | str] = {}
        self._refreshed = False
        self.stopped: set[str] = set()
        self._rejected_versions: dict[str, tuple[int, str]] = {}
        self._broker_cache: dict[tuple[str, int], RequestBroker | str] = {}
        self._sealers: dict[tuple[str, int], Sealer] = {}
        self.host: KernelHost | None = None
        self._starting: asyncio.Lock | None = None
        self._failed: str | None = None
        self._controls = controls
        self._candidate_brokers = candidate_brokers
        self.shadows: NotebookShadows | None = None
        self.gold: GoldRuntime | None = None
        self.accounting: Accounting | None = None
        self._own_recorder = False
        self._last_scan: float | None = None
        if mode == "baseline":
            found = load_baseline_notebooks(notebooks_dir)
            self.loaded, self.refused = found.loaded, found.refused
            for notebook in self.loaded.values():
                self._declare(notebook)
            for kernel_id, code in sorted(found.refused.items()):
                log.warning("notebook.load_refused", kernel_id=kernel_id, code=code)

    def __repr__(self) -> str:
        return f"NotebookRuntime(mode={self.mode}, loaded={len(self.loaded)})"

    def sources(self) -> frozenset[str]:
        """The sources with a Bronze notebook (loaded or refused) in the baseline."""
        return frozenset(k.partition(":")[2] for k in (*self.loaded, *self.refused))

    def state(self, kind: KernelKind, source_id: str) -> LoadedNotebook | str | None:
        """The notebook of ``kind`` for ``source_id``, the code why it is unavailable, or
        ``None`` when the source has no such notebook (its base connector reads)."""
        kernel_id = f"{kind.value}:{source_id}"
        if source_id in self.stopped:
            return STOPPED
        if self._failed is not None and (kernel_id in self.loaded or kernel_id in self.refused):
            return self._failed
        found = self.loaded.get(kernel_id)
        if found is not None:
            return found
        return self.refused.get(kernel_id)

    def act(self, source_id: str, action_id: str) -> LoadedAct | str | None:
        """The PROD Act notebook of ``action_id`` (``notebooks`` only), the code why it is
        unavailable, or ``None``: no Act notebook is in PROD for the action, and the base
        connector executes it as before (NB-050).

        Inside ``executing_act(at)`` for this action, any other answer than ``at``'s is
        ``act_version_changed`` (NB-050b): a refresh between the approval re-check and the
        execution never lets an unchecked version execute."""
        if self.mode != "prod":
            return None
        key = (source_id, action_id)
        found: LoadedAct | str | None = self.acts.get(key)
        if found is None:
            found = self.act_refused.get(key)
        pinned = _PINNED.get()
        if (
            pinned is not None
            and (pinned.source_id, pinned.action_id) == key
            and _act_key(pinned.found) != _act_key(found)
        ):
            return ACT_VERSION_CHANGED
        return found

    async def ensure_refreshed(self) -> None:
        """The first poll of the PROD versions, if no catalog poll ran yet (an action can
        come before the kernel host's first poll)."""
        if self.mode == "prod" and not self._refreshed:
            await self.refresh()

    def act_connector(self, act: LoadedAct) -> "DeclarativeConnector | str":
        """The connector of one loaded Act version: its compiled definition on this
        process's broker (the instance, egress and secret slot of its source); a script
        form runs through ``SandboxScriptRunner.for_notebooks`` (the code hash checked on
        every run). A refusal code when no broker can be built."""
        key = (act.notebook_id, act.version)
        found = self._act_connectors.get(key)
        if found is None:
            from vibesoar_worker.connectors.scripts import SandboxScriptRunner

            broker = self._brokers(act.compiled)
            if isinstance(broker, str):
                found = broker
            else:
                scripts = (
                    SandboxScriptRunner.for_notebooks({act.content_path: act.notebook})
                    if act.script_form
                    else None
                )
                found = DeclarativeConnector(
                    act.compiled, broker, role=ConnectorRole.CONNECTOR, scripts=scripts
                )
            self._act_connectors[key] = found
        return found

    async def ensure_started(self) -> "KernelHost | None":
        """A failed start is logged: the database may be down, so the next call tries
        again."""
        if self.host is not None:
            return self.host
        if self._starting is None:
            self._starting = asyncio.Lock()
        async with self._starting:
            if self.host is None:
                try:
                    if self._controls and self.accounting is None:
                        self._install_controls()
                    self.host = await self._host_factory(self)
                    self._failed = None
                except Exception as error:
                    self._failed = "kernel_host_unavailable"
                    log.warning("notebook.host_failed", error_type=type(error).__name__)
        return self.host

    async def aclose(self) -> None:
        gold, self.gold = self.gold, None
        if gold is not None:
            await gold.aclose()
        host, self.host = self.host, None
        if host is not None:
            await host.aclose()
        shadows, self.shadows = self.shadows, None
        if shadows is not None:
            await shadows.aclose()

    def _install_controls(self) -> None:
        """This process's ``Accounting`` (``/readyz``: stale sources, unaccounted items)
        and ``NotebookShadows`` on the process's shadow recorder (the activation loop's
        under ``notebooks``, else one of its own, flushed here)."""
        recorder = shadow.current()
        if recorder is None:
            recorder = shadow.ShadowRecorder()
            shadow.install(recorder)
            self._own_recorder = True
        if self._candidate_brokers is not None:
            self.shadows = NotebookShadows(
                recorder,
                brokers=self._candidate_brokers,
                sink=self.sink(),
                budgets=self.budgets,
            )
        self.accounting = Accounting(
            stale=StaleSources(),
            unaccounted=UnaccountedScanner(self._sessions) if self._sessions else None,
        )
        accounting_install(self.accounting)

    async def _poll_controls(self) -> None:
        """Each catalog poll: the candidates of the database, idle candidate kernels, the
        recorder's counts, and every ``scan_seconds`` the unaccounted scan over the sources
        whose intake kernel this process holds. Never raises: the shadows never touch PROD
        ticks, and a failed scan only logs its warning."""
        sessions = self._sessions
        if sessions is None:
            return
        try:
            if self.shadows is not None and self._repository is not None:
                from knots.repository import LocalGitRepository

                repository = LocalGitRepository(self._repository, branch=self._branch)
                async with sessions() as session:
                    await apply_system_scope(session)
                    await self.shadows.refresh(session, repository)
                await self.shadows.sweep()
            if self._own_recorder and self.shadows is not None:
                await self.shadows.recorder.flush(sessions)
        except Exception as error:
            log.warning("notebook.shadow_poll_failed", error_type=type(error).__name__)
        found = self.accounting
        host = self.host
        if found is None or found.unaccounted is None or host is None:
            return
        now = time.monotonic()
        every = found.unaccounted.settings.scan_seconds
        if self._last_scan is not None and now - self._last_scan < every:
            return
        self._last_scan = now
        held = sorted(k.partition(":")[2] for k in host.held() if k.startswith("intake:"))
        try:
            await found.unaccounted.scan(held)
        except Exception as error:
            log.warning("notebook.unaccounted_scan_failed", error_type=type(error).__name__)

    def observe_tick(
        self,
        source_id: str,
        operation: Literal["events", "inventory"],
        since: datetime | None,
        started: datetime,
        outcome: TickOutcome,
        delivered: Sequence[object] | None,
    ) -> None:
        """After every PROD intake tick: the stale count, and the candidate's read shadow
        of a tick that delivered. Never raises: the controls never fail a read."""
        found = accounting_current()
        try:
            if found is not None:
                found.stale.observe(source_id, outcome)
        except Exception as error:
            log.warning("notebook.stale_observe_failed", error_type=type(error).__name__)
        if delivered is not None:
            shadow.after_tick(source_id, operation, since, started, delivered)

    async def kernels(self) -> Sequence[KernelSpec]:
        """The host's catalog: one spec per loaded notebook of a running source."""
        if self._controls:
            await self._poll_controls()
        if self.mode == "prod":
            await self.refresh()
        specs: list[KernelSpec] = []
        for kernel_id, notebook in sorted(self.loaded.items()):
            if notebook.source_id in self.stopped:
                continue
            try:
                specs.append(notebook.spec())
            except SpecError:
                log.warning("notebook.spec_refused", kernel_id=kernel_id)
        return specs

    def sink(self) -> SealSink:
        if self._sink is None:
            self._sink = self._sink_factory()
        return self._sink

    def sealer(self, notebook: LoadedNotebook) -> Sealer:
        key = (notebook.source_id, notebook.version)
        found = self._sealers.get(key)
        if found is None:
            found = Sealer(
                self.sink(), connector_version=notebook.version, max_item_bytes=self._max_item_bytes
            )
            self._sealers[key] = found
        return found

    def broker(self, notebook: LoadedNotebook) -> RequestBroker | str:
        key = (notebook.notebook_id, notebook.version)
        found = self._broker_cache.get(key)
        if found is None:
            found = self._read_brokers(notebook.compiled)
            self._broker_cache[key] = found
        return found

    def port(self, spec: KernelSpec, request: TickRequest) -> TickPort:
        """The host's port factory: a sealing port for the loaded version of ``spec``; the
        base port (refuses everything) for a version this process did not load."""
        notebook = self.loaded.get(spec.kernel_id)
        if notebook is None or notebook.version != spec.version:
            return TickPort()
        broker = self.broker(notebook)
        if isinstance(broker, str):
            return TickPort()
        return SealingPort(notebook, request, broker, self.sealer(notebook), budgets=self.budgets)

    def _declare(self, notebook: LoadedNotebook) -> None:
        """The source's rate budgets as its loaded notebook's manifest declares them; the
        intake notebook names the events read (detection's poll)."""
        self.budgets.configure(
            notebook.source_id,
            notebook.rate_limits,
            events_request=notebook.events_request if notebook.kind is KernelKind.INTAKE else None,
        )

    async def refresh(self) -> None:
        """One poll of the PROD Bronze notebook versions and the source stops. Without an
        Act notebook in PROD the base connector executes the action. The session is read
        only: its rows stay as read, never refreshed."""
        if self._sessions is None:
            return
        async with self._sessions() as session:
            await apply_system_scope(session)
            switches = await _switches(session)
            sources = sorted({s for s in (_source_of(cid) for cid in switches) if s})
            from vibesoar_worker.connectors.activation import open_stops

            self.stopped = await open_stops(session, sources)
            due: list[tuple[db.ConnectorActivation, db.ConnectorVersion, str | None]] = []
            acts_due: list[tuple[db.ConnectorVersion, str | None]] = []
            in_prod_acts: set[tuple[str, str]] = set()
            for connector_id, (activation, row) in sorted(switches.items()):
                act = _act_of_storage(connector_id)
                if act is not None:
                    if row.status not in CONNECTOR_IN_PROD_STATUSES:
                        continue
                    in_prod_acts.add(act)
                    loaded_act = self.acts.get(act)
                    rejected_act = self._rejected_acts.get(act)
                    if (loaded_act is not None and loaded_act.version == row.version) or (
                        rejected_act is not None and rejected_act[0] == row.version
                    ):
                        continue
                    acts_due.append((row, await _recorded_sha256(session, row, activation)))
                    continue
                kernel = _kernel_of_storage(connector_id)
                if kernel is None:
                    continue
                loaded = self.loaded.get(kernel)
                if loaded is not None and loaded.version == row.version:
                    continue
                rejected = self._rejected_versions.get(kernel)
                if rejected is not None and rejected[0] == row.version:
                    continue
                if row.status not in CONNECTOR_IN_PROD_STATUSES:
                    self._drop(kernel, "no_prod_version")
                    continue
                recorded = await _recorded_sha256(session, row, activation)
                due.append((activation, row, recorded))
            session.expunge_all()
        for _activation, row, recorded in due:
            await self._load(row, recorded)
        for key in set(self.acts) - in_prod_acts:
            self.acts.pop(key, None)
        for key in set(self.act_refused) - in_prod_acts:
            self.act_refused.pop(key, None)
        for row, recorded in acts_due:
            await self._load_act(row, recorded)
        self._refreshed = True

    async def _load_act(self, row: db.ConnectorVersion, recorded: str | None) -> None:
        """One PROD Act version, verified as a Bronze version is: the audit record of its
        switch states its compiled hash, the stored value hashes to it and passes today's
        kinds and guardrails, it is one action of its source, the notebook file hashes to
        the version's content hash, and a script form's code hashes to its
        ``scriptSha256``. Until then its action is unavailable (no fallback, CG18)."""
        key = _act_of_storage(row.connector_id)
        if key is None:
            return
        if recorded is None:
            if key not in self.acts:
                self.act_refused[key] = RECORD_PENDING
            return
        try:
            act = await self._verified_act(row, recorded, key)
        except NotebookLoadError as error:
            self._rejected_acts[key] = (row.version, error.code)
            self.acts.pop(key, None)
            self.act_refused[key] = error.code
            log.warning(
                "notebook.load_refused",
                notebook_id=row.connector_id,
                version=row.version,
                code=error.code,
            )
            return
        self.acts[key] = act
        self.act_refused.pop(key, None)
        log.info(
            "notebook.loaded",
            notebook_id=act.notebook_id,
            version=act.version,
            compiled_sha256=act.compiled_sha256,
        )

    async def _verified_act(
        self, row: db.ConnectorVersion, recorded: str, key: tuple[str, str]
    ) -> LoadedAct:
        from vibesoar_connector_sdk.content import verify_compiled
        from vibesoar_worker.connectors.scripts import act_notebook_script

        source, action_id = key
        capability, _, stem = row.connector_id.partition(STORAGE_SEPARATOR)
        data = _stored(row)
        if data is None or recorded != row.compiled_sha256:
            raise NotebookLoadError("hash_mismatch")
        try:
            compiled = verify_compiled(data, recorded)
        except DefinitionRefusedError:
            raise NotebookLoadError("guardrails_failed") from None
        plan = compiled.connector
        if compiled.id != source or plan is None or list(plan.actions) != [action_id]:
            raise NotebookLoadError("source_mismatch")
        notebook = await self._notebook_file(row, capability, stem)
        if notebook_sha256(notebook) != row.content_sha256:
            raise NotebookLoadError("hash_mismatch")
        implementation = plan.actions[action_id]
        try:
            script = act_notebook_script(path_of(Capability(capability), stem), notebook)
        except ValueError:
            raise NotebookLoadError("lint_failed") from None
        if script.action_id != action_id:
            raise NotebookLoadError("source_mismatch")
        if (
            isinstance(implementation, ScriptImplementation)
            and script.code_sha256 != implementation.script_sha256
        ):
            raise NotebookLoadError("hash_mismatch")
        return LoadedAct(
            notebook_id=f"{capability}/{stem}",
            source_id=source,
            action_id=action_id,
            version=row.version,
            compiled=compiled,
            notebook=notebook,
            compiled_sha256=recorded,
            content_sha256=row.content_sha256,
        )

    def _drop(self, kernel_id: str, code: str) -> None:
        self.loaded.pop(kernel_id, None)
        self.refused[kernel_id] = code

    async def _load(self, row: db.ConnectorVersion, recorded: str | None) -> None:
        """While the audit writer has not chained the switch's record (``recorded`` is
        ``None``), the version is not loaded: the previous version (if any) keeps running,
        and nothing is refused."""
        kernel = _kernel_of_storage(row.connector_id)
        if kernel is None:
            return
        if recorded is None:
            if kernel not in self.loaded:
                self.refused[kernel] = RECORD_PENDING
            return
        try:
            notebook = await self._verified(row, recorded)
        except NotebookLoadError as error:
            self._rejected_versions[kernel] = (row.version, error.code)
            if kernel not in self.loaded:
                self.refused[kernel] = error.code
            log.warning(
                "notebook.load_refused",
                notebook_id=row.connector_id,
                version=row.version,
                code=error.code,
            )
            return
        self.loaded[kernel] = notebook
        self.refused.pop(kernel, None)
        self._declare(notebook)
        log.info(
            "notebook.loaded",
            notebook_id=notebook.notebook_id,
            version=notebook.version,
            compiled_sha256=row.compiled_sha256,
        )

    async def _verified(self, row: db.ConnectorVersion, recorded: str) -> LoadedNotebook:
        capability, _, stem = row.connector_id.partition(STORAGE_SEPARATOR)
        found = kernel_of_stem(stem)
        if found is None:
            raise NotebookLoadError("not_a_bronze_notebook")
        kind, source = found
        namespaces = NAMESPACES.get(source, frozenset())
        data = _stored(row)
        if data is None or recorded != row.compiled_sha256:
            raise NotebookLoadError("hash_mismatch")
        try:
            compiled = verify_compiled_with(data, recorded, namespaces)
        except DefinitionRefusedError:
            raise NotebookLoadError("guardrails_failed") from None
        if compiled.id != source:
            raise NotebookLoadError("source_mismatch")
        notebook = await self._notebook_file(row, capability, stem)
        if notebook_sha256(notebook) != row.content_sha256:
            raise NotebookLoadError("hash_mismatch")
        loaded = LoadedNotebook(
            notebook_id=f"{capability}/{stem}",
            kind=kind,
            source_id=source,
            version=row.version,
            compiled=compiled,
            notebook=notebook,
            namespaces=namespaces,
            rate_limits=await self._rate_limits(row, capability, source),
        )
        try:
            loaded.spec()
        except SpecError:
            raise NotebookLoadError("lint_failed") from None
        return loaded

    async def _notebook_file(self, row: db.ConnectorVersion, capability: str, stem: str) -> bytes:
        """The version's notebook: in its kind's folder, or at the flat path of a commit
        from before FT-012's move (``layout.candidates``); the hashes decide after."""
        try:
            names = [p.split("/", 2)[2] for p in candidates(Capability(capability), stem)]
        except ValueError:
            raise NotebookLoadError("files_unavailable") from None
        for name in names[:-1]:
            try:
                return await self._content_file(row, capability, name)
            except NotebookLoadError:
                continue
        if not names:
            raise NotebookLoadError("files_unavailable")
        return await self._content_file(row, capability, names[-1])

    async def _rate_limits(
        self, row: db.ConnectorVersion, capability: str, source: str
    ) -> Mapping[str, SourceRateLimit]:
        """The source's declared rate budgets in ``capability.yaml`` at the version's
        commit (NB-094). A manifest that cannot be read declares none (logged): the product's
        own 429 still closes the budget, and the read is never refused for it."""
        try:
            data = await self._content_file(row, capability, "capability.yaml")
            manifest = read_manifest(Capability(capability), data)
        except (NotebookLoadError, NotebookRefusedError, ValueError):
            log.warning("notebook.rate_limits_unavailable", notebook_id=row.connector_id)
            return {}
        return _declared_limits(manifest.manifest.sources, source)

    async def _content_file(self, row: db.ConnectorVersion, capability: str, name: str) -> bytes:
        def read() -> bytes:
            if row.origin is ConnectorVersionOrigin.BASELINE or row.commit_sha is None:
                path = self.notebooks_dir / capability / name
                if path.is_symlink() or not path.is_file():
                    raise NotebookLoadError("files_unavailable")
                return path.read_bytes()
            if self._repository is None:
                raise NotebookLoadError("files_unavailable")
            from knots.repository import LocalGitRepository, RepositoryError

            try:
                repository = LocalGitRepository(self._repository, branch=self._branch)
                return repository.read_path(
                    row.commit_sha, f"{CAPABILITIES_DIR}/{capability}/{name}"
                )
            except RepositoryError:
                raise NotebookLoadError("files_unavailable") from None

        try:
            return await asyncio.to_thread(read)
        except OSError:
            raise NotebookLoadError("files_unavailable") from None

    async def payloads(
        self, keys: Sequence[tuple[datetime, UUID]]
    ) -> dict[tuple[datetime, UUID], db.BronzeEvent]:
        """The sealed rows of ``keys`` (system scope), for a tick another process ran."""
        if not keys or self._sessions is None:
            return {}
        async with self._sessions() as session:
            await apply_system_scope(session)
            rows = await session.execute(
                select(db.BronzeEvent).where(
                    db.BronzeEvent.received_at.in_(sorted({k[0] for k in keys})),
                    db.BronzeEvent.id.in_(sorted({k[1] for k in keys})),
                )
            )
            found = {(r.received_at, r.id): r for r in rows.scalars()}
            session.expunge_all()
        return found


def verify_compiled_with(
    data: bytes, expected: str, namespaces: frozenset[str]
) -> CompiledDefinition:
    from vibesoar_connector_sdk.content import verify_compiled

    return verify_compiled(data, expected, kinds=kinds_for(namespaces))


def _stored(row: db.ConnectorVersion) -> bytes | None:
    if row.compiled is None:
        return None
    return json.dumps(
        row.compiled, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _kernel_of_storage(connector_id: str) -> str | None:
    capability, separator, stem = connector_id.partition(STORAGE_SEPARATOR)
    if not separator:
        return None
    try:
        Capability(capability)
    except ValueError:
        return None
    found = kernel_of_stem(stem)
    if found is None or is_code_connector(found[1]):
        return None
    return f"{found[0].value}:{found[1]}"


def _source_of(connector_id: str) -> str | None:
    kernel = _kernel_of_storage(connector_id)
    if kernel is not None:
        return kernel.partition(":")[2]
    act = _act_of_storage(connector_id)
    return act[0] if act is not None else None


async def _switches(
    session: AsyncSession,
) -> dict[str, tuple[db.ConnectorActivation, db.ConnectorVersion]]:
    """The newest switch of every Bronze notebook chain."""
    rows = await session.execute(
        select(db.ConnectorActivation, db.ConnectorVersion)
        .join(db.ConnectorVersion, db.ConnectorVersion.id == db.ConnectorActivation.version_id)
        .where(
            db.ConnectorActivation.connector_id.contains(STORAGE_SEPARATOR, autoescape=True),
            db.ConnectorActivation.kind.in_(SWITCHES),
        )
        .order_by(
            db.ConnectorActivation.connector_id,
            db.ConnectorActivation.activated_at.desc(),
            db.ConnectorActivation.id.desc(),
        )
        .ext(distinct_on(db.ConnectorActivation.connector_id))
        .execution_options(populate_existing=True)
    )
    return {
        activation.connector_id: (activation, row)
        for activation, row in rows
        if _kernel_of_storage(activation.connector_id) is not None
        or _act_of_storage(activation.connector_id) is not None
    }


async def _recorded_sha256(
    session: AsyncSession, row: db.ConnectorVersion, activation: db.ConnectorActivation
) -> str | None:
    """The compiled hash the audit record of exactly this switch states (CN-040)."""
    found = (
        await session.execute(
            select(db.AuditRecord.action, db.AuditRecord.details)
            .where(
                db.AuditRecord.action.in_(NOTEBOOK_RECORDS),
                db.AuditRecord.details["payload"]["activationId"].astext == str(activation.id),
            )
            .order_by(db.AuditRecord.seq.desc())
            .limit(1)
        )
    ).one_or_none()
    if found is None:
        return None
    action, details = found
    payload = details.get("payload") if isinstance(details, dict) else None
    if not isinstance(payload, dict):
        return None
    if action == AUDIT_NOTEBOOK_ROLLED_BACK:
        if payload.get("toVersion") != row.version:
            return None
        value = payload.get("toCompiledSha256")
    else:
        if payload.get("version", row.version) != row.version:
            return None
        value = payload.get("compiledSha256")
    return value if isinstance(value, str) else None


async def record_new_outcomes(
    session: AsyncSession, outcomes: Sequence[ItemOutcome]
) -> list[ItemOutcome]:
    """Insert the outcomes of seals that have none yet, in the caller's transaction (system
    scope): ``bronze_outcomes`` is insert only and once per seal, so a re-read of the same
    seal (a duplicate receipt names the earlier row) is left as it was decided. Returns
    the outcomes written."""
    unique: dict[tuple[datetime, UUID], ItemOutcome] = {}
    for outcome in outcomes:
        unique.setdefault((outcome.received_at, outcome.item_id), outcome)
    if not unique:
        return []
    decided = await session.execute(
        select(db.BronzeItemOutcome.received_at, db.BronzeItemOutcome.item_id).where(
            db.BronzeItemOutcome.item_id.in_(sorted({k[1] for k in unique}))
        )
    )
    for received_at, item_id in decided:
        unique.pop((received_at, item_id), None)
    fresh = list(unique.values())
    await record_outcomes(session, fresh)
    return fresh


def _unavailable(connector_id: str, code: str) -> ConnectorNotLoadedError:
    return ConnectorNotLoadedError(f"{connector_id}: connector_unavailable ({code})")


def _declared_limits(
    sources: Mapping[str, SourceManifest], source: str
) -> Mapping[str, SourceRateLimit]:
    found = sources.get(source)
    return dict(found.rate_limits) if found is not None else {}


def _failed(connector_id: str, outcome: TickOutcome) -> ConnectorError:
    """A tick that did not deliver, as the connector error its caller counts."""
    if outcome.status is TickStatus.NOT_RUN:
        code = outcome.code.value if outcome.code is not None else Code.KERNEL_UNAVAILABLE.value
        if outcome.code is Code.TICK_TIMEOUT:
            return ConnectorTimeoutError(f"{connector_id}: {code}")
        return ConnectorUnavailableError(f"{connector_id}: connector_unavailable ({code})")
    code = outcome.error.code if outcome.error is not None else "notebook_error"
    if code == "timeout":
        return ConnectorTimeoutError(f"{connector_id}: {code}")
    if code == "circuit_open":
        return CircuitOpenError(f"{connector_id}: {code}")
    if code in {"unavailable", "rate_limited", rate_budgets.RATE_BUDGET}:
        return ConnectorUnavailableError(f"{connector_id}: {code}")
    if code == "seal_failed":
        return SealFailedError(connector_id, None)
    return PermanentConnectorError(f"{connector_id}: notebook_failed ({code})")


def _to_silver(
    notebook: LoadedNotebook,
    operation: Literal["events", "inventory"],
    started: datetime,
    port: TickPort,
    outcome: TickOutcome,
) -> None:
    """The post-tick hook of the Silver runtime (NB-036, ND10): the tick's delivered sealed
    items, held in memory (a tick of this process) or by their keys (a tick another
    process ran), go to the process's Silver runtime when it runs. Never raises: the
    caller's read never fails because of Silver."""
    from vibesoar_worker.silver_records import runtime as silver

    found = silver.current()
    if found is None:
        return
    from vibesoar_worker.silver_records.batch import SealedKey, wire_item
    from vibesoar_worker.silver_records.readback import keys_of_summary

    try:
        if not (isinstance(port, SealingPort) and port.used):
            found.after_tick(
                notebook.source_id, operation, started, unread=keys_of_summary(outcome.port)
            )
            return
        items: list[JsonObject] = []
        keys: list[SealedKey] = []
        for read in port.reads:
            for candidate, entry, value in zip(
                read.candidates, read.entries, read.values, strict=True
            ):
                if not entry.delivered or not isinstance(value, ConnectorEvent | InventoryItem):
                    continue
                payload: JsonObject = dict(candidate.payload)
                items.append(wire_item(entry.item_id, entry.sha256, read.request, payload, value))
                keys.append(SealedKey(entry.received_at, entry.item_id))
        found.after_tick(notebook.source_id, operation, started, items=items, keys=keys)
    except Exception as error:
        log.warning("notebook.silver_hook_failed", error=type(error).__name__)


class CursorAheadError(PermanentConnectorError):
    """``cursor_ahead``: the notebook proposed a cursor beyond what its tick sealed (ND5).
    Nothing is delivered and the caller's cursor stays."""


BaseCompiled = Callable[[], CompiledDefinition | None]


class NotebookConnector:
    """The ``Connector`` of one content product whose reads are Bronze notebooks: reads
    through kernel ticks (sealed first), everything else from ``base`` (ND7)."""

    def __init__(
        self,
        runtime: NotebookRuntime,
        base: Connector,
        connector_id: str,
        *,
        base_compiled: BaseCompiled,
        stopped: Callable[[], bool] = lambda: False,
        intake_reads: Callable[[], bool] = lambda: True,
    ) -> None:
        """``base``: the product's connector of its connector definition (health,
        describe, execute; the reads of a kind without a notebook). ``base_compiled``: its
        compiled definition now (the query kinds' namespaces). ``stopped``: whether the
        source's emergency stop is open (K18). ``intake_reads``: whether this role's
        ``fetch_*`` are the intake notebook's (a product that is also a source reads its
        connector block's own events in the connector role, which no intake notebook
        declares: those stay the definition's)."""
        self._runtime = runtime
        self._base = base
        self._id = connector_id
        self._base_compiled = base_compiled
        self._stopped = stopped
        self._intake_reads = intake_reads

    def __repr__(self) -> str:
        return f"NotebookConnector({self._id!r})"

    @property
    def connector_id(self) -> str:
        return self._id

    @property
    def base(self) -> Connector:
        return self._base

    async def describe(self) -> ConnectorDescription:
        return await self._base.describe()

    async def health(self) -> HealthReport:
        """Broker-direct, never a kernel (ND7)."""
        return await self._base.health()

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        """Under ``notebooks``, the PROD version of the action's Act notebook (NB-050, ND9):
        a declarative one through its broker, a script form in the action sandbox, a fresh
        process per run; the run records that version (CG16). The base connector executes
        when no Act notebook is in PROD for the action, and always under
        ``notebooks-baseline``. An Act version in PROD that does not load, or a stopped
        source, is unavailable: never the base connector instead (CG18)."""
        await self._runtime.ensure_refreshed()
        act = self._runtime.act(self._id, action_id)
        if act is None:
            return await self._base.execute(
                action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
            )
        if self._stopped() or self._id in self._runtime.stopped:
            raise _unavailable(self._id, STOPPED)
        if isinstance(act, str):
            raise _unavailable(self._id, act)
        connector = self._runtime.act_connector(act)
        if isinstance(connector, str):
            raise _unavailable(self._id, connector)
        implementation = (
            ConnectorImplementation.SCRIPT
            if act.script_form
            else ConnectorImplementation.DECLARATIVE
        )
        note_execution(act.definition_version, implementation)
        return await connector.execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )

    async def _notebook(self, kind: KernelKind) -> tuple["KernelHost", LoadedNotebook] | None:
        if kind is KernelKind.INTAKE and not self._intake_reads():
            return None
        host = await self._runtime.ensure_started()
        state = self._runtime.state(kind, self._id)
        if state is None:
            return None
        if self._stopped():
            raise _unavailable(self._id, STOPPED)
        if isinstance(state, str):
            raise _unavailable(self._id, state)
        if host is None:
            raise _unavailable(self._id, "kernel_host_unavailable")
        return host, state

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        found = await self._notebook(KernelKind.INTAKE)
        if found is None:
            return await self._base.fetch_events(since)
        tick = await self._intake(found, TickRequest(TickOperation.EVENTS, since=_utc_text(since)))
        return list(tick.events)

    async def fetch_inventory(self) -> list[InventoryItem]:
        found = await self._notebook(KernelKind.INTAKE)
        if found is None:
            return await self._base.fetch_inventory()
        tick = await self._intake(found, TickRequest(TickOperation.INVENTORY))
        return list(tick.inventory)

    async def _intake(
        self, found: tuple["KernelHost", LoadedNotebook], request: TickRequest
    ) -> SealedTick:
        host, notebook = found
        port = self._runtime.port(notebook.spec(), request)
        started = datetime.now(UTC)
        operation: Literal["events", "inventory"] = (
            "events" if request.operation is TickOperation.EVENTS else "inventory"
        )
        since = _moment(request.since)
        outcome = await host.tick(notebook.kernel_id, request, port=CountingPort(port))
        try:
            if outcome.status is not TickStatus.DONE:
                raise _failed(self._id, outcome)
            if isinstance(port, SealingPort) and port.used:
                tick = self._local(notebook, port)
            else:
                tick = await self._remote(notebook, outcome)
            if outcome.advanced is not None:
                tick.advanced = outcome.advanced
            if tick.cursor_ahead():
                log.warning("notebook.cursor_ahead", kernel_id=notebook.kernel_id)
                raise CursorAheadError(f"{self._id}: {CURSOR_AHEAD}")
        except Exception:
            self._runtime.observe_tick(notebook.source_id, operation, since, started, outcome, None)
            raise
        delivered: list[object] = list(tick.events if operation == "events" else tick.inventory)
        self._runtime.observe_tick(
            notebook.source_id, operation, since, started, outcome, delivered
        )
        _note(tick)
        _to_silver(notebook, operation, started, port, outcome)
        return tick

    def _local(self, notebook: LoadedNotebook, port: SealingPort) -> SealedTick:
        tick = SealedTick(
            notebook.source_id,
            notebook.kernel_id,
            notebook.version,
            advanced=port.advanced,
            limit=port.limit(),
        )
        for read in port.reads:
            for candidate, entry, value in zip(
                read.candidates, read.entries, read.values, strict=True
            ):
                self._add(tick, candidate.transport_id, entry, value, candidate)
        return tick

    @staticmethod
    def _add(
        tick: SealedTick,
        transport_id: str | None,
        entry: SealedEntry,
        value: ConnectorEvent | InventoryItem | dict[str, ContractJson] | None,
        candidate: SealCandidate | None = None,
    ) -> None:
        if entry.reject is not None:
            tick.rejects.append(
                SealedReject(
                    reason=entry.reject,
                    state=entry.state,
                    transport_id=transport_id,
                    occurred_at=entry.occurred_at,
                    event_kind=candidate.event_kind if candidate is not None else None,
                )
            )
            return
        ref = SealedRef(entry.received_at, entry.item_id, entry.state)
        if isinstance(value, ConnectorEvent):
            tick.events.append(value)
            tick.refs[value.id] = ref
        elif isinstance(value, InventoryItem):
            tick.inventory.append(value)
            tick.refs[value.entity_id] = ref

    async def _remote(self, notebook: LoadedNotebook, outcome: TickOutcome) -> SealedTick:
        """A tick the holder of the kernel ran: its summary, the values from their seals."""
        summary = outcome.port
        rows_raw = summary.get("entries")
        rows = rows_raw if isinstance(rows_raw, list) else []
        limit_raw = summary.get("limit")
        tick = SealedTick(
            notebook.source_id,
            notebook.kernel_id,
            notebook.version,
            limit=_moment(limit_raw) if isinstance(limit_raw, str) else None,
        )
        entries: list[tuple[SealedEntry, str | None]] = []
        for row in rows:
            parsed = _summary_entry(row)
            if parsed is None:
                raise PermanentConnectorError(f"{self._id}: notebook_failed (summary_invalid)")
            entries.append(parsed)
        keys = [(e.received_at, e.item_id) for e, _ in entries if e.delivered]
        sealed = await self._runtime.payloads(keys)
        for entry, kind in entries:
            if not entry.delivered:
                self._add(tick, None, entry, None, None)
                if tick.rejects and kind is not None:
                    last = tick.rejects[-1]
                    tick.rejects[-1] = SealedReject(
                        last.reason, last.state, None, last.occurred_at, kind
                    )
                continue
            seal = sealed.get((entry.received_at, entry.item_id))
            if seal is None or seal.payload is None:
                raise ConnectorUnavailableError(
                    f"{self._id}: connector_unavailable ({PAYLOAD_UNAVAILABLE})"
                )
            value = _value_of(notebook, seal)
            if value is None:
                raise ConnectorUnavailableError(
                    f"{self._id}: connector_unavailable ({PAYLOAD_UNAVAILABLE})"
                )
            self._add(tick, None, entry, value)
        return tick

    async def query(self, kind: str, params: Mapping[str, ContractJson]) -> QueryResult:
        found = await self._notebook(KernelKind.REQUESTS)
        if found is None:
            return await self._base.query(kind, params)
        host, notebook = found
        plan = notebook.compiled.connector
        if plan is None or kind not in plan.queries:
            raise BrokerRefusedError(self._id, None, BrokerRefusal.NOT_OFFERED)
        query_kind = self._query_kind(notebook, kind)
        try:
            query_kind.params_model.model_validate(dict(params))
        except ValidationError:
            raise BrokerRefusedError(self._id, None, BrokerRefusal.PARAMS_REFUSED) from None
        request = TickRequest(TickOperation.QUERY, query=Query(kind, dict(params)))
        port = self._runtime.port(notebook.spec(), request)
        outcome = await host.tick(notebook.kernel_id, request, port=port)
        if outcome.status is not TickStatus.DONE:
            raise _failed(self._id, outcome)
        answer = outcome.answer
        if answer is None:
            raise PermanentConnectorError(f"{self._id}: notebook_failed ({ANSWER_MISSING})")
        sealed = (
            port.sealed_ids()
            if isinstance(port, SealingPort) and port.used
            else _summary_ids(outcome.port)
        )
        if any(ref not in sealed for ref in answer.refs):
            raise PermanentConnectorError(f"{self._id}: notebook_failed ({ANSWER_REF_UNKNOWN})")
        items: list[dict[str, ContractJson]] = [dict(r) for r in answer.records]
        model = query_kind.result_model
        if model is not None:
            for item in items:
                try:
                    model.model_validate(item)
                except ValidationError:
                    raise BrokerResponseError(
                        self._id, plan.queries[kind], BrokerRefusal.RECORD_INVALID, "<item>"
                    ) from None
        truncated = answer.truncated or len(items) > query_kind.max_items
        note_refs(answer.refs)
        return QueryResult(kind=kind, items=items[: query_kind.max_items], truncated=truncated)

    def _query_kind(self, notebook: LoadedNotebook, kind: str) -> QueryKind:
        base = self._base_compiled()
        candidates = [notebook.compiled] if base is None else [base, notebook.compiled]
        for compiled in candidates:
            found = resolve_query_kind(compiled, kind, kinds_for(notebook.namespaces))
            if isinstance(found, QueryKind):
                return found
        raise BrokerRefusedError(self._id, None, BrokerRefusal.NOT_OFFERED)


def _summary_entry(raw: JsonValue) -> tuple[SealedEntry, str | None] | None:
    if not isinstance(raw, list) or len(raw) != 8:
        return None
    _request, received, item, state, reject, occurred, delivered, kind = raw
    try:
        received_at = datetime.fromisoformat(str(received))
        entry = SealedEntry(
            item_id=UUID(str(item)),
            received_at=received_at,
            sha256="0" * 64,
            size=0,
            state=SealState(str(state)),
            reject=TransportReject(str(reject)) if reject is not None else None,
            occurred_at=_moment(occurred) if isinstance(occurred, str) else None,
            delivered=delivered is True,
        )
    except ValueError:
        return None
    if received_at.tzinfo is None:
        return None
    return entry, kind if isinstance(kind, str) else None


def _summary_ids(summary: JsonObject) -> frozenset[str]:
    rows = summary.get("entries")
    found: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, list) and len(row) == 8 and isinstance(row[2], str):
            found.add(row[2])
    return frozenset(found)


def _value_of(
    notebook: LoadedNotebook, seal: db.BronzeEvent
) -> ConnectorEvent | InventoryItem | None:
    """A delivered value again from its seal (the record mapping's result was sealed)."""
    if seal.payload is None or seal.request_name is None:
        return None
    mapped = notebook.record_of(seal.request_name)
    try:
        payload = json.loads(seal.payload)
        if not isinstance(payload, dict):
            return None
        if mapped is not None and mapped[0] == "inventory":
            return InventoryItem.model_validate(payload)
        return ConnectorEvent(
            id=seal.transport_id,
            kind=seal.event_kind,
            occurred_at=seal.occurred_at,
            entity_ids=list(seal.entity_ids),
            payload=payload,
        )
    except (ValueError, ValidationError):
        return None


_process: NotebookRuntime | None = None


def current() -> NotebookRuntime | None:
    return _process


def process_runtime(
    mode: Literal["baseline", "prod"],
    brokers: BrokerFactory,
    *,
    notebooks_dir: Path,
    candidate_brokers: CandidateBrokers | None = None,
    read_brokers: BrokerFactory | None = None,
) -> NotebookRuntime:
    """This process's runtime, created on first use: the seal writer and the kernel host
    on the process's database (``VIBESOAR_DATABASE_URL``). ``prod`` takes its leases and
    serves kernel calls there (ND6); ``baseline`` runs its kernels in this process alone
    (as ``content-baseline`` loads its definitions per process)."""
    global _process
    if _process is not None:
        return _process
    from vibesoar_db.engine import async_engine
    from vibesoar_db.rls import system_sessions
    from vibesoar_db.settings import DbSettings
    from vibesoar_layers.sealing import BronzeSealWriter
    from vibesoar_layers.settings import load_settings
    from vibesoar_worker.detection.store import signal_id
    from vibesoar_worker.flows.runner import RepositorySettings
    from vibesoar_worker.signals.intake import IntakeSettings

    engine = async_engine(DbSettings().database_url.get_secret_value())
    sessions = system_sessions(engine)

    def sink() -> SealSink:
        return BronzeSealWriter(sessions, item_id=signal_id, settings=load_settings())

    async def host(runtime: NotebookRuntime) -> "KernelHost":
        return await start_host(runtime, engine if mode == "prod" else None)

    repository = RepositorySettings()
    _process = NotebookRuntime(
        mode=mode,
        brokers=brokers,
        sink=sink,
        host=host,
        notebooks_dir=notebooks_dir,
        sessions=sessions,
        repository=repository.repository,
        branch=repository.branch,
        max_item_bytes=IntakeSettings().max_payload_bytes,
        candidate_brokers=candidate_brokers,
        controls=True,
        read_brokers=read_brokers,
        budgets=rate_budgets.current(),
    )
    return _process


async def start_host(runtime: NotebookRuntime, engine: AsyncEngine | None) -> "KernelHost":
    """The kernel host of ``runtime``, switched on (``notebooks*`` implies it, ND17):
    with ``engine`` its leases and kernel calls are the database's (``build_host``),
    without one every lease is this process's. The host also runs the capabilities' Gold
    kernels (NB-034, ``vibesoar_worker.capability_data``): the PROD ``gold.ipynb`` under
    ``notebooks``, the shipped ones under ``notebooks-baseline``. ``build_host`` builds
    one whenever the switch is on, so its ``None`` is never met."""
    from vibesoar_layers.calls import listen_connect
    from vibesoar_worker.capability_data.catalog import (
        BaselineNotebooks,
        NotebookSource,
        ProdNotebooks,
        repository_reader,
    )
    from vibesoar_worker.capability_data.runtime import GoldRuntime
    from vibesoar_worker.kernels.host import KernelHost
    from vibesoar_worker.kernels.host import install as install_host
    from vibesoar_worker.kernels.lease import LocalLeases
    from vibesoar_worker.kernels.runtime import build_host
    from vibesoar_worker.kernels.settings import KernelSettings, intake_tick_timeout

    settings = KernelSettings().model_copy(update={"enabled": True})
    gold: GoldRuntime | None = None
    if runtime._sessions is not None:
        source: NotebookSource
        if runtime.mode == "prod":
            from knots.repository import LocalGitRepository

            repository = (
                LocalGitRepository(runtime._repository, branch=runtime._branch)
                if runtime._repository is not None
                else None
            )
            source = ProdNotebooks(runtime._sessions, repository_reader(repository))
        else:
            source = BaselineNotebooks(runtime.notebooks_dir)
        gold = GoldRuntime(source, runtime._sessions)
    catalog = gold.catalog(runtime) if gold is not None else runtime
    ports = counting(runtime.port)
    if gold is not None:
        ports = gold.ports(ports)
    if engine is not None:
        built = await build_host(
            engine, catalog, ports=ports, settings=settings, observe=observe_requests
        )
        if built is None:
            raise RuntimeError("kernel host not started")
        host = built.host
    else:
        host = KernelHost(
            catalog=catalog,
            leases=LocalLeases(),
            settings=settings,
            ports=ports,
            observe=observe_requests,
            intake_timeout=intake_tick_timeout(),
        )
        await host.start()
        install_host(host)
    if gold is not None:
        await gold.start(host, connect=listen_connect(engine) if engine is not None else None)
        runtime.gold = gold
    _start_silver(runtime, gold)
    return host


def _start_silver(runtime: NotebookRuntime, gold: "GoldRuntime | None") -> None:
    """The Silver runtime of this process (NB-036), when ``VIBESOAR_SILVER_RECORDS_ENABLED``
    is on: the post-tick hook (:func:`_to_silver`) and NB-034's Silver sink. A test's own
    sessions (not an ``async_sessionmaker``) get no Silver."""
    from vibesoar_worker.silver_records import runtime as silver
    from vibesoar_worker.silver_records.settings import SilverSettings
    from vibesoar_worker.silver_records.wiring import build

    settings = SilverSettings()
    sessions = runtime._sessions
    if not settings.enabled or silver.current() is not None:
        return
    if not isinstance(sessions, async_sessionmaker):
        return
    built = build(
        sessions,
        repository=runtime._repository,
        branch=runtime._branch,
        baseline=runtime.notebooks_dir if runtime.mode == "baseline" else None,
        settings=settings,
    )
    silver.install(built)
    if gold is not None:
        gold.add_silver_sink(built.scheduled)


def install(runtime: NotebookRuntime | None) -> NotebookRuntime | None:
    """Make ``runtime`` this process's runtime; returns the previous one."""
    global _process
    previous, _process = _process, runtime
    return previous


__all__ = [
    "ACT_VERSION_CHANGED",
    "NAMESPACES",
    "SOURCE_CURSOR",
    "ActAtExecution",
    "BaselineNotebooks",
    "CursorAheadError",
    "LoadedNotebook",
    "NotebookConnector",
    "NotebookLoadError",
    "NotebookRuntime",
    "Recording",
    "SealedRef",
    "SealedReject",
    "SealedTick",
    "SealingPort",
    "act_at_execution",
    "current",
    "executing_act",
    "install",
    "kernel_of_stem",
    "load_baseline_notebooks",
    "moved_cursor",
    "note_refs",
    "process_runtime",
    "record_new_outcomes",
    "recording_seal",
    "start_host",
    "storage_id",
]
