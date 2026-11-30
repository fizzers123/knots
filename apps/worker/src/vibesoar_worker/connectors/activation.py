"""The active connector versions in this worker process (ADR 0018 section 5, step 8; CG18;
CN-021).

``VIBESOAR_CONNECTOR_SOURCE=content`` (the default since the cut-over): every content
product the worker reaches is an :class:`ActiveConnector`, a stable object the registries
hold. Behind it the :class:`ActivationRuntime` swaps the version:

- **Poll** (at most every 5 s, ``VIBESOAR_CONNECTOR_POLL_SECONDS``): the newest switch of
  ``connector_activations`` per connector (``promote``, ``rollback``, ``baseline``,
  ``upgrade``, ``break_glass``) and the emergency stops no resume has ended.
- **Load** a version this process has not loaded yet, only after every check passed **in
  this process**: the version is in PROD; its compiled hash equals the hash in the audit
  record of its activation (``connector.promoted_to_prod``, ``.baseline_activated``,
  ``.rolled_back`` or ``.break_glass`` on ``connector_version:<id>:<n>``); the stored value
  hashes to it and passes today's kinds and guardrail suite (``verify_compiled``); its
  files at the commit (or the shipped baseline) hash to the version's content hash; and
  its **replay tests** pass here (CN-022's ``replay_definition``). Only then the version
  is swapped behind the runner: a call in progress finishes on the version it started on.
  Script actions run in this worker's sandbox (CN-023, ``SandboxScriptRunner``).
- **Loaded:** one ``connector_loads`` row (``loaded``, then a heartbeat on every poll), one
  ``connector_test_runs`` row (environment ``PROD``, this process), one
  ``connector.loaded`` event, and ``knots_connector_version_info{connector,version}``.
- **Refused:** the process keeps the version it had, writes one ``connector_loads`` row
  (``refused`` with the refusal), one ``connector.load_refused`` event, and the version
  becomes ``degraded`` (rollback is then possible). A refused version is not retried here.
- **Nothing loadable** (no activation yet, every version refused, the instance outside
  the egress allowlist): the connector is **not called**. Every call fails with
  ``connector_unavailable``, its sections show unavailable, and ``/readyz`` lists
  ``connector_unavailable:<id>`` without failing the process. No fallback to code.
- **Emergency stop** (K18): while a stop is open every call fails the same way, the
  version stays loaded, and a resume makes it callable again on the next poll.
- **Not yet verifiable:** the audit writer chains the activation's record within seconds;
  until then (``VIBESOAR_CONNECTOR_RECORD_GRACE_SECONDS``, 30) the process waits.

The same loop drives the shadows of a version in TEST (:mod:`.shadow`) and flushes their
counts. Events are written as KNOTS (``vibesoar``) on the aggregate ``connector_version``
(``<connector id>:<version>``): one audit record each and no activity entry (BD-001: no
work item); from deploy-test on each one carries the version's justification. Payloads,
logs and metrics hold ids, versions, hashes, refusal codes and test ids, never a value.
"""

import asyncio
import os
import re
import socket
import weakref
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final
from uuid import UUID, uuid4

import structlog
from prometheus_client import REGISTRY
from prometheus_client.core import GaugeMetricFamily, Metric
from prometheus_client.registry import Collector
from pydantic import Field, JsonValue
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import distinct_on, insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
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
from vibesoar_connector_sdk.content import DefinitionRefusedError, read_folder, verify_compiled
from vibesoar_connector_sdk.content.layout import candidates, path_of
from vibesoar_connector_sdk.http import AsyncTransport, EgressDeniedError, HttpPolicy, HttpTransport
from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_connector_sdk.plan import CompiledDefinition, ScriptImplementation
from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_connectors_mock.remote import DEFAULT_WORLD_URL, PROD_TENANT
from vibesoar_contracts.base import JsonValue as ContractJson
from vibesoar_contracts.connector_content import (
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_BREAK_GLASS,
    AUDIT_LOAD_REFUSED,
    AUDIT_LOADED,
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_ROLLED_BACK,
    CONNECTOR_IN_PROD_STATUSES,
    OPTIONAL_CONNECTORS,
    SWITCH_KINDS,
    ConnectorActivationKind,
    ConnectorCheckKind,
    ConnectorLoadRefusal,
    ConnectorLoadStatus,
    ConnectorProcessKind,
    ConnectorRole,
    ConnectorRunStatus,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorTestEnvironment,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import Capability
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.instances import (
    NOT_CONFIGURED,
    InstanceNotConfiguredError,
    instance_key,
    is_code_connector,
    resolve_instance,
)
from vibesoar_worker.connectors.loader import (
    INSTANCE_USER_AGENT,
    SOURCE_ORDER,
    SUITE_IDS,
    WORLD_USER_AGENT,
    ConnectorNotLoadedError,
    UnavailableConnector,
    VersionedConnector,
)
from vibesoar_worker.connectors.replay import (
    FileSettings,
    ReplayReport,
    VersionFilesError,
    proven_names,
    replay_definition,
    stored_compiled,
    version_files,
)
from vibesoar_worker.connectors.scripts import (
    SandboxNotebookPlanner,
    SandboxScriptRunner,
    act_notebook_script,
)
from vibesoar_worker.connectors.shadow import ReadRecord, note_read, recording_read
from vibesoar_worker.connectors.versions import DefinitionVersion
from vibesoar_worker.secrets_provider import connector_secrets

log = structlog.get_logger("vibesoar.connectors.activation")

type Sessions = Callable[[], AbstractAsyncContextManager[AsyncSession]]

PROCESS_KIND: Final = ConnectorProcessKind.WORKER
SYSTEM_ACTOR: Final = "vibesoar"
AGGREGATE_TYPE: Final = "connector_version"
WORLD_SERVICE: Final = "mock-world"
INSTANCE_SERVICE: Final = "connector-instance"
ACTIVATION_RECORDS: Final = (
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_ROLLED_BACK,
    AUDIT_BREAK_GLASS,
)
"""Audit records that state the compiled hash of an activated version."""
SWITCHES: Final = sorted(SWITCH_KINDS | {ConnectorActivationKind.BASELINE})
CONTENT_IDS: Final = tuple(
    dict.fromkeys(
        cid
        for cid in (*SUITE_IDS, *SOURCE_ORDER, *sorted(OPTIONAL_CONNECTORS))
        if not is_code_connector(cid)
    )
)
"""Every content product of the worker (the action suite and the signal sources), and the
optional ones (``OPTIONAL_CONNECTORS``, AN-034), which are loaded once the life cycle
promoted a version and are never "unavailable" before."""
NO_VERSION: Final = "no_version"
NOT_INITIALISED: Final = "not_initialised"
STOPPED: Final = "connector_stopped"
UNAVAILABLE_PREFIX: Final = "connector_unavailable:"
METRIC: Final = "knots_connector_version_info"
CAPABILITIES_DIR: Final = "capabilities"
"""Where an Act notebook's file is in the content repository (NB-050c)."""


class ActivationSettings(BaseSettings):
    """``VIBESOAR_CONNECTOR_*`` of the activation loop."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CONNECTOR_", env_file=".env", extra="ignore", frozen=True
    )

    poll_seconds: float = Field(default=5.0, gt=0, le=5.0)
    """ADR 0018 section 5: every process polls the activations at most every 5 s."""
    record_grace_seconds: float = Field(default=30.0, ge=0, le=600)
    """How long a new activation may wait for the audit writer to chain its record."""
    first_load_seconds: float = Field(default=20.0, gt=0, le=120)
    """How long a first call (a registry's ``describe``) waits for the first poll."""
    process_instance: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_.:-]{0,127}$")
    """This process in ``connector_loads``; default ``worker:<host>:<pid>``."""


def process_instance(kind: ConnectorProcessKind, configured: str | None = None) -> str:
    """``worker:knots-worker-1:7``: lower case, other characters replaced, at most 128."""
    if configured is not None:
        return configured
    host = re.sub(r"[^a-z0-9_.-]+", "-", socket.gethostname().lower()).strip("-.") or "host"
    return f"{kind.value}:{host}:{os.getpid()}"[:128]


class LoadRefusedError(Exception):
    """This process does not load a version. Codes only, never a value."""

    def __init__(
        self,
        refusal: ConnectorLoadRefusal,
        check: str,
        *,
        failed_test_ids: Sequence[str] = (),
        guardrail_failures: int = 0,
    ) -> None:
        super().__init__(f"{refusal.value}: {check}")
        self.refusal = refusal
        self.check = check
        self.failed_test_ids = tuple(failed_test_ids)
        self.guardrail_failures = guardrail_failures


_CHECK_REFUSAL: Final = {
    ConnectorCheckKind.SCHEMA: ConnectorLoadRefusal.UNREADABLE,
    ConnectorCheckKind.COMPILE: ConnectorLoadRefusal.UNREADABLE,
    ConnectorCheckKind.KINDS: ConnectorLoadRefusal.KINDS_FAILED,
    ConnectorCheckKind.GUARDRAILS: ConnectorLoadRefusal.GUARDRAILS_FAILED,
}


def verify_value(row: db.ConnectorVersion, recorded: str | None) -> CompiledDefinition:
    """The stored compiled value against the hash of its activation's audit record, and
    today's kinds and guardrails (CG18). Raises ``LoadRefusedError``."""
    if row.status not in CONNECTOR_IN_PROD_STATUSES:
        raise LoadRefusedError(ConnectorLoadRefusal.UNREADABLE, "not_in_prod")
    if recorded is None:
        raise LoadRefusedError(ConnectorLoadRefusal.HASH_MISMATCH, "record_missing")
    if row.compiled_sha256 != recorded:
        raise LoadRefusedError(ConnectorLoadRefusal.HASH_MISMATCH, "hash_mismatch")
    data = stored_compiled(row)
    if data is None:
        raise LoadRefusedError(ConnectorLoadRefusal.UNREADABLE, "no_compiled_value")
    try:
        return verify_compiled(data, recorded)
    except DefinitionRefusedError as error:
        first = error.refusals[0]
        if first.reason.value == ConnectorLoadRefusal.HASH_MISMATCH.value:
            raise LoadRefusedError(ConnectorLoadRefusal.HASH_MISMATCH, "hash_mismatch") from None
        refusal = _CHECK_REFUSAL.get(first.check, ConnectorLoadRefusal.UNREADABLE)
        raise LoadRefusedError(
            refusal,
            first.reason.value,
            guardrail_failures=len(error.refusals)
            if refusal is ConnectorLoadRefusal.GUARDRAILS_FAILED
            else 0,
        ) from None


@dataclass(frozen=True)
class Loaded:
    """One version this process loaded: the connectors of its roles and its broker."""

    version_id: UUID
    definition: DefinitionVersion
    compiled: CompiledDefinition
    broker: RequestBroker
    connectors: Mapping[ConnectorRole, VersionedConnector]

    def request_for(self, role: ConnectorRole, operation: str) -> str | None:
        """The named request ``fetch_events`` or ``fetch_inventory`` sends for ``role``."""
        blocks = (
            (self.compiled.source, self.compiled.connector)
            if role is ConnectorRole.SOURCE
            else (self.compiled.connector, self.compiled.source)
        )
        for block in blocks:
            if block is None:
                continue
            plan = block.events if operation == "events" else block.inventory
            if plan is not None:
                return plan.request
        return None


@dataclass
class Slot:
    """One content connector in this process."""

    connector_id: str
    roles: tuple[ConnectorRole, ...]
    loaded: Loaded | None = None
    code: str = NO_VERSION
    """Why the connector is unavailable while nothing is loaded."""
    stopped: bool = False
    refused: set[UUID] = field(default_factory=set)
    instance_key: str | None = None
    """The instance the loaded version's broker was built on (the ``connectors`` domain,
    FT-061): when the version in force changes it, the version is loaded again on it."""

    @property
    def available(self) -> bool:
        return self.loaded is not None and not self.stopped


def replaced_block(compiled: CompiledDefinition, role: ConnectorRole) -> bool:
    """Whether ``role`` reads the block the source's intake notebook replaces (NB-025): the
    source block, or the connector block of a connector-only product. A source-backed
    product's connector block (detection's read of the product's own events) is not."""
    if compiled.source is None:
        return True
    return role is ConnectorRole.SOURCE


class ActiveConnector:
    """The ``Connector`` of one content product and role: every call goes to the version
    loaded right now, or fails without reaching the product (CG18, K18)."""

    def __init__(
        self, runtime: "ActivationRuntime", connector_id: str, role: ConnectorRole
    ) -> None:
        self._runtime = runtime
        self._id = connector_id
        self.role = role

    def __repr__(self) -> str:
        return f"ActiveConnector({self._id!r}, role={self.role.value})"

    @property
    def connector_id(self) -> str:
        return self._id

    async def _current(self) -> tuple[VersionedConnector, Loaded]:
        await self._runtime.ensure_started()
        slot = self._runtime.slot(self._id)
        loaded = slot.loaded
        if slot.stopped:
            raise ConnectorNotLoadedError(f"{self._id}: connector_unavailable ({STOPPED})")
        connector = loaded.connectors.get(self.role) if loaded is not None else None
        if loaded is None or connector is None:
            code = slot.code if loaded is None else "role_not_offered"
            raise ConnectorNotLoadedError(f"{self._id}: connector_unavailable ({code})")
        return connector, loaded

    def loaded_version(self) -> DefinitionVersion | None:
        loaded = self._runtime.slot(self._id).loaded
        return loaded.definition if loaded is not None else None

    async def describe(self) -> ConnectorDescription:
        """Refused while nothing has ever been activated (a fresh database before the API
        activated the baseline), so a registry is built again later, never without the
        actions of the version that is about to arrive."""
        await self._runtime.ensure_started()
        if not self._runtime.initialised:
            raise ConnectorNotLoadedError(f"{self._id}: connector_unavailable ({NOT_INITIALISED})")
        slot = self._runtime.slot(self._id)
        loaded = slot.loaded
        connector = loaded.connectors.get(self.role) if loaded is not None else None
        if connector is None:
            return await UnavailableConnector(self._id, slot.code).describe()
        return await connector.describe()

    async def health(self) -> HealthReport:
        connector, _ = await self._current()
        return await connector.health()

    def _replaced(self, loaded: "Loaded") -> bool:
        return replaced_block(loaded.compiled, self.role)

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        """A first notebook of the source shadows this PROD read (never waits or raises)."""
        connector, loaded = await self._current()
        note_read(loaded.definition, loaded.request_for(self.role, "events"))
        started = datetime.now(UTC)
        items = await connector.fetch_events(since)
        shadow.after_connector_read(
            self._id, "events", since, started, items, replaced=self._replaced(loaded)
        )
        return items

    async def fetch_inventory(self) -> list[InventoryItem]:
        connector, loaded = await self._current()
        note_read(loaded.definition, loaded.request_for(self.role, "inventory"))
        started = datetime.now(UTC)
        items = await connector.fetch_inventory()
        shadow.after_connector_read(
            self._id, "inventory", None, started, items, replaced=self._replaced(loaded)
        )
        return items

    async def query(self, kind: str, params: Mapping[str, ContractJson]) -> QueryResult:
        """The source's requests notebook candidate answers the same query (NB-025)."""
        connector, _ = await self._current()
        result = await connector.query(kind, params)
        shadow.after_connector_query(self._id, kind, params, result.items)
        return result

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        connector, _ = await self._current()
        return await connector.execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )


class VersionCollector(Collector):
    """``knots_connector_version_info{connector,version}``: 1 per version this process
    runs. It describes no names, so the API's and the worker's collectors can both be
    registered in one interpreter (tests)."""

    def __init__(self) -> None:
        self._runtimes: weakref.WeakSet[ActivationRuntime] = weakref.WeakSet()

    def add(self, runtime: "ActivationRuntime") -> None:
        self._runtimes.add(runtime)

    def describe(self) -> Iterable[Metric]:
        return []

    def collect(self) -> Iterable[Metric]:
        family = GaugeMetricFamily(
            METRIC,
            "The connector definition version this process calls (1), by connector and version",
            labels=["connector", "version"],
        )
        for runtime in list(self._runtimes):
            for connector_id, version in runtime.loaded_versions().items():
                family.add_metric([connector_id, str(version)], 1)
        yield family


COLLECTOR: Final = VersionCollector()
REGISTRY.register(COLLECTOR)


async def open_stops(session: AsyncSession, ids: Sequence[str]) -> set[str]:
    """The ids of ``ids`` with an emergency stop that no resume has ended (K18): a
    connector's, or a source's stop of its Bronze notebooks (NB-015)."""
    if not ids:
        return set()
    flags = await session.execute(
        select(
            db.ConnectorActivation.id,
            db.ConnectorActivation.connector_id,
            db.ConnectorActivation.kind,
            db.ConnectorActivation.ends_activation_id,
        ).where(
            db.ConnectorActivation.connector_id.in_(ids),
            db.ConnectorActivation.kind.in_(
                [ConnectorActivationKind.STOP, ConnectorActivationKind.RESUME]
            ),
        )
    )
    stops: dict[UUID, str] = {}
    ended: set[UUID] = set()
    for activation_id, connector_id, kind, ends in flags:
        if kind is ConnectorActivationKind.STOP:
            stops[activation_id] = connector_id
        elif ends is not None:
            ended.add(ends)
    return {cid for stop_id, cid in stops.items() if stop_id not in ended}


def _roles(connector_id: str) -> tuple[ConnectorRole, ...]:
    roles: list[ConnectorRole] = []
    if connector_id in SUITE_IDS or connector_id in OPTIONAL_CONNECTORS:
        roles.append(ConnectorRole.CONNECTOR)
    if connector_id in SOURCE_ORDER:
        roles.append(ConnectorRole.SOURCE)
    return tuple(roles)


def _offers(compiled: CompiledDefinition, role: ConnectorRole) -> bool:
    return (compiled.connector if role is ConnectorRole.CONNECTOR else compiled.source) is not None


def _resource(row: db.ConnectorVersion) -> str:
    return f"{AGGREGATE_TYPE}:{row.connector_id}:{row.version}"


class ActivationRuntime:
    """The active versions of one worker process, and the shadows of its candidates."""

    def __init__(
        self,
        *,
        sessions: Sessions,
        secrets: SecretsProvider,
        base_url: str = DEFAULT_WORLD_URL,
        tenant: str = PROD_TENANT,
        egress: EgressPolicy | None = None,
        policy: HttpPolicy | None = None,
        transport: AsyncTransport | None = None,
        files: FileSettings | None = None,
        settings: ActivationSettings | None = None,
        shadow_settings: shadow.ShadowSettings | None = None,
        connector_ids: Sequence[str] = CONTENT_IDS,
        instance: str | None = None,
        replay: bool = True,
    ) -> None:
        """``transport``: a test transport under the content transport. ``files``: where
        the versions' files are (default: ``FileSettings.from_env()``). ``replay``: run the
        replay tests at load (only tests switch it off).

        ``_content_transports`` holds one egress-checked transport per base URL (CG2: one
        per instance endpoint). ``_act_keys`` holds the checked Act candidates against a
        stored PROD version (a script form's file is read once per version, NB-050c)."""
        self.settings = settings if settings is not None else ActivationSettings()
        self.instance = instance or process_instance(PROCESS_KIND, self.settings.process_instance)
        self._sessions = sessions
        self._secrets = secrets
        self._base_url = base_url
        self._tenant = tenant
        self._egress = egress
        self._policy = policy
        self._transport = transport
        self._files = files
        self._run_replay = replay
        self._slots = {cid: Slot(cid, _roles(cid)) for cid in connector_ids}
        self._content_transports: dict[str, HttpTransport | str] = {}
        self.shadows = shadow.ShadowRecorder(shadow_settings)
        self._shadow_keys: dict[tuple[UUID, ConnectorShadowKind], object] = {}
        self._act_keys: dict[tuple[UUID, UUID], shadow.ActPlanCandidate] = {}
        self._started = False
        self._polled = False
        self._any_activation = False
        self._starting: asyncio.Lock | None = None
        self._polling: asyncio.Lock | None = None
        self._loop_task: asyncio.Task[None] | None = None
        self._stop: asyncio.Event | None = None
        COLLECTOR.add(self)

    def __repr__(self) -> str:
        return f"ActivationRuntime(process={self.instance}, connectors={len(self._slots)})"

    def connector(self, connector_id: str, role: ConnectorRole) -> ActiveConnector:
        if connector_id not in self._slots:
            msg = f"{connector_id} is not a content connector of this process"
            raise KeyError(msg)
        return ActiveConnector(self, connector_id, role)

    def slot(self, connector_id: str) -> Slot:
        return self._slots[connector_id]

    def version_of(self, connector_id: str) -> DefinitionVersion | None:
        """The version this process runs ``connector_id``'s actions with (CG16)."""
        slot = self._slots.get(connector_id)
        loaded = slot.loaded if slot is not None else None
        return loaded.definition if loaded is not None else None

    def loaded_versions(self) -> dict[str, int]:
        return {
            cid: slot.loaded.definition.version
            for cid, slot in sorted(self._slots.items())
            if slot.loaded is not None
        }

    def unavailable(self) -> list[str]:
        """``/readyz``: ``connector_unavailable:<id>`` for every connector not callable."""
        if not self._started:
            return []
        return [
            f"{UNAVAILABLE_PREFIX}{cid}"
            for cid, s in sorted(self._slots.items())
            if not s.available
            and not (cid in OPTIONAL_CONNECTORS and s.loaded is None and s.code == NO_VERSION)
        ]

    @property
    def started(self) -> bool:
        return self._started

    @property
    def initialised(self) -> bool:
        """A poll succeeded and at least one connector has an activation."""
        return self._polled and self._any_activation

    async def ensure_started(self) -> None:
        """The first poll, once, then the loop in the background (a first call waits for
        it at most ``first_load_seconds``; the loop keeps trying after that)."""
        if self._started:
            return
        if self._starting is None:
            self._starting = asyncio.Lock()
        async with self._starting:
            first_poll_done_by_another_caller = self.started
            if first_poll_done_by_another_caller:
                return
            try:
                async with asyncio.timeout(self.settings.first_load_seconds):
                    await self._safe("poll", self.poll)
            except TimeoutError:
                log.warning("connector.first_load_slow", process=self.instance)
            self._started = True
            self._stop = asyncio.Event()
            self._loop_task = asyncio.get_running_loop().create_task(
                self.run(self._stop), name="connector-activation"
            )

    async def start(self) -> None:
        await self.ensure_started()

    async def run(self, stop: asyncio.Event) -> None:
        """Poll and flush until ``stop`` is set; flush once more at the end."""
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=self.settings.poll_seconds)
                break
            except TimeoutError:
                pass
            await self.tick()
        await self._safe("flush", self.flush)

    async def aclose(self) -> None:
        if self._stop is not None:
            self._stop.set()
        if self._loop_task is not None:
            await self._loop_task
            self._loop_task = None

    async def tick(self) -> None:
        await self._safe("poll", self.poll)
        await self._safe("flush", self.flush)

    async def flush(self) -> None:
        await self.shadows.flush(self._sessions)

    async def _safe(self, what: str, step: Callable[[], Awaitable[None]]) -> None:
        """Run one step and log its failure: the database may be down, so the loop tries
        again next time."""
        try:
            await step()
        except Exception as error:
            log.warning(
                "connector.runtime_step_failed",
                step=what,
                error_type=type(error).__name__,
                process=self.instance,
            )

    async def poll(self) -> None:
        """One poll; polls never overlap (the loop and a caller)."""
        if self._polling is None:
            self._polling = asyncio.Lock()
        async with self._polling:
            await self._poll()

    async def _poll(self) -> None:
        """A loaded version whose instance changed (the connectors domain moved the product,
        FT-061) is loaded again, verified, on the new instance. A version whose switch the
        audit writer has not chained yet (a stack started after the reset activated the
        baseline) is not refused: the previous version keeps running, and nothing is
        degraded (CN-040)."""
        ids = list(self._slots)
        due: list[tuple[db.ConnectorVersion, str | None]] = []
        async with self._sessions() as session:
            db_now = (await session.execute(select(func.now()))).scalar_one()
            switches = await self._switches(session, ids)
            stopped = await self._stopped(session, ids)
            heartbeat: list[UUID] = []
            for connector_id, slot in self._slots.items():
                slot.stopped = connector_id in stopped
                found = switches.get(connector_id)
                if found is None:
                    continue
                activation, row = found
                loaded = slot.loaded
                if loaded is not None and loaded.version_id == row.id:
                    if slot.instance_key == self._instance_key(connector_id):
                        heartbeat.append(row.id)
                        continue
                    log.info("connector.instance_changed", connector=connector_id)
                if row.id in slot.refused:
                    continue
                recorded = await self._recorded_sha256(session, row, activation)
                age = (db_now - activation.activated_at).total_seconds()
                if recorded is None and (
                    age < self.settings.record_grace_seconds
                    or await self._record_pending(row, activation)
                ):
                    log.info("connector.load_waiting_for_record", connector=connector_id)
                    continue
                due.append((row, recorded))
            if heartbeat:
                await session.execute(
                    update(db.ConnectorLoad)
                    .where(
                        db.ConnectorLoad.process_instance == self.instance,
                        db.ConnectorLoad.version_id.in_(heartbeat),
                    )
                    .values(last_seen_at=func.now())
                    .execution_options(synchronize_session=False)
                )
            await session.commit()
        self._polled = True
        self._any_activation = self._any_activation or bool(switches)
        for row, recorded in due:
            await self._load(row, recorded)
        await self._safe("candidates", self._refresh_candidates)

    async def _switches(
        self, session: AsyncSession, ids: Sequence[str]
    ) -> dict[str, tuple[db.ConnectorActivation, db.ConnectorVersion]]:
        rows = await session.execute(
            select(db.ConnectorActivation, db.ConnectorVersion)
            .join(db.ConnectorVersion, db.ConnectorVersion.id == db.ConnectorActivation.version_id)
            .where(
                db.ConnectorActivation.connector_id.in_(ids),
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
        return {activation.connector_id: (activation, row) for activation, row in rows}

    async def _stopped(self, session: AsyncSession, ids: Sequence[str]) -> set[str]:
        """The connectors with an emergency stop that no resume has ended (K18)."""
        return await open_stops(session, ids)

    async def _recorded_sha256(
        self, session: AsyncSession, row: db.ConnectorVersion, activation: db.ConnectorActivation
    ) -> str | None:
        """The compiled hash that the audit record of exactly this switch states. A record of
        an earlier switch of the same version never counts (CN-040: an activation row
        without its own record is refused). A rollback is recorded on the version it leaves
        (LY-040): the target's hash is ``toCompiledSha256``; reading ``compiledSha256``
        refused every rollback."""
        found = (
            await session.execute(
                select(db.AuditRecord.action, db.AuditRecord.resource, db.AuditRecord.details)
                .where(
                    db.AuditRecord.action.in_(ACTIVATION_RECORDS),
                    db.AuditRecord.resource.startswith(
                        f"{AGGREGATE_TYPE}:{row.connector_id}:", autoescape=True
                    ),
                    db.AuditRecord.details["payload"]["activationId"].astext == str(activation.id),
                )
                .order_by(db.AuditRecord.seq.desc())
                .limit(1)
            )
        ).one_or_none()
        if found is None:
            return None
        action, resource, details = found
        payload = details.get("payload") if isinstance(details, dict) else None
        if not isinstance(payload, dict):
            return None
        if action == AUDIT_ROLLED_BACK:
            if payload.get("toVersion") != row.version:
                return None
            value = payload.get("toCompiledSha256")
        else:
            if resource != _resource(row):
                return None
            value = payload.get("compiledSha256")
        return value if isinstance(value, str) else None

    async def _record_pending(
        self, row: db.ConnectorVersion, activation: db.ConnectorActivation
    ) -> bool:
        """The switch's record is still in the outbox, not yet chained by the audit writer.
        Its own short transaction in system scope: events without a work item are visible
        to KNOTS' own processes only (migration 0010). Any version of the connector counts:
        a rollback is recorded on the version it leaves (LY-040)."""
        async with self._sessions() as session:
            await apply_system_scope(session)
            found = await session.scalar(
                select(db.OutboxEvent.id)
                .where(
                    db.OutboxEvent.event_type.in_(ACTIVATION_RECORDS),
                    db.OutboxEvent.aggregate_type == AGGREGATE_TYPE,
                    db.OutboxEvent.aggregate_id.startswith(f"{row.connector_id}:", autoescape=True),
                    db.OutboxEvent.audit_processed_at.is_(None),
                    db.OutboxEvent.payload["activationId"].astext == str(activation.id),
                )
                .limit(1)
            )
            await session.rollback()
        return found is not None

    def _file_settings(self) -> FileSettings:
        if self._files is None:
            self._files = FileSettings.from_env()
        return self._files

    def _transport_for_content(self, base_url: str | None = None) -> HttpTransport | str:
        """One egress-checked transport per base URL (the mock world's, or an instance's
        own endpoint from the ``connectors`` domain, FT-061), or the refusal code when the
        deployment does not allow the instance (CG2)."""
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
        """The instance in force (``instances.resolve_instance``), or a refusal code."""
        try:
            return resolve_instance(connector_id, base_url=self._base_url, tenant=self._tenant)
        except InstanceNotConfiguredError:
            return NOT_CONFIGURED
        except ValueError:
            return "instance_invalid"

    def _instance_key(self, connector_id: str) -> str:
        found = self._instance(connector_id)
        return found if isinstance(found, str) else instance_key(found)

    def broker(
        self,
        compiled: CompiledDefinition,
        *,
        read_only: bool = False,
        instance: ConnectorInstance | None = None,
    ) -> RequestBroker | str:
        """A broker for ``compiled`` on its instance in force (or ``instance``), or a
        refusal code that names the deployment (``egress_denied``, ``instance_invalid``,
        ``instance_not_configured``). A PROD version's non-``GET`` reads and native dry
        runs passed the purity proof at the gate (or are the baseline's, CG7, K6); a
        candidate's broker (``read_only``) counts none of them as proven, so a shadow sends
        ``GET`` reads only."""
        found = instance if instance is not None else self._instance(compiled.id)
        if isinstance(found, str):
            return found
        transport = self._transport_for_content(found.base_url)
        if isinstance(transport, str):
            return transport
        try:
            return RequestBroker(
                found,
                compiled,
                self._secrets,
                transport,
                proven=frozenset() if read_only else proven_names(compiled),
                read_only=read_only,
            )
        except BrokerRefusedError as error:
            if error.code.value == "egress_denied":
                return "egress_denied"
            raise LoadRefusedError(ConnectorLoadRefusal.KINDS_FAILED, error.code.value) from None
        except ValueError:
            return "instance_invalid"

    async def _replay(
        self, compiled: CompiledDefinition, files: Mapping[str, bytes]
    ) -> ReplayReport | None:
        if not self._run_replay:
            return None
        report = await replay_definition(compiled, files)
        return report

    def _build(
        self,
        row: db.ConnectorVersion,
        compiled: CompiledDefinition,
        files: Mapping[str, bytes],
        broker: RequestBroker,
    ) -> Loaded:
        slot = self._slots[row.connector_id]
        definition = DefinitionVersion(
            connector_id=row.connector_id,
            version=row.version,
            compiled_sha256=row.compiled_sha256 or "",
            content_sha256=row.content_sha256,
        )
        plan = compiled.connector
        scripted = plan is not None and any(
            isinstance(i, ScriptImplementation) for i in plan.actions.values()
        )
        try:
            scripts = (
                SandboxScriptRunner.for_folder(read_folder(row.connector_id, files))
                if scripted
                else None
            )
            built = {
                role: VersionedConnector(
                    compiled, broker, role=role, version=definition, scripts=scripts
                )
                for role in slot.roles
                if _offers(compiled, role)
            }
        except DefinitionRefusedError:
            raise LoadRefusedError(ConnectorLoadRefusal.UNREADABLE, "files_refused") from None
        except BrokerRefusedError as error:
            raise LoadRefusedError(ConnectorLoadRefusal.KINDS_FAILED, error.code.value) from None
        if not built:
            raise LoadRefusedError(ConnectorLoadRefusal.KINDS_FAILED, "role_not_offered")
        return Loaded(row.id, definition, compiled, broker, built)

    async def _load(self, row: db.ConnectorVersion, recorded: str | None) -> None:
        """An instance the deployment refuses is not a fault of the version: it is neither
        refused nor degraded, and the connector stays unavailable. When the connectors
        domain moved this product to such an instance (FT-061), the old instance is no
        longer the one in force, so it is not called either."""
        started = datetime.now(UTC)
        report: ReplayReport | None = None
        slot = self._slots[row.connector_id]
        try:
            compiled = verify_value(row, recorded)
            try:
                files = await version_files(self._file_settings(), row)
            except VersionFilesError as error:
                refusal = (
                    ConnectorLoadRefusal.HASH_MISMATCH
                    if error.code == "hash_mismatch"
                    else ConnectorLoadRefusal.UNREADABLE
                )
                raise LoadRefusedError(refusal, error.code) from None
            report = await self._replay(compiled, files)
            if report is not None and report.failed:
                raise LoadRefusedError(
                    ConnectorLoadRefusal.REPLAY_FAILED,
                    "replay",
                    failed_test_ids=[t.test_id for t in report.failed],
                )
            instance = self._instance(row.connector_id)
            broker = (
                instance if isinstance(instance, str) else self.broker(compiled, instance=instance)
            )
            if isinstance(broker, str):
                if slot.loaded is not None and slot.loaded.version_id == row.id:
                    slot.loaded = None
                    slot.instance_key = None
                if slot.loaded is None:
                    slot.code = broker
                log.warning("connector.instance_refused", connector=row.connector_id, code=broker)
                return
            loaded = self._build(row, compiled, files, broker)
        except LoadRefusedError as refused:
            await self._refuse(row, refused, report, started)
            return
        previous = slot.loaded
        async with self._sessions() as session:
            await self._record_run(session, row, report, started)
            await self._record_load(session, row, ConnectorLoadStatus.LOADED, None)
            payload: dict[str, JsonValue] = {
                **self._identity(row),
                "compiledSha256": row.compiled_sha256,
                "fromVersion": previous.definition.version if previous is not None else None,
                "roles": [r.value for r in loaded.connectors],
                "testsTotal": report.total if report is not None else 0,
                "testsPassed": len(report.tests) - len(report.failed) if report is not None else 0,
            }
            self._event(session, AUDIT_LOADED, row, payload)
            await session.commit()
        slot.loaded = loaded
        slot.code = "loaded"
        slot.instance_key = None if isinstance(instance, str) else instance_key(instance)
        log.info(
            "connector.loaded",
            connector=row.connector_id,
            version=row.version,
            compiled_sha256=row.compiled_sha256,
            process=self.instance,
            from_version=previous.definition.version if previous is not None else None,
        )

    async def _refuse(
        self,
        row: db.ConnectorVersion,
        refused: LoadRefusedError,
        report: ReplayReport | None,
        started: datetime,
    ) -> None:
        slot = self._slots[row.connector_id]
        kept = slot.loaded
        async with self._sessions() as session:
            await self._record_run(session, row, report, started)
            await self._record_load(session, row, ConnectorLoadStatus.REFUSED, refused.refusal)
            degraded = await self._degrade(session, row.id)
            payload: dict[str, JsonValue] = {
                **self._identity(row),
                "refusal": refused.refusal.value,
                "check": refused.check,
                "degraded": degraded,
                "guardrailFailures": refused.guardrail_failures,
                "failedTestIds": list(refused.failed_test_ids[:50]),
                "keptVersion": kept.definition.version if kept is not None else None,
            }
            self._event(session, AUDIT_LOAD_REFUSED, row, payload)
            await session.commit()
        slot.refused.add(row.id)
        if kept is None:
            slot.code = refused.refusal.value
        log.warning(
            "connector.load_refused",
            connector=row.connector_id,
            version=row.version,
            refusal=refused.refusal.value,
            check=refused.check,
            process=self.instance,
            kept=kept.definition.version if kept is not None else None,
        )

    async def _degrade(self, session: AsyncSession, version_id: UUID) -> bool:
        changed = await session.execute(
            update(db.ConnectorVersion)
            .where(
                db.ConnectorVersion.id == version_id,
                db.ConnectorVersion.status == ConnectorVersionStatus.IN_PROD,
            )
            .values(status=ConnectorVersionStatus.DEGRADED, degraded_at=func.now())
            .returning(db.ConnectorVersion.id)
            .execution_options(synchronize_session=False)
        )
        return changed.scalar_one_or_none() is not None

    async def _record_load(
        self,
        session: AsyncSession,
        row: db.ConnectorVersion,
        status: ConnectorLoadStatus,
        refusal: ConnectorLoadRefusal | None,
    ) -> None:
        statement = insert(db.ConnectorLoad).values(
            id=uuid4(),
            process_instance=self.instance,
            process_kind=PROCESS_KIND,
            connector_id=row.connector_id,
            version_id=row.id,
            status=status,
            refusal=refusal,
            loaded_at=func.now(),
            last_seen_at=func.now(),
        )
        await session.execute(
            statement.on_conflict_do_update(
                index_elements=["process_instance", "connector_id", "version_id"],
                set_={"last_seen_at": statement.excluded.last_seen_at},
            )
        )

    async def _record_run(
        self,
        session: AsyncSession,
        row: db.ConnectorVersion,
        report: ReplayReport | None,
        started: datetime,
    ) -> None:
        """The replay tests this process ran at load (environment ``PROD``)."""
        if report is None or row.compiled_sha256 is None:
            return
        failed = report.failed
        session.add(
            db.ConnectorTestRun(
                id=uuid4(),
                version_id=row.id,
                environment=ConnectorTestEnvironment.PROD,
                status=ConnectorRunStatus.FAILED if failed else ConnectorRunStatus.PASSED,
                compiled_sha256=row.compiled_sha256,
                process_instance=self.instance,
                guardrail_failures=0,
                tests_total=report.total,
                tests_passed=report.total - len(failed),
                tests_failed=len(failed),
                failed_test_ids=[t.test_id[:128] for t in failed[:100]],
                started_at=started,
                finished_at=max(started, datetime.now(UTC)),
            )
        )
        await session.flush()

    def _identity(self, row: db.ConnectorVersion) -> dict[str, JsonValue]:
        return {
            "connectorId": row.connector_id,
            "version": row.version,
            "versionId": str(row.id),
            "processInstance": self.instance,
            "processKind": PROCESS_KIND.value,
        }

    def _event(
        self,
        session: AsyncSession,
        event_type: str,
        row: db.ConnectorVersion,
        payload: dict[str, JsonValue],
    ) -> None:
        """From deploy-test on, every record of the version carries its justification."""
        body: dict[str, object] = dict(payload)
        if row.justification is not None:
            body["justification"] = row.justification
        session.add(
            db.OutboxEvent(
                event_type=event_type,
                aggregate_type=AGGREGATE_TYPE,
                aggregate_id=f"{row.connector_id}:{row.version}",
                actor_id=SYSTEM_ACTOR,
                payload=body,
            )
        )

    async def _refresh_candidates(self) -> None:
        """The versions in TEST with a running shadow against the version loaded here."""
        loaded = {cid: s.loaded for cid, s in self._slots.items() if s.loaded is not None}
        reads: dict[str, shadow.ReadCandidate] = {}
        plans: dict[str, shadow.PlanCandidate] = {}
        if loaded:
            async with self._sessions() as session:
                rows = await session.execute(
                    select(db.ConnectorVersion, db.ConnectorShadowRun.kind)
                    .join(
                        db.ConnectorShadowRun,
                        db.ConnectorShadowRun.version_id == db.ConnectorVersion.id,
                    )
                    .where(
                        db.ConnectorVersion.connector_id.in_(list(loaded)),
                        db.ConnectorVersion.status == ConnectorVersionStatus.IN_TEST,
                        db.ConnectorShadowRun.status == ConnectorShadowStatus.RUNNING,
                        db.ConnectorShadowRun.prod_version_id.in_(
                            [item.version_id for item in loaded.values()]
                        ),
                    )
                    .execution_options(populate_existing=True)
                )
                found = list(rows)
            for row, kind in found:
                prod = loaded[row.connector_id]
                built = self._candidate(row, kind, prod)
                if isinstance(built, shadow.ReadCandidate):
                    reads[row.connector_id] = built
                elif isinstance(built, shadow.PlanCandidate):
                    plans[row.connector_id] = built
        self.shadows.set_candidates(reads, plans)
        await self._refresh_act_candidates(loaded)

    async def _refresh_act_candidates(self, loaded: Mapping[str, Loaded]) -> None:
        """NB-050 (ND9): the Act notebooks in TEST with a running plan shadow, against the
        source's connector definition loaded here (a first notebook, ND13) or against the
        notebook's own PROD version; none of a source under an emergency stop (K18: no PROD
        run, no shadow). A script form gets its plan run (``scripts.SandboxNotebookPlanner``)
        on the notebook file at its commit, checked against the version's content and code
        hashes (NB-050c).

        Fail closed (NB-050c): a candidate that does not check here is set as
        unavailable, so each PROD run of its action counts as a render error on its row
        and the gate refuses it; it is never silently left without a shadow."""
        by_version = {item.version_id: item for item in loaded.values()}
        async with self._sessions() as session:
            rows = await shadow.act_plan_rows(session)
            others = {run.prod_version_id for _version, run in rows} - set(by_version)
            stored = (
                {
                    row.id: row
                    for row in await session.scalars(
                        select(db.ConnectorVersion).where(db.ConnectorVersion.id.in_(others))
                    )
                }
                if others
                else {}
            )
        stopped = {cid for cid, slot in self._slots.items() if slot.stopped}
        acts: list[shadow.ActPlanCandidate] = []
        unavailable: list[shadow.ActPlanUnavailable] = []
        keep: set[tuple[UUID, UUID]] = set()
        for version, run in rows:
            built = await self._act_candidate(version, run, by_version, stored)
            if built is None or built.source_id in stopped:
                continue
            if isinstance(built, shadow.ActPlanCandidate):
                acts.append(built)
                keep.add((version.id, run.prod_version_id))
            else:
                log.warning(
                    "connector.plan_shadow_unavailable",
                    connector=built.source_id,
                    version=built.version,
                    code=built.code,
                )
                unavailable.append(built)
        for key in set(self._act_keys) - keep:
            self._act_keys.pop(key, None)
        self.shadows.set_act_candidates(acts, unavailable)

    async def _act_candidate(
        self,
        version: db.ConnectorVersion,
        run: db.ConnectorShadowRun,
        by_version: Mapping[UUID, Loaded],
        stored: Mapping[UUID, db.ConnectorVersion],
    ) -> shadow.ActPlanCandidate | shadow.ActPlanUnavailable | None:
        """The candidate of one running plan row, the reason it cannot run, or ``None``
        for a chain that names no Act notebook of a known action (nothing executes it)."""
        from vibesoar_worker.connectors.notebooks import act_of_stem

        found = shadow.act_notebook_of(version.connector_id)
        named = act_of_stem(found[1]) if found is not None else None
        if found is None or named is None:
            return None
        cached = self._act_keys.get((version.id, run.prod_version_id))
        if cached is not None and cached.version == version.version:
            return cached
        capability, stem = found
        source_id, action_id = named

        def unavailable(code: str) -> shadow.ActPlanUnavailable:
            return shadow.ActPlanUnavailable(
                source_id=source_id,
                action_id=action_id,
                version_id=version.id,
                version=version.version,
                prod_version_id=run.prod_version_id,
                code=code,
            )

        data = stored_compiled(version)
        if data is None or version.compiled_sha256 is None:
            return unavailable("unreadable")
        try:
            compiled = verify_compiled(data, version.compiled_sha256)
            prod = by_version.get(run.prod_version_id)
            if prod is not None:
                prod_compiled, prod_broker = prod.compiled, prod.broker
            else:
                row = stored.get(run.prod_version_id)
                prod_data = stored_compiled(row) if row is not None else None
                if row is None or prod_data is None or row.compiled_sha256 is None:
                    return unavailable("prod_unavailable")
                prod_compiled = verify_compiled(prod_data, row.compiled_sha256)
                built = self.broker(prod_compiled, read_only=True)
                if isinstance(built, str):
                    return unavailable(built)
                prod_broker = built
            broker = self.broker(compiled, read_only=True)
        except (DefinitionRefusedError, LoadRefusedError):
            return unavailable("guardrails_failed")
        if isinstance(broker, str):
            return unavailable(broker)
        plan = compiled.connector
        if compiled.id != source_id or plan is None or list(plan.actions) != [action_id]:
            return unavailable("source_mismatch")
        implementation = plan.actions[action_id]
        planner: shadow.NotebookPlanner | None = None
        if isinstance(implementation, ScriptImplementation):
            content_path = path_of(Capability(capability), stem)
            checked = await self._act_notebook(
                version, Capability(capability), stem, action_id, implementation
            )
            if isinstance(checked, str):
                return unavailable(checked)
            kind = ACTION_KINDS[action_id]
            timeout = implementation.timeout_seconds or kind.timeout_ceiling_seconds
            planner = SandboxNotebookPlanner(
                runner=SandboxScriptRunner.for_notebooks({content_path: checked}),
                broker=broker,
                implementation=implementation,
                base_path=plan.base_path,
                timeout_seconds=min(float(timeout), self.shadows.settings.timeout_seconds),
            )
        candidate = shadow.ActPlanCandidate(
            source_id=compiled.id,
            action_id=action_id,
            notebook_id=f"{capability}/{stem}",
            version_id=version.id,
            version=version.version,
            prod_version_id=run.prod_version_id,
            compiled=compiled,
            broker=broker,
            prod_compiled=prod_compiled,
            prod_broker=prod_broker,
            planner=planner,
        )
        self._act_keys[(version.id, run.prod_version_id)] = candidate
        return candidate

    async def _act_notebook(
        self,
        version: db.ConnectorVersion,
        capability: Capability,
        stem: str,
        action_id: str,
        implementation: ScriptImplementation,
    ) -> bytes | str:
        """The notebook file of a script-form candidate at its commit, or why not: it must
        hash to the version's content hash, be the Act notebook of ``action_id`` and its
        code cells must hash to the compiled ``scriptSha256`` (as a PROD load checks)."""
        from knots.notebook import sha256 as notebook_sha256
        from knots.repository import LocalGitRepository, RepositoryError

        commit = version.commit_sha
        if version.origin is not ConnectorVersionOrigin.COMMIT or commit is None:
            return "files_unavailable"
        files = self._file_settings()

        def read() -> tuple[str, bytes] | None:
            """Its file in its kind's folder, or at the flat path of a commit from before
            FT-012's move (``layout.candidates``)."""
            repository = LocalGitRepository(files.repository, branch=files.branch)
            for path in candidates(capability, stem):
                try:
                    return path, repository.read_path(commit, path)
                except RepositoryError:
                    continue
            return None

        try:
            found = await asyncio.to_thread(read)
        except (RepositoryError, OSError):
            return "files_unavailable"
        if found is None:
            return "files_unavailable"
        content_path, data = found
        if notebook_sha256(data) != version.content_sha256:
            return "hash_mismatch"
        try:
            script = act_notebook_script(content_path, data)
        except ValueError:
            return "lint_failed"
        if script.action_id != action_id or script.code_sha256 != implementation.script_sha256:
            return "hash_mismatch"
        return data

    def _candidate(
        self, row: db.ConnectorVersion, kind: ConnectorShadowKind, prod: Loaded
    ) -> shadow.ReadCandidate | shadow.PlanCandidate | None:
        key = (row.id, kind)
        cached = self._shadow_keys.get(key)
        if isinstance(cached, shadow.ReadCandidate | shadow.PlanCandidate) and (
            cached.prod_version_id == prod.version_id
        ):
            return cached
        if cached == "refused":
            return None
        data = stored_compiled(row)
        try:
            if data is None or row.compiled_sha256 is None:
                raise LoadRefusedError(ConnectorLoadRefusal.UNREADABLE, "no_compiled_value")
            compiled = verify_compiled(data, row.compiled_sha256)
            broker = self.broker(compiled, read_only=True)
        except (DefinitionRefusedError, LoadRefusedError):
            self._shadow_keys[key] = "refused"
            log.warning(
                "connector.candidate_refused", connector=row.connector_id, version=row.version
            )
            return None
        if isinstance(broker, str):
            return None
        built: shadow.ReadCandidate | shadow.PlanCandidate | None = None
        if kind is ConnectorShadowKind.READ:
            if (
                compiled.source is None
                or ConnectorRole.SOURCE not in self._slots[row.connector_id].roles
            ):
                return None
            try:
                source = DeclarativeConnector(compiled, broker, role=ConnectorRole.SOURCE)
            except BrokerRefusedError:
                self._shadow_keys[key] = "refused"
                return None
            built = shadow.ReadCandidate(
                row.connector_id, row.id, row.version, prod.version_id, source
            )
        else:
            actions = shadow.changed_actions(compiled, prod.compiled)
            if not actions:
                return None
            built = shadow.PlanCandidate(
                row.connector_id,
                row.id,
                row.version,
                prod.version_id,
                compiled,
                broker,
                prod.compiled,
                prod.broker,
                actions,
            )
        self._shadow_keys[key] = built
        return built


_runtime: ActivationRuntime | None = None


class _ProcessSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: str = "postgresql://vibesoar@127.0.0.1:5432/vibesoar"
    demo_connectors: str = "none"
    connector_source: str = "notebooks"
    """The loaders' ``DEFAULT_SOURCE`` since NB-060."""
    mock_world_url: str = DEFAULT_WORLD_URL
    dev_secrets_file: Path = DEV_SECRETS_FILE


def _process_sessions() -> Sessions:
    from vibesoar_db.engine import async_engine
    from vibesoar_db.rls import system_sessions

    return system_sessions(async_engine(_ProcessSettings().database_url))


def process_runtime(
    secrets: SecretsProvider,
    *,
    base_url: str = DEFAULT_WORLD_URL,
    sessions: Sessions | None = None,
) -> ActivationRuntime:
    """The runtime of this worker process (one per process, created by the first content
    loader; it installs its shadow recorder for the intake and the action engine)."""
    global _runtime
    if _runtime is None:
        _runtime = ActivationRuntime(
            sessions=sessions if sessions is not None else _process_sessions(),
            secrets=secrets,
            base_url=base_url,
        )
        shadow.install(_runtime.shadows)
    return _runtime


def current() -> ActivationRuntime | None:
    return _runtime


async def start_for_process() -> ActivationRuntime | None:
    """The worker's entry point starts the loop at boot (so every process switches within
    seconds of a promotion, whether or not it has called a connector yet). A no-op unless
    this process reaches the mock world (``VIBESOAR_DEMO_CONNECTORS=http``) with
    ``VIBESOAR_CONNECTOR_SOURCE=content`` or ``notebooks`` (whose health, describe and
    actions are the active versions', NB-021). The secrets provider is the dev file the
    connectors' wiring uses."""
    settings = _ProcessSettings()
    if settings.demo_connectors != "http" or settings.connector_source not in (
        "content",
        "notebooks",
    ):
        return None
    runtime = process_runtime(
        connector_secrets(settings.dev_secrets_file), base_url=settings.mock_world_url
    )
    await runtime.ensure_started()
    return runtime


def install(runtime: ActivationRuntime | None) -> None:
    """Set (or, with ``None``, reset) the process's runtime; for tests."""
    global _runtime
    _runtime = runtime
    shadow.install(runtime.shadows if runtime is not None else None)


def readiness_warnings() -> list[str]:
    """``connector_unavailable:<id>`` for ``/readyz`` (empty without a content runtime)."""
    runtime = _runtime
    return runtime.unavailable() if runtime is not None else []


__all__ = [
    "ACTIVATION_RECORDS",
    "CONTENT_IDS",
    "METRIC",
    "PROCESS_KIND",
    "ActivationRuntime",
    "ActivationSettings",
    "ActiveConnector",
    "LoadRefusedError",
    "Loaded",
    "ReadRecord",
    "Slot",
    "current",
    "install",
    "process_instance",
    "process_runtime",
    "readiness_warnings",
    "recording_read",
    "replaced_block",
    "start_for_process",
    "verify_value",
]
