"""The active connector versions in this API process (ADR 0018 section 5, step 8; CG18;
K4; CN-021). The worker's twin is ``vibesoar_worker.connectors.activation``.

``VIBESOAR_CONNECTOR_SOURCE=content`` (the default since the cut-over): every content
product the API calls (the action catalog and health, the firewall module, JIT's
Defender for Endpoint) is an :class:`ActiveConnector`, a stable object the registries
hold. Behind it the :class:`ApiActivationRuntime` swaps the version:

- **Poll** (at most every 5 s): the newest switch of ``connector_activations`` per
  connector and the emergency stops no resume has ended.
- **Load** a version this process has not loaded yet, only after every check passed in
  this process: the version is in PROD; its compiled hash equals the hash in the audit
  record of its activation; the stored value hashes to it and passes today's kinds and
  guardrail suite (``verify_compiled``); its **replay tests passed on exactly this compiled
  hash** (a ``passed`` row of ``connector_test_runs``; the shipped baseline is proven by
  the golden wire log). **Definitions only (K4):** the API interprets the compiled value
  and never runs a script or a test sandbox; a script action is refused here
  (``definition_unsupported``) and runs in the worker.
- **Loaded:** one ``connector_loads`` row (``loaded``, then a heartbeat on every poll), one
  ``connector.loaded`` event and ``knots_connector_version_info{connector,version}``.
- **Refused:** the process keeps the version it had, writes one ``connector_loads`` row
  (``refused``), one ``connector.load_refused`` event, and the version becomes ``degraded``.
- **Nothing loadable** or an **emergency stop**: the connector is not called (every call
  fails with ``connector_unavailable``) and ``/readyz`` names it in
  ``checks.connectors`` without failing the process.
- **Where it runs** (the ``connectors`` domain, FT-062): a version's broker is built on
  the process's instance in force (``instances.process_instance``). Every poll compares it
  with the instance the loaded version was built on; when they differ the same version is
  loaded again, verified, on the new instance (``connector.loaded`` again). If the
  deployment refuses the new instance (``egress_denied``, ``instance_invalid``,
  ``instance_not_configured``) the old one is not called either: the product is
  unavailable. A call made in a request bound to another ``connectors`` version than the
  process's (the seconds around a promotion) goes to that request's instance, on a broker
  of the same verified definition built for it.

Events are written as KNOTS (``vibesoar``) on the aggregate ``connector_version``: one
audit record each and no activity entry (BD-001); ids, versions, hashes and codes only.
"""

import asyncio
import json
import os
import re
import socket
import weakref
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import datetime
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

from vibesoar_api.connector_runtime import instances
from vibesoar_api.connector_runtime.instances import (
    NOT_CONFIGURED,
    InstanceNotConfiguredError,
    instance_key,
    is_code_connector,
)
from vibesoar_api.connector_runtime.loader import (
    INSTANCE_SERVICE,
    INSTANCE_USER_AGENT,
    SUITE_IDS,
    WORLD_SERVICE,
    WORLD_USER_AGENT,
    ConnectorNotLoadedError,
    DefinitionVersion,
    UnavailableConnector,
    baseline_proven,
)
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
from vibesoar_connector_sdk.content import DefinitionRefusedError, verify_compiled
from vibesoar_connector_sdk.http import AsyncTransport, EgressDeniedError, HttpPolicy, HttpTransport
from vibesoar_connector_sdk.plan import CompiledDefinition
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
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope

log = structlog.get_logger("vibesoar.api.connector_activation")

type Sessions = Callable[[], AbstractAsyncContextManager[AsyncSession]]

PROCESS_KIND: Final = ConnectorProcessKind.API
SYSTEM_ACTOR: Final = "vibesoar"
AGGREGATE_TYPE: Final = "connector_version"
ACTIVATION_RECORDS: Final = (
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_ROLLED_BACK,
    AUDIT_BREAK_GLASS,
)
SWITCHES: Final = sorted(SWITCH_KINDS | {ConnectorActivationKind.BASELINE})
CONTENT_IDS: Final = (
    *(cid for cid in SUITE_IDS if not is_code_connector(cid)),
    *sorted(OPTIONAL_CONNECTORS),
)
"""The content products of the API, and the optional ones (``OPTIONAL_CONNECTORS``, the
lakehouse of LY-032), which are loaded once the life cycle promoted a version."""
NO_VERSION: Final = "no_version"
NOT_INITIALISED: Final = "not_initialised"
STOPPED: Final = "connector_stopped"
UNAVAILABLE_PREFIX: Final = "connector_unavailable:"
METRIC: Final = "knots_connector_version_info"


class ActivationSettings(BaseSettings):
    """``VIBESOAR_CONNECTOR_*`` of the activation loop (the worker's names)."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CONNECTOR_", env_file=".env", extra="ignore", frozen=True
    )

    poll_seconds: float = Field(default=5.0, gt=0, le=5.0)
    record_grace_seconds: float = Field(default=30.0, ge=0, le=600)
    first_load_seconds: float = Field(default=20.0, gt=0, le=120)
    process_instance: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_.:-]{0,127}$")


def process_instance(configured: str | None = None) -> str:
    """``api:knots-api-1:7``: lower case, other characters replaced, at most 128."""
    if configured is not None:
        return configured
    host = re.sub(r"[^a-z0-9_.-]+", "-", socket.gethostname().lower()).strip("-.") or "host"
    return f"{PROCESS_KIND.value}:{host}:{os.getpid()}"[:128]


class LoadRefusedError(Exception):
    def __init__(self, refusal: ConnectorLoadRefusal, check: str) -> None:
        super().__init__(f"{refusal.value}: {check}")
        self.refusal = refusal
        self.check = check


_CHECK_REFUSAL: Final = {
    ConnectorCheckKind.SCHEMA: ConnectorLoadRefusal.UNREADABLE,
    ConnectorCheckKind.COMPILE: ConnectorLoadRefusal.UNREADABLE,
    ConnectorCheckKind.KINDS: ConnectorLoadRefusal.KINDS_FAILED,
    ConnectorCheckKind.GUARDRAILS: ConnectorLoadRefusal.GUARDRAILS_FAILED,
}


def canonical(row: db.ConnectorVersion) -> bytes | None:
    """The stored value in its canonical form (``content.canonical_json``)."""
    if row.compiled is None:
        return None
    text = json.dumps(
        row.compiled, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return text.encode("ascii")


def verify_value(row: db.ConnectorVersion, recorded: str | None) -> CompiledDefinition:
    """CG18: in PROD, the recorded hash, the stored value, today's kinds and guardrails."""
    if row.status not in CONNECTOR_IN_PROD_STATUSES:
        raise LoadRefusedError(ConnectorLoadRefusal.UNREADABLE, "not_in_prod")
    if recorded is None:
        raise LoadRefusedError(ConnectorLoadRefusal.HASH_MISMATCH, "record_missing")
    if row.compiled_sha256 != recorded:
        raise LoadRefusedError(ConnectorLoadRefusal.HASH_MISMATCH, "hash_mismatch")
    data = canonical(row)
    if data is None:
        raise LoadRefusedError(ConnectorLoadRefusal.UNREADABLE, "no_compiled_value")
    try:
        return verify_compiled(data, recorded)
    except DefinitionRefusedError as error:
        first = error.refusals[0]
        if first.reason.value == ConnectorLoadRefusal.HASH_MISMATCH.value:
            raise LoadRefusedError(ConnectorLoadRefusal.HASH_MISMATCH, "hash_mismatch") from None
        refusal = _CHECK_REFUSAL.get(first.check, ConnectorLoadRefusal.UNREADABLE)
        raise LoadRefusedError(refusal, first.reason.value) from None


@dataclass(frozen=True)
class Loaded:
    version_id: UUID
    definition: DefinitionVersion
    connector: DeclarativeConnector
    compiled: CompiledDefinition | None = None
    """The verified definition, for a broker on a request's own instance (FT-062)."""
    instance_key: str | None = None
    """The instance ``connector`` was built on (``instances.instance_key``)."""


@dataclass
class Slot:
    connector_id: str
    loaded: Loaded | None = None
    code: str = NO_VERSION
    stopped: bool = False
    refused: set[UUID] = field(default_factory=set)
    variants: dict[str, DeclarativeConnector | str] = field(default_factory=dict)
    """The loaded version on other instances than its own, by instance key: a request
    bound to another ``connectors`` version than the process's (FT-062). Emptied on every
    load."""

    @property
    def available(self) -> bool:
        return self.loaded is not None and not self.stopped


class ActiveConnector:
    """The ``Connector`` of one content product in the API: every call goes to the version
    loaded right now, or fails without reaching the product (CG18, K18)."""

    def __init__(self, runtime: "ApiActivationRuntime", connector_id: str) -> None:
        self._runtime = runtime
        self._id = connector_id

    def __repr__(self) -> str:
        return f"ActiveConnector({self._id!r}, process=api)"

    @property
    def connector_id(self) -> str:
        return self._id

    async def _current(self) -> DeclarativeConnector:
        await self._runtime.ensure_started()
        slot = self._runtime.slot(self._id)
        if slot.stopped:
            raise ConnectorNotLoadedError(f"{self._id}: connector_unavailable ({STOPPED})")
        if slot.loaded is None:
            raise ConnectorNotLoadedError(f"{self._id}: connector_unavailable ({slot.code})")
        found = self._runtime.in_force(slot)
        if isinstance(found, str):
            raise ConnectorNotLoadedError(f"{self._id}: connector_unavailable ({found})")
        return found

    async def describe(self) -> ConnectorDescription:
        """Refused while nothing has ever been activated (a fresh database before the
        baseline), so a registry is built again later instead of without actions."""
        await self._runtime.ensure_started()
        if not self._runtime.initialised:
            raise ConnectorNotLoadedError(f"{self._id}: connector_unavailable ({NOT_INITIALISED})")
        slot = self._runtime.slot(self._id)
        if slot.loaded is None:
            return await UnavailableConnector(self._id, slot.code).describe()
        return await slot.loaded.connector.describe()

    async def health(self) -> HealthReport:
        return await (await self._current()).health()

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        return await (await self._current()).fetch_events(since)

    async def fetch_inventory(self) -> list[InventoryItem]:
        return await (await self._current()).fetch_inventory()

    async def query(self, kind: str, params: Mapping[str, ContractJson]) -> QueryResult:
        return await (await self._current()).query(kind, params)

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        connector = await self._current()
        return await connector.execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )


class VersionCollector(Collector):
    """``knots_connector_version_info{connector,version}``; describes no names (the API's
    and the worker's collectors share one interpreter in tests)."""

    def __init__(self) -> None:
        self._runtimes: weakref.WeakSet[ApiActivationRuntime] = weakref.WeakSet()

    def add(self, runtime: "ApiActivationRuntime") -> None:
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


def _resource(row: db.ConnectorVersion) -> str:
    return f"{AGGREGATE_TYPE}:{row.connector_id}:{row.version}"


class ApiActivationRuntime:
    """The active versions of one API process."""

    _content_transports: dict[str, HttpTransport | str]
    """One egress-checked transport per base URL (CG2: one per instance endpoint)."""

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
        settings: ActivationSettings | None = None,
        connector_ids: Sequence[str] = CONTENT_IDS,
        instance: str | None = None,
    ) -> None:
        self.settings = settings if settings is not None else ActivationSettings()
        self.instance = instance or process_instance(self.settings.process_instance)
        self._sessions = sessions
        self._secrets = secrets
        self._base_url = base_url
        self._tenant = tenant
        self._egress = egress
        self._policy = policy
        self._transport = transport
        self._slots = {cid: Slot(cid) for cid in connector_ids}
        self._content_transports = {}
        self._started = False
        self._polled = False
        self._any_activation = False
        self._starting: asyncio.Lock | None = None
        self._polling: asyncio.Lock | None = None
        self._loop_task: asyncio.Task[None] | None = None
        self._stop: asyncio.Event | None = None
        COLLECTOR.add(self)

    def __repr__(self) -> str:
        return f"ApiActivationRuntime(process={self.instance}, connectors={len(self._slots)})"

    def connector(self, connector_id: str) -> ActiveConnector:
        if connector_id not in self._slots:
            msg = f"{connector_id} is not a content connector of this process"
            raise KeyError(msg)
        return ActiveConnector(self, connector_id)

    def slot(self, connector_id: str) -> Slot:
        return self._slots[connector_id]

    def version_of(self, connector_id: str) -> DefinitionVersion | None:
        slot = self._slots.get(connector_id)
        loaded = slot.loaded if slot is not None else None
        return loaded.definition if loaded is not None else None

    def loaded_versions(self) -> dict[str, int]:
        return {
            cid: s.loaded.definition.version
            for cid, s in sorted(self._slots.items())
            if s.loaded is not None
        }

    @property
    def started(self) -> bool:
        return self._started

    @property
    def initialised(self) -> bool:
        """A poll succeeded and at least one connector has an activation."""
        return self._polled and self._any_activation

    def unavailable(self) -> list[str]:
        if not self._started:
            return []
        return [
            f"{UNAVAILABLE_PREFIX}{cid}"
            for cid, s in sorted(self._slots.items())
            if not s.available
            and not (cid in OPTIONAL_CONNECTORS and s.loaded is None and s.code == NO_VERSION)
        ]

    async def ensure_started(self) -> None:
        """Start once. A caller that waited for the lock returns when another caller
        finished the first poll meanwhile."""
        if self._started:
            return
        if self._starting is None:
            self._starting = asyncio.Lock()
        async with self._starting:
            if self.started:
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

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=self.settings.poll_seconds)
                break
            except TimeoutError:
                pass
            await self._safe("poll", self.poll)

    async def aclose(self) -> None:
        if self._stop is not None:
            self._stop.set()
        if self._loop_task is not None:
            await self._loop_task
            self._loop_task = None

    async def _safe(self, what: str, step: Callable[[], Awaitable[None]]) -> None:
        """A failed step (the database may be down) is logged and tried again next time."""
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
        """When the connectors domain changed where a product runs (FT-062), the same version
        is loaded again, verified, on the new instance. A switch whose record the audit writer
        has not chained yet is not refused and degrades nothing (CN-040)."""
        ids = list(self._slots)
        due: list[tuple[db.ConnectorVersion, str | None]] = []
        async with self._sessions() as session:
            db_now = (await session.execute(select(func.now()))).scalar_one()
            rows = await session.execute(
                select(db.ConnectorActivation, db.ConnectorVersion)
                .join(
                    db.ConnectorVersion,
                    db.ConnectorVersion.id == db.ConnectorActivation.version_id,
                )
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
            switches = {a.connector_id: (a, v) for a, v in rows}
            stopped = await self._stopped(session, ids)
            heartbeat: list[UUID] = []
            for connector_id, slot in self._slots.items():
                slot.stopped = connector_id in stopped
                found = switches.get(connector_id)
                if found is None:
                    continue
                activation, row = found
                if slot.loaded is not None and slot.loaded.version_id == row.id:
                    if slot.loaded.instance_key == self._instance_key(connector_id):
                        heartbeat.append(row.id)
                        continue
                    log.info(
                        "connector.instance_changed", connector=connector_id, process=self.instance
                    )
                if row.id in slot.refused:
                    continue
                recorded = await self._recorded_sha256(session, row, activation)
                age = (db_now - activation.activated_at).total_seconds()
                record_not_chained_yet = recorded is None and (
                    age < self.settings.record_grace_seconds
                    or await self._record_pending(row, activation)
                )
                if record_not_chained_yet:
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

    async def _stopped(self, session: AsyncSession, ids: Sequence[str]) -> set[str]:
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

    async def _recorded_sha256(
        self, session: AsyncSession, row: db.ConnectorVersion, activation: db.ConnectorActivation
    ) -> str | None:
        """The compiled hash that the audit record of exactly this switch states (CN-040).

        A rollback is recorded on the version it leaves (LY-040): the target's hash is
        ``toCompiledSha256``; reading ``compiledSha256`` refused every rollback.
        """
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
        to KNOTS' own processes only (migration 0010). Any version of the connector matches:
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

    async def _replay_passed(self, session: AsyncSession, row: db.ConnectorVersion) -> bool:
        """The replay tests passed on exactly this compiled hash (the API runs none, K4);
        the shipped baseline is proven by the golden wire log (CN-013)."""
        if row.origin is ConnectorVersionOrigin.BASELINE:
            return True
        found = await session.scalar(
            select(func.count())
            .select_from(db.ConnectorTestRun)
            .where(
                db.ConnectorTestRun.version_id == row.id,
                db.ConnectorTestRun.compiled_sha256 == row.compiled_sha256,
                db.ConnectorTestRun.status == ConnectorRunStatus.PASSED,
            )
        )
        return bool(found)

    def _transport_for_content(self, base_url: str | None = None) -> HttpTransport | str:
        """One egress-checked transport per base URL (the mock world's, or an instance's
        own endpoint from the ``connectors`` domain, FT-062), or the refusal code when the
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

    def _instance(self, connector_id: str, *, process: bool = True) -> ConnectorInstance | str:
        """The instance in force, or a refusal code. ``process``: the process's
        ``connectors`` version (the loop: never the request that happened to start it);
        else the caller's (the request's version first)."""
        resolve = instances.process_instance if process else instances.resolve_instance
        try:
            return resolve(connector_id, base_url=self._base_url, tenant=self._tenant)
        except InstanceNotConfiguredError:
            return NOT_CONFIGURED
        except ValueError:
            return "instance_invalid"

    def _instance_key(self, connector_id: str, *, process: bool = True) -> str:
        found = self._instance(connector_id, process=process)
        return found if isinstance(found, str) else instance_key(found)

    def in_force(self, slot: Slot) -> DeclarativeConnector | str:
        """The loaded version on the caller's instance in force: the loaded connector when
        it is the one it was built on, else a connector of the same verified definition on
        the request's instance (built once per instance), or a refusal code."""
        loaded = slot.loaded
        if loaded is None:
            return slot.code
        found = self._instance(slot.connector_id, process=False)
        key = found if isinstance(found, str) else instance_key(found)
        if key == loaded.instance_key or loaded.compiled is None:
            return loaded.connector
        variant = slot.variants.get(key)
        if variant is None:
            try:
                variant = (
                    found if isinstance(found, str) else self._connector(loaded.compiled, found)
                )
            except LoadRefusedError as refused:
                variant = refused.check
            slot.variants[key] = variant
        return variant

    def _connector(
        self, compiled: CompiledDefinition, instance: ConnectorInstance
    ) -> DeclarativeConnector | str:
        transport = self._transport_for_content(instance.base_url)
        if isinstance(transport, str):
            return transport
        try:
            broker = RequestBroker(
                instance,
                compiled,
                self._secrets,
                transport,
                proven=baseline_proven(compiled),
            )
            return DeclarativeConnector(compiled, broker, role=ConnectorRole.CONNECTOR)
        except BrokerRefusedError as error:
            if error.code.value == "egress_denied":
                return "egress_denied"
            raise LoadRefusedError(ConnectorLoadRefusal.KINDS_FAILED, error.code.value) from None
        except ValueError:
            return "instance_invalid"

    def _instance_refused(self, slot: Slot, row: db.ConnectorVersion, code: str) -> None:
        """The deployment refuses the instance: not a fault of the version, so it is neither
        refused nor degraded; the connector stays unavailable. When the connectors domain
        moved this product to an instance the deployment refuses (FT-062), the old instance
        is no longer the one in force, so it is not called either."""
        moved_away_from_loaded_version = (
            slot.loaded is not None and slot.loaded.version_id == row.id
        )
        if moved_away_from_loaded_version:
            slot.loaded = None
            slot.variants.clear()
        if slot.loaded is None:
            slot.code = code
        log.warning("connector.instance_refused", connector=row.connector_id, code=code)

    async def _load(self, row: db.ConnectorVersion, recorded: str | None) -> None:
        slot = self._slots[row.connector_id]
        try:
            compiled = verify_value(row, recorded)
            if compiled.connector is None:
                raise LoadRefusedError(ConnectorLoadRefusal.KINDS_FAILED, "role_not_offered")
            async with self._sessions() as session:
                replayed = await self._replay_passed(session, row)
            if not replayed:
                raise LoadRefusedError(ConnectorLoadRefusal.REPLAY_FAILED, "replay_missing")
            instance = self._instance(row.connector_id)
            built = instance if isinstance(instance, str) else self._connector(compiled, instance)
            if isinstance(built, str):
                self._instance_refused(slot, row, built)
                return
        except LoadRefusedError as refused:
            await self._refuse(row, refused)
            return
        previous = slot.loaded
        definition = DefinitionVersion(
            row.connector_id, row.version, row.compiled_sha256 or "", row.content_sha256
        )
        async with self._sessions() as session:
            await self._record_load(session, row, ConnectorLoadStatus.LOADED, None)
            self._event(
                session,
                AUDIT_LOADED,
                row,
                {
                    **self._identity(row),
                    "compiledSha256": row.compiled_sha256,
                    "fromVersion": previous.definition.version if previous is not None else None,
                    "roles": [ConnectorRole.CONNECTOR.value],
                },
            )
            await session.commit()
        slot.loaded = Loaded(
            row.id,
            definition,
            built,
            compiled=compiled,
            instance_key=None if isinstance(instance, str) else instance_key(instance),
        )
        slot.variants.clear()
        slot.code = "loaded"
        log.info(
            "connector.loaded",
            connector=row.connector_id,
            version=row.version,
            compiled_sha256=row.compiled_sha256,
            process=self.instance,
        )

    async def _refuse(self, row: db.ConnectorVersion, refused: LoadRefusedError) -> None:
        slot = self._slots[row.connector_id]
        kept = slot.loaded
        async with self._sessions() as session:
            await self._record_load(session, row, ConnectorLoadStatus.REFUSED, refused.refusal)
            changed = await session.execute(
                update(db.ConnectorVersion)
                .where(
                    db.ConnectorVersion.id == row.id,
                    db.ConnectorVersion.status == ConnectorVersionStatus.IN_PROD,
                )
                .values(status=ConnectorVersionStatus.DEGRADED, degraded_at=func.now())
                .returning(db.ConnectorVersion.id)
                .execution_options(synchronize_session=False)
            )
            degraded = changed.scalar_one_or_none() is not None
            self._event(
                session,
                AUDIT_LOAD_REFUSED,
                row,
                {
                    **self._identity(row),
                    "refusal": refused.refusal.value,
                    "check": refused.check,
                    "degraded": degraded,
                    "keptVersion": kept.definition.version if kept is not None else None,
                },
            )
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
        )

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


_runtime: ApiActivationRuntime | None = None


def _engine_sessions() -> AbstractAsyncContextManager[AsyncSession]:
    from vibesoar_api.kernel.db import get_engine

    return AsyncSession(get_engine(), expire_on_commit=False)


def process_runtime(
    secrets: SecretsProvider, *, base_url: str = DEFAULT_WORLD_URL, sessions: Sessions | None = None
) -> ApiActivationRuntime:
    """The runtime of this API process (one per process, created by the first content
    loader)."""
    global _runtime
    if _runtime is None:
        _runtime = ApiActivationRuntime(
            sessions=sessions if sessions is not None else _engine_sessions,
            secrets=secrets,
            base_url=base_url,
        )
    return _runtime


def current() -> ApiActivationRuntime | None:
    return _runtime


def install(runtime: ApiActivationRuntime | None) -> None:
    """Set (or reset) the process's runtime; for tests."""
    global _runtime
    _runtime = runtime


def readiness() -> list[str]:
    """``connector_unavailable:<id>`` for ``/readyz`` (empty without a content runtime)."""
    runtime = _runtime
    return runtime.unavailable() if runtime is not None else []


__all__ = [
    "CONTENT_IDS",
    "METRIC",
    "PROCESS_KIND",
    "ActivationSettings",
    "ActiveConnector",
    "ApiActivationRuntime",
    "LoadRefusedError",
    "current",
    "install",
    "process_instance",
    "process_runtime",
    "readiness",
    "verify_value",
]
