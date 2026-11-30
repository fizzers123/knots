"""The backend loader: the active external backend of this worker process (LG11).

Every worker process asks ``layer_backends`` at most every :data:`POLL_SECONDS` which
external backend is active (at most one; the last row per backend decides). It then loads
that backend's adapter (``vibesoar_layers.conformance.adapters.find_adapter``) and keeps
it, so the ``ship`` and ``reconcile`` tasks use it.

**The activation proves itself (LY-040).** The shared ``app_rw`` login can write rows into
``layer_backends`` and ``layer_conformance_reports``, so a row alone is no evidence that the
API's gate (``vibesoar_policy.layers.backend_activation_allowed``) passed. The loader loads
an activation only when

- **its own audit record** exists: a ``layers.backend_activated`` record of
  ``layer_backend:<backend>`` in ``audit_log`` whose payload names this row
  (``activationId``) and states its report, version, configuration hash and instance, by
  the row's actor. A record of an earlier activation never counts. While that event is
  still in the outbox (not yet chained by the audit writer) the loader **waits**: nothing
  is loaded, nothing is refused and nothing warns, as CN-040 does for connectors;
- **its report verifies**: the stored report is for exactly this backend, version and
  configuration hash, a passing deployment report, its SHA-256 recomputed from its stored
  fields, and its signature checked again with the report key
  (``VIBESOAR_LAYERS_REPORT_KEY_REF``, :mod:`vibesoar_layers.conformance.key`). Where the
  worker has no report key configured, the signature is not checked again and the audit
  record alone decides (the API checked the signature at upload).

**Fail closed.** Nothing is loaded, and :meth:`BackendLoader.warnings` reports
``layers_backend_unavailable`` (shown on the worker's ``/readyz``), when

- the activation has no audit record of its own, and none is pending (``audit_record_missing``);
- its report is missing, does not match, or does not verify (``report_unverified``);
- the adapter package is missing or does not load (``adapter_missing``);
- its version differs from the activated one, which is the report's (``version_mismatch``);
- its configuration hash differs from the activated one (``configuration_mismatch``);
- the activation's ``instanceId`` is not the adapter's configured ``instanceId``
  (``instance_mismatch``);
- more than one external backend reads as active (``several_active``).

Nothing else changes: the intake never asks the loader, so the hot path is unaffected
(LG3), and the local Bronze store keeps every row as the spool. A deactivation is seen
within :data:`POLL_SECONDS`; from then on nothing is shipped.

The database being unreachable keeps the last state (the tasks fail on their own
statements then), and is logged with the error type only.
"""

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

import structlog
from prometheus_client import Gauge
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import (
    AUDIT_BACKEND_ACTIVATED,
    BUILTIN_BACKEND,
    ConformanceCaseResult,
    ConformanceEnvironment,
    ConformanceReportUpload,
    LayerBackendActivationKind,
)
from vibesoar_db.models import (
    AuditRecord,
    LayerBackendActivation,
    LayerConformanceReport,
    OutboxEvent,
)
from vibesoar_layers.backend import LayerBackend
from vibesoar_layers.conformance.adapters import (
    AdapterFinder,
    BackendAdapter,
    adapter_sha256,
    find_adapter,
)
from vibesoar_layers.conformance.key import optional_report_key
from vibesoar_layers.conformance.report import check_upload

log = structlog.get_logger("vibesoar.layers")

POLL_SECONDS: Final = 5.0
UNAVAILABLE: Final = "layers_backend_unavailable"

AGGREGATE: Final = "layer_backend"
"""The aggregate of the API's layer backend events (``vibesoar_api.layers.service``)."""

Sessions = async_sessionmaker[AsyncSession]
ReportKeySource = Callable[[], Awaitable[bytes | None]]
"""The report key, or ``None`` where this worker has none configured."""

LOADED = Gauge(
    "knots_layers_backend_loaded",
    "1 while the active external backend is loaded in this worker process, 0 while it "
    "is active but not loaded (fail closed)",
    ["backend"],
)


class Unavailable(StrEnum):
    AUDIT_RECORD_MISSING = "audit_record_missing"
    REPORT_UNVERIFIED = "report_unverified"
    ADAPTER_MISSING = "adapter_missing"
    VERSION_MISMATCH = "version_mismatch"
    CONFIGURATION_MISMATCH = "configuration_mismatch"
    INSTANCE_MISMATCH = "instance_mismatch"
    SEVERAL_ACTIVE = "several_active"


class Evidence(StrEnum):
    """What the audit log says about one activation row."""

    RECORDED = "recorded"
    PENDING = "pending"
    """Its event is in the outbox, not yet chained: wait."""
    MISSING = "missing"


@dataclass(frozen=True, slots=True)
class Activation:
    """The active external backend as ``layer_backends`` names it."""

    backend_id: str
    adapter_version: str
    configuration_sha256: str
    instance_id: str
    activation_id: uuid.UUID | None = None
    """The ``layer_backends`` row: a new activation of the same backend loads again."""
    conformance_report_id: uuid.UUID | None = None
    actor_id: str = ""


@dataclass(frozen=True, slots=True)
class LoadState:
    activation: Activation | None = None
    adapter: BackendAdapter | None = None
    backend: LayerBackend | None = None
    unavailable: Unavailable | None = None

    @property
    def cap(self) -> Classification | None:
        return self.adapter.classification_cap if self.adapter is not None else None


NOTHING: Final = LoadState()


class SeveralActiveError(Exception):
    """More than one external backend reads as active."""


@dataclass(frozen=True, slots=True)
class Checked:
    """An activation with what the audit log and its report say about it."""

    activation: Activation
    evidence: Evidence
    report: ConformanceReportUpload | None = None
    """The stored report as uploaded, when it exists and reads as one."""
    report_backend_id: str | None = None
    report_passed: bool = False


async def active_activation(session: AsyncSession) -> Activation | None:
    """The last row per backend; the backend whose last row is an activation is active.
    An activation row without its adapter, configuration or instance is impossible by the
    table's CHECK, and is never loaded by half."""
    latest = (
        await session.scalars(
            select(LayerBackendActivation)
            .ext(distinct_on(LayerBackendActivation.backend_id))
            .order_by(
                LayerBackendActivation.backend_id,
                LayerBackendActivation.at.desc(),
                LayerBackendActivation.id.desc(),
            )
        )
    ).all()
    active = [
        row
        for row in latest
        if row.kind is LayerBackendActivationKind.ACTIVATE and row.backend_id != BUILTIN_BACKEND
    ]
    if len(active) > 1:
        raise SeveralActiveError
    if not active:
        return None
    row = active[0]
    if row.adapter_version is None or row.configuration_sha256 is None or row.instance_id is None:
        return None
    return Activation(
        backend_id=row.backend_id,
        adapter_version=row.adapter_version,
        configuration_sha256=row.configuration_sha256,
        instance_id=row.instance_id,
        activation_id=row.id,
        conformance_report_id=row.conformance_report_id,
        actor_id=row.actor_id,
    )


def _states(payload: object, activation: Activation) -> bool:
    """The record's payload names exactly this activation and its evidence."""
    if not isinstance(payload, dict):
        return False
    wanted = {
        "backendId": activation.backend_id,
        "activationId": str(activation.activation_id),
        "reportId": str(activation.conformance_report_id),
        "adapterVersion": activation.adapter_version,
        "configurationSha256": activation.configuration_sha256,
        "instanceId": activation.instance_id,
    }
    return all(payload.get(key) == value for key, value in wanted.items())


async def _recorded(session: AsyncSession, activation: Activation) -> bool:
    """A chained ``layers.backend_activated`` record of exactly this row (LY-040)."""
    rows = await session.execute(
        select(AuditRecord.actor_id, AuditRecord.details)
        .where(
            AuditRecord.action == AUDIT_BACKEND_ACTIVATED,
            AuditRecord.resource == f"{AGGREGATE}:{activation.backend_id}",
            AuditRecord.details["payload"]["activationId"].astext == str(activation.activation_id),
        )
        .order_by(AuditRecord.seq.desc())
        .limit(5)
    )
    return any(
        actor == activation.actor_id
        and isinstance(details, dict)
        and _states(details.get("payload"), activation)
        for actor, details in rows.all()
    )


async def _pending(session: AsyncSession, activation: Activation) -> bool:
    """The row's event is still in the outbox, not yet chained by the audit writer. The
    worker's sessions are in system scope, where events without a work item are visible."""
    found = await session.scalar(
        select(OutboxEvent.id)
        .where(
            OutboxEvent.event_type == AUDIT_BACKEND_ACTIVATED,
            OutboxEvent.aggregate_type == AGGREGATE,
            OutboxEvent.aggregate_id == activation.backend_id,
            OutboxEvent.audit_processed_at.is_(None),
            OutboxEvent.payload["activationId"].astext == str(activation.activation_id),
        )
        .limit(1)
    )
    return found is not None


async def evidence_of(session: AsyncSession, activation: Activation) -> Evidence:
    """Recorded, pending or missing. Asked again after the outbox: the audit writer chains
    a record and marks its event in one transaction, so a record chained in between is
    seen by the second question."""
    if await _recorded(session, activation):
        return Evidence.RECORDED
    if await _pending(session, activation):
        return Evidence.PENDING
    return Evidence.RECORDED if await _recorded(session, activation) else Evidence.MISSING


async def _stored_report(session: AsyncSession, activation: Activation) -> Checked:
    report_id = activation.conformance_report_id
    row = await session.get(LayerConformanceReport, report_id) if report_id else None
    if row is None:
        return Checked(activation, Evidence.RECORDED)
    try:
        upload = ConformanceReportUpload(
            adapter_version=row.adapter_version,
            configuration_sha256=row.configuration_sha256,
            environment=row.environment,
            cases=[ConformanceCaseResult.model_validate(c) for c in row.cases],
            ran_at=row.ran_at,
            report_sha256=row.report_sha256,
            signature=row.signature,
            key_id=row.key_id,
        )
    except ValidationError:
        return Checked(activation, Evidence.RECORDED)
    return Checked(
        activation,
        Evidence.RECORDED,
        report=upload if row.signature_verified else None,
        report_backend_id=row.backend_id,
        report_passed=row.passed,
    )


async def checked_activation(session: AsyncSession) -> Checked | None:
    """The active activation with its evidence, in one transaction."""
    activation = await active_activation(session)
    if activation is None:
        return None
    evidence = await evidence_of(session, activation)
    if evidence is not Evidence.RECORDED:
        return Checked(activation, evidence)
    return await _stored_report(session, activation)


def report_verified(checked: Checked, key: bytes | None) -> bool:
    """The stored report is a passing deployment report of exactly this activation; with a
    key, its hash is recomputed and its signature checked again."""
    activation, upload = checked.activation, checked.report
    if upload is None or not checked.report_passed or not all(c.passed for c in upload.cases):
        return False
    if (
        checked.report_backend_id,
        upload.adapter_version,
        upload.configuration_sha256,
        upload.environment,
    ) != (
        activation.backend_id,
        activation.adapter_version,
        activation.configuration_sha256,
        ConformanceEnvironment.DEPLOYMENT,
    ):
        return False
    return key is None or check_upload(activation.backend_id, upload, key).verified


class BackendLoader:
    """Loads the active external backend; see the module docstring."""

    def __init__(
        self,
        sessions: Sessions,
        *,
        adapters: AdapterFinder = find_adapter,
        report_key: ReportKeySource = optional_report_key,
        clock: Callable[[], float] = time.monotonic,
        interval: float = POLL_SECONDS,
    ) -> None:
        self._sessions = sessions
        self._adapters = adapters
        self._report_key = report_key
        self._clock = clock
        self._interval = interval
        self._checked: float | None = None
        self._state = NOTHING

    @property
    def state(self) -> LoadState:
        return self._state

    def warnings(self) -> list[str]:
        """``/readyz`` warnings: an active backend that is not loaded."""
        return [UNAVAILABLE] if self._state.unavailable is not None else []

    async def refresh(self, *, force: bool = False) -> LoadState:
        """The current state, read again at most every ``interval`` seconds.

        While an activation waits for the audit writer (LY-040), nothing is refused or
        degraded. A loaded backend is never another activation's, so nothing stays loaded
        meanwhile."""
        now = self._clock()
        if not force and self._checked is not None and now - self._checked < self._interval:
            return self._state
        self._checked = now
        try:
            async with self._sessions() as session, session.begin():
                checked = await checked_activation(session)
        except SeveralActiveError:
            self._set(LoadState(unavailable=Unavailable.SEVERAL_ACTIVE))
            return self._state
        except (SQLAlchemyError, OSError) as error:
            log.warning("layers backend state not readable", error=type(error).__name__)
            return self._state
        if checked is None:
            self._set(NOTHING)
        elif checked.evidence is Evidence.PENDING:
            log.info("layers.load_waiting_for_record", backend=checked.activation.backend_id)
            self._set(NOTHING)
        elif checked.activation != self._state.activation or self._state.backend is None:
            self._set(await self._load(checked))
        return self._state

    async def _load(self, checked: Checked) -> LoadState:
        activation = checked.activation
        if checked.evidence is not Evidence.RECORDED:
            return LoadState(activation, unavailable=Unavailable.AUDIT_RECORD_MISSING)
        if not report_verified(checked, await self._report_key()):
            return LoadState(activation, unavailable=Unavailable.REPORT_UNVERIFIED)
        adapter = self._adapters(activation.backend_id)
        if adapter is None:
            return LoadState(activation, unavailable=Unavailable.ADAPTER_MISSING)
        if adapter.version != activation.adapter_version:
            return LoadState(activation, unavailable=Unavailable.VERSION_MISMATCH)
        if adapter_sha256(adapter) != activation.configuration_sha256:
            return LoadState(activation, unavailable=Unavailable.CONFIGURATION_MISMATCH)
        if adapter.configuration().get("instanceId") != activation.instance_id:
            return LoadState(activation, unavailable=Unavailable.INSTANCE_MISMATCH)
        return LoadState(activation, adapter=adapter, backend=adapter.backend(self._sessions))

    def _set(self, state: LoadState) -> None:
        previous = self._state
        self._state = state
        if state.activation is not None:
            LOADED.labels(backend=state.activation.backend_id).set(
                1 if state.backend is not None else 0
            )
        if previous.activation is not None and (
            state.activation is None
            or state.activation.backend_id != previous.activation.backend_id
        ):
            LOADED.remove(previous.activation.backend_id)
        if (previous.unavailable, previous.backend is None) != (
            state.unavailable,
            state.backend is None,
        ):
            log.info(
                "layers backend state",
                backend=state.activation.backend_id if state.activation else None,
                loaded=state.backend is not None,
                unavailable=state.unavailable.value if state.unavailable else None,
            )

    async def run(self, stop: asyncio.Event) -> None:
        """Refresh every ``interval`` seconds until ``stop`` is set."""
        while not stop.is_set():
            await self.refresh(force=True)
            try:
                await asyncio.wait_for(stop.wait(), timeout=self._interval)
            except TimeoutError:
                continue
