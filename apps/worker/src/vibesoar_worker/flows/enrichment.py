"""The CMDB enrichment as a flow: which of a work item's hosts link it to services.

:class:`FlowServiceLinker` is the enrichment pipeline's ``ServiceLinker`` (VS-021,
KN-012; ``enrichment.runtime`` passes it in). After the context sections, the built-in
pipeline links the ticket to the services of all its devices. When an enabled flow of stage
``enrich`` for the source ``servicenow-cmdb`` has a promoted version, that version runs
instead (``RunEnvironment.PROD``):

- input: one item ``{"id": <ticket>, "kind": "ticket", "ticketId", "deviceIds"}``;
- the flow looks the hosts up in the synced inventory (``knots.lookup_hosts``, read only)
  and emits, with ``knots.emit_entity``, the hosts that are affected;
- the worker links the ticket through ``inventory.store.link_ticket_services`` with the
  emitted devices that are the ticket's own devices, nothing else. The flow cannot name a
  service, write a ticket or reach the CMDB; the inventory decides what a host belongs to.

Without such a flow the built-in step runs. When the flow's run fails, nothing is linked
(fail closed) and the run is recorded with its error summary.
"""

import time
from collections.abc import Callable

import structlog
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import EntityKind
from vibesoar_contracts.flows import FlowRunStatus, FlowStage, RunEnvironment
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.flows import store
from vibesoar_worker.flows.lookups import database_lookups
from vibesoar_worker.flows.records import JsonObject
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.store import RunRecord, VersionRef
from vibesoar_worker.inventory import store as inventory_store

CMDB_SOURCE = "servicenow-cmdb"
log = structlog.get_logger("vibesoar.flows.enrichment")


class AmbiguousEnrichment(Exception):  # noqa: N818 - a state, like ``CircuitOpen``
    """Two enabled, promoted CMDB enrichment flows (the API refuses that, LR-3)."""


async def active_enrichment(sessions: async_sessionmaker[AsyncSession]) -> VersionRef | None:
    """The one enabled, promoted CMDB enrichment flow; :class:`AmbiguousEnrichment` if
    there are several (neither runs)."""
    async with sessions() as session, session.begin():
        versions = await store.prod_versions(session)
    found = [v for v in versions if v.stage is FlowStage.ENRICH and v.source_id == CMDB_SOURCE]
    if len(found) > 1:
        raise AmbiguousEnrichment
    return found[0] if found else None


async def selected_hosts(
    runner: FlowRunner,
    version: VersionRef,
    environment: RunEnvironment,
    ticket_id: str,
    devices: list[str],
    *,
    record: bool = True,
) -> list[str] | None:
    """The ticket's devices the flow emitted, in the ticket's order; ``None`` if the run
    failed."""
    ids: list[JsonValue] = list(devices)
    batch: list[JsonObject] = [
        {"id": ticket_id, "kind": "ticket", "ticketId": ticket_id, "deviceIds": ids}
    ]
    outcome = await runner.run(
        version,
        environment,
        batch,
        lookups=database_lookups(runner.sessions),
        record=record,
    )
    if outcome.record.status is not FlowRunStatus.SUCCEEDED:
        return None
    emitted = {e.id for e, _ in outcome.sink.entities if e.kind is EntityKind.DEVICE}
    return [d for d in devices if d in emitted]


CIRCUIT_FAILURES = 3
CIRCUIT_OPEN_SECONDS = 300.0
CIRCUIT_EVENT = "flow.circuit_opened"


class FlowServiceLinker:
    """The enrichment pipeline's ``ServiceLinker``: the promoted CMDB flow, if any.

    A failed run links nothing (fail closed). After ``CIRCUIT_FAILURES`` failed runs in a
    row the circuit opens for ``CIRCUIT_OPEN_SECONDS`` (review M2): the built-in linking
    runs instead, each such run is recorded as a failed ``flow_runs`` row
    (``CircuitOpen: built-in linking``) and opening is audited (``flow.circuit_opened``).
    """

    def __init__(self, flows: FlowRunner, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.flows = flows
        self._clock = clock
        self.failures = 0
        self.open_until: float | None = None

    async def _record_open(self, version: VersionRef, devices: list[str]) -> None:
        now = self.flows.now()
        async with self.flows.sessions() as session, session.begin():
            await store.insert_run(
                session,
                RunRecord(
                    flow_id=version.flow_id,
                    version=version.version,
                    environment=RunEnvironment.PROD,
                    started_at=now,
                    ended_at=now,
                    status=FlowRunStatus.FAILED,
                    input_count=1 if devices else 0,
                    output_count=0,
                    rejected_count=0,
                    error_summary="CircuitOpen: built-in linking",
                ),
            )

    async def _opened(self, version: VersionRef) -> None:
        payload: dict[str, JsonValue] = {
            "flowId": version.flow_id,
            "version": version.version,
            "failures": self.failures,
            "openSeconds": CIRCUIT_OPEN_SECONDS,
        }
        async with self.flows.sessions() as session, session.begin():
            session.add(
                db.OutboxEvent(
                    event_type=CIRCUIT_EVENT,
                    aggregate_type="flow",
                    aggregate_id=version.flow_id,
                    actor_id=None,
                    payload=payload,
                )
            )

    async def __call__(self, ticket_id: str, device_ids: list[str]) -> list[str] | None:
        """Link the ticket's services; ambiguous flows fail closed and link nothing, like a
        failed run."""
        try:
            version = await active_enrichment(self.flows.sessions)
        except AmbiguousEnrichment:
            log.error("enrichment flows ambiguous", source=CMDB_SOURCE)
            return []
        if version is None:
            return None
        if self.open_until is not None and self._clock() < self.open_until:
            await self._record_open(version, device_ids)
            return None
        chosen = await selected_hosts(
            self.flows, version, RunEnvironment.PROD, ticket_id, device_ids
        )
        if chosen is None:
            self.failures += 1
            if self.failures >= CIRCUIT_FAILURES:
                self.open_until = self._clock() + CIRCUIT_OPEN_SECONDS
                await self._opened(version)
                self.failures = 0
            return []
        self.failures, self.open_until = 0, None
        if not chosen:
            return []
        async with self.flows.sessions() as session, session.begin():
            await apply_system_scope(session)
            outcome = await inventory_store.link_ticket_services(session, ticket_id, chosen)
        return list(dict.fromkeys(h.service_id for h in outcome.added))
