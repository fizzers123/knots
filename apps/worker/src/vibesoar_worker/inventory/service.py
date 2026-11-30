"""The inventory sync: read the CMDB and write it one way into KNOTS.

1. Read the CMDB. With the ticketing capability's switch on ``legacy`` (the default and
   the rollback, ``capability_switches``, ND11): page through the CMDB tables
   ``services``, ``service_instances`` and ``hosts`` through the SDK runner. With ``gold``
   (NB-043): read the services from Gold ``ticketing.services`` and the instances and
   hosts of the newest CMDB read from Silver ``inventory`` of ``servicenow-cmdb`` (see
   "Gold" below); the CMDB is not called.
2. Validate every record (``models.normalise``); malformed ones are counted, never stored.
3. Write services, instances and the entity graph in one transaction (``store``).

The sync is outage tolerant (NFR-12): when the CMDB is down, slow or answers garbage, the
run ends ``degraded``, nothing in the database changes, and the last synced data stays in
place with its ``synced_at``. The API then shows it as degraded, and only the inventory
answer is affected. An empty answer is treated the same way, so a misconfigured CMDB can
never wipe the inventory.

**Gold** (ADR 0021 sections 1 and 5). The services are a Gold dataset of the ticketing
contract (``vibesoar_contracts.capability_data.TICKETING``); the instances and hosts are
entities, which KNOTS code resolves into the graph from the Silver entity observations of
their source (ADR 0021 section 1), here the CMDB's ``silver.inventory`` items. The
snapshot is the newest CMDB read Silver holds: every inventory item observed at the newest
read time (the read time is each record's ``observedAt``). Its services are the Gold
services of the read's service items (an item the read lists invalid, or without a Gold
service, is rejected: Gold keeps a service's last valid record); its instances and hosts
are the read's items. They go through ``models.normalise`` like the CMDB's tables, so the
same rules apply: an instance of an unknown service or a host of an unknown instance is
rejected, and nothing is unlinked after a reject. Every item of the read that the Silver
notebook rejected (``silver_outcomes``: a refused or oversize item, a repeated number or
host, the first one kept) is a reject too, so a read Silver could not take whole never
unlinks a host. The run's time is the read's time, so ``synced_at`` says how old the CMDB
data is. The CMDB as a source follows the Gold consumers' rule (NB-041,
``capability_data.runtime.read_degraded``): no successful scheduled read yet, the latest
one failed, or the last success older than three intervals is ``degraded`` and writes
nothing, as today's sync is when the CMDB does not answer; so is a failed read of the
stores, more records than the sync's bounds, or no read at all.

Gold follows Silver after its debounce (about 200 ms): a sync in that moment takes a
service's previous Gold record, and the next sync the new one (accepted, NB-043).

The equivalence shadow of the switch (``vibesoar_worker.capability_data``, NB-034) compares
both reads as the consumer ``inventory-sync`` (:func:`register_consumer`): the snapshot's
services, instances, hosts and rejected count, never written.
"""

from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Final

import structlog
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ConnectorError,
    ConnectorRegistry,
    ConnectorRunner,
    UnknownConnectorError,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability, ContextStatus, EntityKind
from vibesoar_contracts.notebooks import CapabilitySwitchMode, DatasetInput
from vibesoar_contracts.silver import InventoryObservation
from vibesoar_contracts.silver import ServiceRecord as GoldService
from vibesoar_db import capability_switches as switches
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.datasets import DatasetReader, DatasetRefusedError, PageCursor
from vibesoar_layers.datasets.reader import MAX_PAGE
from vibesoar_worker.inventory import store
from vibesoar_worker.inventory.models import CONNECTOR_ID, CmdbService, Snapshot, normalise

if TYPE_CHECKING:
    from vibesoar_worker.capability_data import Consumer, EquivalenceContext

log = structlog.get_logger("vibesoar.inventory")

Now = Callable[[], datetime]
type Sessions = Callable[[], AbstractAsyncContextManager[AsyncSession]]
type Outputs = Mapping[str, Mapping[str, JsonValue]]
"""``vibesoar_worker.capability_data.equivalence.Outputs``."""
PAGE_SIZE = 100
MAX_PAGES = 100
"""At most ``PAGE_SIZE * MAX_PAGES`` records per table and run."""
TABLES = ("services", "service_instances", "hosts")
CAPABILITY: Final = Capability.TICKETING
GOLD_SERVICES: Final = "gold.ticketing.services"
SILVER_INVENTORY: Final = "silver.inventory"
MAX_GOLD_SERVICES: Final = PAGE_SIZE * MAX_PAGES
"""As the CMDB's ``services`` table: at most this many services per run."""
MAX_INVENTORY: Final = len(TABLES) * PAGE_SIZE * MAX_PAGES
"""As the CMDB's three tables together: at most this many inventory items per run."""
CONSUMER: Final = "inventory-sync"
INVENTORY_REQUEST: Final = "table_cmdb_ci"
"""The CMDB's inventory read (``bronze-servicenow-cmdb.ipynb``)."""
SCHEDULE: Final = timedelta(seconds=900)
"""``silver-servicenow-cmdb.ipynb``'s ``metadata.knots.schedule``: one CMDB read every 15
minutes; the window of a read's rejects ends one interval after it."""
SEAL_TOLERANCE: Final = timedelta(minutes=5)
"""A read's records carry the time its tick started (the worker's clock), its seals the
database's time of sealing: the rejects of a read are those sealed from this long before
it until one schedule interval after it (a later read Silver took nothing of counts
too)."""
_KINDS: Final = {
    EntityKind.SERVICE: "services",
    EntityKind.SERVICE_INSTANCE: "instances",
    EntityKind.DEVICE: "hosts",
}


def _utcnow() -> datetime:
    return datetime.now(UTC)


class IncompleteAnswerError(Exception):
    """The CMDB kept paging beyond ``MAX_PAGES``, or the stores hold more than the bounds."""


class NoReadError(Exception):
    """Silver holds no CMDB read yet."""


@dataclass(frozen=True)
class SyncReport:
    status: ContextStatus
    """``ok``: written (or unchanged). ``degraded``: CMDB or database failed, nothing
    written. ``unavailable``: no CMDB connector configured."""
    message: str | None = None
    services: int = 0
    instances: int = 0
    hosts: int = 0
    rejected: int = 0
    changes: store.SyncChanges | None = None

    @property
    def changed(self) -> bool:
        return self.changes is not None and self.changes.changed


@dataclass(frozen=True)
class Read:
    """A CMDB snapshot and the time of the read it comes from."""

    snapshot: Snapshot
    at: datetime


async def switch_mode(
    session: AsyncSession, capability: Capability = CAPABILITY
) -> CapabilitySwitchMode:
    """The capability's switch now: the latest ``capability_switches`` row's mode, ``gold``
    only with its own record (NB-080), ``legacy`` without one."""
    return await switches.switch_mode(session, capability)


READER: Final = DatasetReader(
    CAPABILITY,
    [
        DatasetInput(dataset=GOLD_SERVICES),
        DatasetInput(dataset=SILVER_INVENTORY, source=CONNECTOR_ID),
    ],
)


async def read_inventory(session: AsyncSession) -> list[InventoryObservation]:
    """Every Silver inventory item of the CMDB, in the reader's order (system scope)."""
    found: list[InventoryObservation] = []
    after: PageCursor | None = None
    while True:
        page = await READER.read_as(
            session,
            SILVER_INVENTORY,
            InventoryObservation,
            source=CONNECTOR_ID,
            after=after,
            limit=MAX_PAGE,
        )
        found.extend(r.record for r in page.records)
        if len(found) > MAX_INVENTORY:
            raise IncompleteAnswerError(SILVER_INVENTORY)
        if page.next is None:
            return found
        after = page.next


async def read_gold_services(session: AsyncSession) -> list[GoldService]:
    """Every Gold service of ticketing (system scope)."""
    found: list[GoldService] = []
    after: PageCursor | None = None
    while True:
        page = await READER.read_as(
            session, GOLD_SERVICES, GoldService, after=after, limit=MAX_PAGE
        )
        found.extend(r.record for r in page.records)
        if len(found) > MAX_GOLD_SERVICES:
            raise IncompleteAnswerError(GOLD_SERVICES)
        if page.next is None:
            return found
        after = page.next


def _cmdb_service(service: GoldService) -> dict[str, JsonValue]:
    """A Gold service in the CMDB's ``services`` names, so ``normalise`` reads it like a
    row of the table (its values are KNOTS values already, which the parser keeps)."""
    return {
        "number": service.service_id,
        "name": service.name,
        "short_description": service.description,
        "busines_criticality": service.criticality.value,
        "u_data_classification": service.data_classification.value,
        "owned_by": {"user_name": service.owner_id, "name": service.owner_name},
        "u_business_unit": service.business_unit,
    }


def _valid_service(item: InventoryObservation) -> bool:
    """Whether the read listed the service validly: Gold keeps a service's last valid
    record, so a service this read lists in a shape the sync refuses is rejected, as the
    sync rejects it in the CMDB's table."""
    try:
        CmdbService.model_validate(dict(item.attributes))
    except ValidationError:
        return False
    return True


def gold_snapshot(
    services: Sequence[GoldService],
    inventory: Sequence[InventoryObservation],
    rejected: Sequence[str] = (),
) -> Read:
    """The newest CMDB read in Silver with its Gold services, through ``normalise``.

    ``rejected`` holds the entity id of every item of that read the Silver notebook
    rejected (``silver_outcomes``): each is a reject of the read, as the sync counts a
    record its parser refuses, so a read with one never unlinks a host. Items outside the
    CMDB's three tables are skipped. A service that is invalid in this read, or that Gold
    has none of, is a reject, counted once: as its Silver reject when Silver reported one."""
    if not inventory:
        raise NoReadError(SILVER_INVENTORY)
    at = max(i.observed_at for i in inventory)
    current = sorted((i for i in inventory if i.observed_at == at), key=lambda i: i.entity_id)
    by_entity = {s.entity_id: s for s in services if s.source_id == CONNECTOR_ID}
    reported = frozenset(rejected)
    tables: dict[str, list[dict[str, JsonValue]]] = {name: [] for name in _KINDS.values()}
    missing = 0
    for item in current:
        table = _KINDS.get(item.kind)
        if table is None:
            continue
        if table == "services":
            gold = by_entity.get(item.entity_id)
            if gold is None or not _valid_service(item):
                missing += 0 if item.entity_id in reported else 1
            else:
                tables[table].append(_cmdb_service(gold))
        else:
            tables[table].append(dict(item.attributes))
    snapshot = normalise(tables["services"], tables["instances"], tables["hosts"])
    return Read(
        Snapshot(
            snapshot.services,
            snapshot.instances,
            snapshot.hosts,
            snapshot.rejected + missing + len(rejected),
        ),
        at,
    )


REJECTED_SQL: Final = text(
    "SELECT DISTINCT o.item_id, b.transport_id FROM silver_outcomes o "
    "JOIN bronze_events b ON b.received_at = o.received_at AND b.id = o.item_id "
    "WHERE b.source_id = :source AND b.request_name = :request "
    "AND o.received_at >= :since AND o.received_at < :until"
)
"""The items of the CMDB's inventory read sealed in ``[since, until)`` that a Silver
notebook rejected, with their entity ids (an inventory item's transport id)."""


async def read_rejected(
    session: AsyncSession, at: datetime, tolerance: timedelta = SEAL_TOLERANCE
) -> list[str]:
    """The entity id of every inventory item the Silver notebook rejected in the read made
    at ``at``: sealed from ``tolerance`` before it until one schedule interval after it, so
    a later read Silver took nothing of counts too (one per item; system scope)."""
    rows = await session.execute(
        REJECTED_SQL,
        {
            "source": CONNECTOR_ID,
            "request": INVENTORY_REQUEST,
            "since": at - tolerance,
            "until": at + SCHEDULE,
        },
    )
    return [str(entity) for _item, entity in rows]


async def read_gold(sessions: Sessions, tolerance: timedelta = SEAL_TOLERANCE) -> Read:
    """The Gold read of the sync in one system-scope transaction."""
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        services = await read_gold_services(session)
        inventory = await read_inventory(session)
        if not inventory:
            raise NoReadError(SILVER_INVENTORY)
        newest = max(i.observed_at for i in inventory)
        rejected = await read_rejected(session, newest, tolerance)
    return gold_snapshot(services, inventory, rejected)


class InventorySync:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession] | Sessions,
        registry: ConnectorRegistry,
        *,
        now: Now = _utcnow,
        page_size: int = PAGE_SIZE,
        seal_tolerance: timedelta = SEAL_TOLERANCE,
    ) -> None:
        self._sessions = sessions
        self.registry = registry
        self._now = now
        self._page_size = page_size
        self._seal_tolerance = seal_tolerance

    async def mode(self) -> CapabilitySwitchMode:
        """The ticketing switch; ``legacy`` (today's read) when it cannot be read: a sync
        whose database is down then fails at its write, as it always did."""
        try:
            async with self._sessions() as session, session.begin():
                return await switch_mode(session)
        except SQLAlchemyError as error:
            log.warning("inventory.switch_unreadable", error=type(error).__name__)
            return CapabilitySwitchMode.LEGACY

    async def run(self) -> SyncReport:
        if await self.mode() is CapabilitySwitchMode.GOLD:
            read = await self.read_gold()
        else:
            read = await self.read_cmdb()
        if isinstance(read, SyncReport):
            return read
        return await self._write(read)

    async def read_cmdb(self) -> Read | SyncReport:
        """Today's read: the CMDB's three tables through the SDK runner, at this time."""
        try:
            runner = self.registry.runner(CONNECTOR_ID)
        except UnknownConnectorError:
            log.info("inventory.sync_skipped", connector=CONNECTOR_ID, reason="not configured")
            return SyncReport(
                ContextStatus.UNAVAILABLE, f"{CONNECTOR_ID}: connector is not configured"
            )
        try:
            services, instances, hosts = [await self._table(runner, t) for t in TABLES]
        except (ConnectorError, IncompleteAnswerError) as error:
            log.warning("inventory.sync_failed", connector=CONNECTOR_ID, error=type(error).__name__)
            return SyncReport(
                ContextStatus.DEGRADED,
                f"{CONNECTOR_ID}: {type(error).__name__}; the last synced inventory is kept",
            )
        return Read(normalise(services, instances, hosts), self._now())

    async def read_gold(self) -> Read | SyncReport:
        """The Gold read (the switch on ``gold``): the stores, never the CMDB. First the
        Gold consumers' rule for the CMDB as a source (NB-041,
        ``capability_data.runtime.read_degraded`` of its ``scheduled_reads`` row): no
        successful scheduled read yet, the latest one failed, or the last success older
        than three intervals is ``degraded`` and writes nothing, so ``synced_at`` keeps its
        age, as today's sync when the CMDB does not answer. The read's own rejects are the
        sync's rule (written with the rest, and no unlink), not a degradation."""
        from vibesoar_worker.capability_data.runtime import last_read, read_degraded

        try:
            row = await last_read(self._sessions, CONNECTOR_ID)
            if read_degraded(row, False, self._now()):
                log.warning("inventory.sync_degraded", connector=CONNECTOR_ID, read="gold")
                return SyncReport(
                    ContextStatus.DEGRADED,
                    f"{CONNECTOR_ID}: no recent successful CMDB read; the last synced "
                    "inventory is kept",
                )
            return await read_gold(self._sessions, self._seal_tolerance)
        except (SQLAlchemyError, DatasetRefusedError, IncompleteAnswerError, NoReadError) as error:
            log.warning(
                "inventory.sync_failed",
                connector=CONNECTOR_ID,
                read="gold",
                error=type(error).__name__,
            )
            return SyncReport(
                ContextStatus.DEGRADED,
                f"{CAPABILITY.value} Gold: {type(error).__name__}; the last synced inventory "
                "is kept",
            )

    async def _write(self, read: Read) -> SyncReport:
        snapshot = read.snapshot
        counts = {
            "services": len(snapshot.services),
            "instances": len(snapshot.instances),
            "hosts": len(snapshot.hosts),
        }
        if not snapshot.services:
            log.warning("inventory.sync_empty", connector=CONNECTOR_ID, rejected=snapshot.rejected)
            return SyncReport(
                ContextStatus.DEGRADED,
                f"{CONNECTOR_ID}: no valid services in the answer; the last synced inventory "
                "is kept",
                rejected=snapshot.rejected,
            )

        now = read.at
        try:
            async with self._sessions() as session, session.begin():
                await apply_system_scope(session)
                await store.lock(session)
                changes = await store.apply_snapshot(session, snapshot, now)
                if changes.changed:
                    store.add_synced_event(
                        session, changes, rejected=snapshot.rejected, counts=counts
                    )
        except SQLAlchemyError as error:
            log.warning("inventory.sync_write_failed", error=type(error).__name__)
            return SyncReport(ContextStatus.DEGRADED, "inventory: the database write failed")
        log.info(
            "inventory.synced",
            connector=CONNECTOR_ID,
            rejected=snapshot.rejected,
            changed=changes.changed,
            **counts,
        )
        return SyncReport(
            ContextStatus.OK,
            None,
            rejected=snapshot.rejected,
            changes=changes,
            **counts,
        )

    async def _table(self, runner: ConnectorRunner, kind: str) -> list[dict[str, JsonValue]]:
        items: list[dict[str, JsonValue]] = []
        for page in range(MAX_PAGES):
            result = await runner.query(
                kind, {"offset": page * self._page_size, "limit": self._page_size}
            )
            items.extend(result.items)
            if len(result.items) < self._page_size and not result.truncated:
                return items
        raise IncompleteAnswerError(kind)


def outputs(snapshot: Snapshot) -> Outputs:
    """The equivalence shadow's consumer output (NB-034's hook): every service, instance
    and host of the snapshot by its id, and the rejected count."""
    found: dict[str, Mapping[str, JsonValue]] = {"rejected": {"count": snapshot.rejected}}
    for prefix, records in (
        ("service", snapshot.services),
        ("instance", snapshot.instances),
        ("host", snapshot.hosts),
    ):
        for key, record in records.items():
            found[f"{prefix}:{key}"] = {k: _json(v) for k, v in asdict(record).items()}
    return found


def _json(value: object) -> JsonValue:
    """A record field as JSON; the enums become their values."""
    if value is None or isinstance(value, str | int | float | bool):
        return value
    return str(value)


class EquivalenceReadError(Exception):
    """A side of the equivalence could not read: the consumer differs (the run fails)."""


async def legacy_outputs(context: "EquivalenceContext") -> Outputs:
    """Today's read of the CMDB on PROD, never written."""
    del context
    from vibesoar_worker.inventory import runtime

    read = await (await runtime.get_service()).read_cmdb()
    if isinstance(read, SyncReport):
        raise EquivalenceReadError(read.status.value)
    return outputs(read.snapshot)


async def gold_outputs(context: "EquivalenceContext") -> Outputs:
    """The Gold read: the run's Gold services (stored, or a candidate's) and PROD Silver."""
    services = [r for r in await context.gold.records("services") if isinstance(r, GoldService)]
    async with context.sessions() as session, session.begin():
        await apply_system_scope(session)
        inventory = await read_inventory(session)
        if not inventory:
            raise NoReadError(SILVER_INVENTORY)
        rejected = await read_rejected(session, max(i.observed_at for i in inventory))
    return outputs(gold_snapshot(services, inventory, rejected).snapshot)


def register_consumer() -> "Consumer":
    """Register the consumer ``inventory-sync`` with the equivalence shadow (idempotent).

    Not at import: the enrichment imports this package, and ``capability_data`` imports
    the enrichment (through the kernel host and the flows), so an import of
    ``capability_data`` here would be circular in every order the worker loads its
    modules. The equivalence run calls it before it evaluates."""
    from vibesoar_worker.capability_data import Consumer, register

    return register(Consumer(CONSUMER, CAPABILITY, legacy_outputs, gold_outputs))
