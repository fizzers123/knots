"""The conformance harness of ``databricks`` (LY-022's ``ConformanceHarness``).

The local part is the built-in store as the intake and the worker's tasks use it (inside
``vs-layers``' rolled-back transaction, so nothing of a run stays in the deployment):

- ``record`` stores the suite's synthetic items as the intake would, under **synthetic
  sources of the run** (``conformance-<run>-<case>``) classified at the backend's cap: never
  under a real source id, so a run in a deployment with live data meets no real seal and
  ships nothing under a real source (the rows stand for a source whose ceiling is the cap);
- ``seal`` and ``hold`` are the built-in harness's (the seal, a synthetic work item);
- ``spool`` and ``mark_shipped`` are what the ship task selects and sets (``shipped_at``
  and ``bronze_counters.shipped``);
- ``purge_local`` is the worker's purge: :func:`.gaps.record_gaps` and ``bronze_purge`` in
  one transaction; ``gaps`` sums ``bronze_counters.gaps``.

The backend's side:

- ``backend`` is the adapter's backend over a **recording** client (:class:`.Recorder`:
  host, row ids and column names of every request that left); its reads wait for the
  backend's horizon first (``settle``: the ingest job loads landed files every 5 minutes
  on a bank's workspace; the mock world's model runs its jobs at once in tests);
- ``held`` reads ``bronze.held`` as the shipper through a second, unrecorded client: the
  harness's probe is not something the adapter sent;
- ``outage`` makes every request of the recording client answer 503 without leaving.

Against a bank's workspace (``vs-layers conformance --backend databricks``), run it on the
TEST catalog and a TEST deployment. ``purge_effective`` passes there once the bank's
``knots-retention`` job has run during the harness's wait (its "Run now"), since KNOTS
holds no ``MODIFY``.
"""

import asyncio
import secrets
from collections.abc import AsyncIterator, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime
from typing import Final, Protocol
from urllib.parse import urlsplit
from uuid import UUID

from sqlalchemy import func, select, text, tuple_, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Classification
from vibesoar_db.models import BronzeCounter, BronzeEvent
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers import retention
from vibesoar_layers.backend import (
    BackendCapability,
    BackendHealth,
    BronzeBatch,
    BronzeRow,
    LayerBackend,
    PurgeReport,
    Reconciliation,
    ShipReport,
    Window,
)
from vibesoar_layers.bronze import BronzeItem, canonical, hour_of, row_check, sha256_hex
from vibesoar_layers.conformance.builtin import BuiltinHarness
from vibesoar_layers.conformance.harness import HeldCopy, Outbound
from vibesoar_layers.export import allowed
from vibesoar_layers.settings import BronzeSettings
from vibesoar_layers_databricks.backend import DatabricksBackend
from vibesoar_layers_databricks.client import LakehouseClient, cells, integer
from vibesoar_layers_databricks.gaps import record_gaps
from vibesoar_layers_databricks.statements import HELD, MAX_HELD_IDS
from vibesoar_layers_databricks.transport import Recorder

Sessions = async_sessionmaker[AsyncSession]
SOURCE_PREFIX: Final = "conformance"
PARTITION_LOCK_SQL: Final = text(
    "SELECT pg_advisory_xact_lock(hashtext('vibesoar.bronze:partitions'))"
)
ENSURE_DAY_SQL: Final = text("SELECT bronze_ensure_partitions(CAST(:day AS date), 1)")


class Settle(Protocol):
    """Wait until the backend's side shows what was uploaded and, after ``purge(before)``,
    what the bank's retention job removed (``purge_before``: the horizon asked for)."""

    async def __call__(self, purge_before: datetime | None = None) -> None: ...


class WaitSettle:
    """A bank's workspace: after an upload, wait ``seconds`` once (the ingest job)."""

    def __init__(self, recorder: Recorder, seconds: float) -> None:
        self._recorder = recorder
        self._seconds = seconds
        self._seen = 0

    def __repr__(self) -> str:
        return f"WaitSettle(seconds={self._seconds})"

    async def __call__(self, purge_before: datetime | None = None) -> None:
        """``purge_before`` is not used: the bank's job deletes on its schedule, and the
        wait covers it."""
        del purge_before
        if self._recorder.uploads > self._seen:
            self._seen = self._recorder.uploads
            await asyncio.sleep(self._seconds)


class SettledBackend:
    """The backend under test, whose reads wait for its horizon first."""

    def __init__(self, inner: DatabricksBackend, settle: Settle) -> None:
        self._inner = inner
        self._settle = settle

    @property
    def id(self) -> str:
        return self._inner.id

    @property
    def version(self) -> str:
        return self._inner.version

    def capabilities(self) -> frozenset[BackendCapability]:
        return self._inner.capabilities()

    async def ship(self, rows: Sequence[BronzeRow]) -> ShipReport:
        return await self._inner.ship(rows)

    async def export_silver(self, since: datetime) -> ShipReport:
        return await self._inner.export_silver(since)

    async def reconcile(self, source: str, hour: datetime) -> Reconciliation:
        await self._settle()
        return await self._inner.reconcile(source, hour)

    async def read_batches(
        self, source: str, window: Window, limit: int
    ) -> AsyncIterator[BronzeBatch]:
        await self._settle()
        async for batch in self._inner.read_batches(source, window, limit):
            yield batch

    async def purge(self, before: datetime) -> PurgeReport:
        await self._settle(purge_before=before)
        return await self._inner.purge(before)

    async def health(self) -> BackendHealth:
        return await self._inner.health()


def _event(row: BronzeRow) -> BronzeEvent:
    return BronzeEvent(
        received_at=row.received_at,
        id=row.id,
        source_id=row.source_id,
        connector_version=row.connector_version,
        request_name=row.request_name,
        transport_id=row.transport_id,
        event_kind=row.event_kind,
        occurred_at=row.occurred_at,
        entity_ids=list(row.entity_ids),
        payload=row.payload,
        payload_bytes=row.payload_bytes,
        payload_sha256=row.payload_sha256,
        payload_dropped=row.payload_dropped,
        classification=row.classification,
        testing=row.testing,
        outcome=row.outcome,
        reason=row.reason,
        step=row.step,
        flow_id=row.flow_id,
        flow_version=row.flow_version,
    )


def _row(event: BronzeEvent) -> BronzeRow:
    return BronzeRow(
        id=event.id,
        received_at=event.received_at.astimezone(UTC),
        source_id=event.source_id,
        event_kind=event.event_kind,
        occurred_at=event.occurred_at.astimezone(UTC),
        payload_bytes=event.payload_bytes,
        payload_sha256=event.payload_sha256,
        classification=event.classification,
        outcome=event.outcome,
        step=event.step,
        transport_id=event.transport_id,
        entity_ids=tuple(event.entity_ids),
        payload=event.payload,
        payload_dropped=event.payload_dropped,
        testing=event.testing,
        reason=event.reason,
        flow_id=event.flow_id,
        flow_version=event.flow_version,
        connector_version=event.connector_version,
        request_name=event.request_name,
    )


class DatabricksHarness:
    """See the module docstring."""

    def __init__(
        self,
        sessions: Sessions,
        backend: DatabricksBackend,
        *,
        probe: LakehouseClient,
        recorder: Recorder,
        settle: Settle,
        bronze: BronzeSettings,
    ) -> None:
        self._sessions = sessions
        self._inner = backend
        self._backend = SettledBackend(backend, settle)
        self._probe = probe
        self._recorder = recorder
        self._settle = settle
        self._bronze = bronze
        self._run = secrets.token_hex(4)
        self._local = BuiltinHarness(sessions, bronze, run_id=self._run)

    @property
    def backend(self) -> LayerBackend:
        return self._backend

    @property
    def external(self) -> bool:
        return True

    @property
    def cap(self) -> Classification:
        return self._inner.cap

    @property
    def instance_host(self) -> str | None:
        return urlsplit(self._probe.broker.base_url).hostname

    @property
    def retention_days(self) -> int:
        return self._bronze.retention_days

    def source(self, case: str) -> str:
        return f"{SOURCE_PREFIX}-{self._run}-{case.replace('_', '-')}"[:64]

    def _stored(self, item: BronzeItem) -> BronzeRow:
        data = canonical(item.payload)
        return BronzeRow(
            id=item.id,
            received_at=item.received_at.astimezone(UTC),
            source_id=item.source_id,
            event_kind=item.event_kind,
            occurred_at=item.occurred_at.astimezone(UTC),
            payload_bytes=len(data),
            payload_sha256=sha256_hex(data),
            classification=self.cap,
            outcome=item.outcome,
            step=item.step,
            transport_id=item.transport_id,
            entity_ids=tuple(item.entity_ids),
            payload=data.decode("utf-8"),
            testing=item.testing,
            reason=item.reason,
            flow_id=item.flow_id,
            flow_version=item.flow_version,
            connector_version=item.connector_version,
            request_name=item.request_name,
        )

    async def record(self, items: Sequence[BronzeItem]) -> list[BronzeRow]:
        rows = [self._stored(i) for i in items]
        if not rows:
            return rows
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            await session.execute(PARTITION_LOCK_SQL)
            for day in sorted({r.received_at.date() for r in rows}):
                await session.scalar(ENSURE_DAY_SQL, {"day": day})
            session.add_all(_event(r) for r in rows)
            await session.flush()
            per_hour: dict[tuple[str, datetime], tuple[int, int]] = {}
            for r in rows:
                key = (r.source_id, hour_of(r.received_at))
                count, size = per_hour.get(key, (0, 0))
                per_hour[key] = (count + 1, size + r.payload_bytes)
            for (source, hour), (count, size) in sorted(per_hour.items()):
                await session.execute(
                    pg_insert(BronzeCounter)
                    .values(source_id=source, hour=hour, stored=count, bytes=size)
                    .on_conflict_do_update(
                        index_elements=[BronzeCounter.source_id, BronzeCounter.hour],
                        set_={
                            "stored": BronzeCounter.stored + count,
                            "bytes": BronzeCounter.bytes + size,
                        },
                    )
                )
        return rows

    async def seal(self, source: str, hour: datetime) -> None:
        await self._local.seal(source, hour)

    async def hold(self, rows: Sequence[BronzeRow]) -> None:
        await self._local.hold(rows)

    async def purge_local(self, before: datetime) -> None:
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            await record_gaps(
                session,
                backend_id=self._inner.id,
                cap=self.cap,
                retention_days=self._bronze.retention_days,
                before=before,
            )
            await retention.purge(session, before=before, settings=self._bronze)

    async def spool(self, source: str) -> list[BronzeRow]:
        levels = [c for c in Classification if allowed(c, self.cap)]
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            events = await session.scalars(
                select(BronzeEvent)
                .where(
                    BronzeEvent.shipped_at.is_(None),
                    BronzeEvent.source_id == source,
                    BronzeEvent.classification.in_(levels),
                )
                .order_by(BronzeEvent.received_at, BronzeEvent.id)
            )
            rows = [_row(e) for e in events]
        return [r for r in rows if row_check(r.payload, r.payload_bytes, r.payload_sha256) is None]

    async def mark_shipped(self, rows: Sequence[BronzeRow]) -> None:
        if not rows:
            return
        at = datetime.now(UTC)
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            keys = [(r.received_at, r.id) for r in rows]
            marked = (
                await session.execute(
                    update(BronzeEvent)
                    .where(
                        tuple_(BronzeEvent.received_at, BronzeEvent.id).in_(keys),
                        BronzeEvent.shipped_at.is_(None),
                    )
                    .values(shipped_at=at)
                    .returning(BronzeEvent.source_id, BronzeEvent.received_at)
                    .execution_options(synchronize_session=False)
                )
            ).all()
            per_hour: dict[tuple[str, datetime], int] = {}
            for source, received in marked:
                key = (str(source), hour_of(received.astimezone(UTC)))
                per_hour[key] = per_hour.get(key, 0) + 1
            for (source, hour), count in sorted(per_hour.items()):
                await session.execute(
                    update(BronzeCounter)
                    .where(BronzeCounter.source_id == source, BronzeCounter.hour == hour)
                    .values(shipped=BronzeCounter.shipped + count)
                )

    async def gaps(self, source: str) -> int:
        async with self._sessions() as session, session.begin():
            total = await session.scalar(
                select(func.coalesce(func.sum(BronzeCounter.gaps), 0)).where(
                    BronzeCounter.source_id == source
                )
            )
        return int(total or 0)

    async def held(self, ids: Sequence[UUID]) -> dict[UUID, HeldCopy]:
        if not ids:
            return {}
        await self._settle()
        held: dict[UUID, HeldCopy] = {}
        wanted = sorted({str(i) for i in ids})
        for start in range(0, len(wanted), MAX_HELD_IDS):
            part = wanted[start : start + MAX_HELD_IDS]
            for raw in await self._probe.execute(HELD, {"ids": ",".join(part)}):
                found = cells(raw, HELD.columns)
                key = UUID(found["id"] or "")
                copies = integer(found["copies"], HELD.name)
                seen = held.get(key)
                held[key] = HeldCopy(
                    payload_sha256=(
                        found["payload_sha256"] if seen is None else seen.payload_sha256
                    )
                    or "",
                    testing=found["testing"] == "true" if seen is None else seen.testing,
                    copies=copies if seen is None else seen.copies + copies,
                )
        return held

    def outbound(self) -> Sequence[Outbound]:
        return list(self._recorder.calls)

    def outage(self) -> AbstractAsyncContextManager[None]:
        recorder = self._recorder

        @asynccontextmanager
        async def down() -> AsyncIterator[None]:
            with recorder.down():
                yield

        return down()
