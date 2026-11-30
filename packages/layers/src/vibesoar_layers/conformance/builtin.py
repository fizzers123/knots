"""The harness of the built-in backend, and the rolled-back transaction it runs in.

``builtin`` is the local store, so the harness observes the store itself:

- ``record`` writes with :class:`vibesoar_layers.bronze.BronzeWriter` (a fresh writer per
  call, so a partition the purge dropped is created again) and reads the rows back with
  their hashes checked;
- ``held`` counts the rows of an id in ``bronze_events`` **and** ``bronze_evidence``: an
  evidence copy must replace the row, never add a second one;
- ``hold`` links the rows' signals to a synthetic work item, so ``bronze_purge`` keeps
  their evidence copies;
- nothing ever leaves (``outbound`` is empty, ``spool`` is empty, there are no gaps), and
  an outage is a no-op: ``builtin`` has no network.

:func:`rolled_back` runs the whole suite inside **one transaction that is rolled back**, on
one connection, as ``app_rw`` in system scope (each backend call is a savepoint). So
``vs-layers conformance --backend builtin`` in a deployment leaves nothing behind: no
synthetic row, no work item, no seal, and the purge at the retention horizon (what the
daily purge drops anyway) is undone with everything else.
"""

import secrets
import uuid
from collections.abc import AsyncIterator, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager, nullcontext
from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import UUID

from sqlalchemy import func, literal, select, text, union_all
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Capability, Classification, Priority, TicketType, Topic
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.models import (
    AssignmentGroup,
    BronzeCounter,
    BronzeEvent,
    BronzeEvidence,
    Signal,
    Ticket,
)
from vibesoar_db.rls import APP_ROLE, apply_system_scope
from vibesoar_layers.backend import BronzeRow, LayerBackend, Window
from vibesoar_layers.bronze import BronzeItem, BronzeWriter, read_batches
from vibesoar_layers.builtin import BuiltinBackend
from vibesoar_layers.conformance.harness import HeldCopy, Outbound
from vibesoar_layers.seals import seal_hour
from vibesoar_layers.settings import BronzeSettings

Sessions = async_sessionmaker[AsyncSession]

SOURCE_PREFIX: Final = "conformance"
"""Every source of a run is ``conformance-<run>-<case>``: undeclared, so its ceiling is
``cid`` and it is never confused with a real source."""
EVIDENCE_TITLE: Final = "Conformance run: evidence copy check"
SET_LOCAL_ROLE: Final = text("SELECT set_config('role', :role, true)")


@asynccontextmanager
async def rolled_back(
    engine: AsyncEngine, *, role: str | None = APP_ROLE
) -> AsyncIterator[Sessions]:
    """Sessions on one connection inside one transaction, rolled back at the end.

    ``role``: ``SET LOCAL ROLE`` for the whole transaction (``app_rw``, as the worker); the
    login must be allowed to take it. ``None`` keeps the login's role.
    """
    async with engine.connect() as connection:
        transaction = await connection.begin()
        try:
            if role is not None:
                await connection.execute(SET_LOCAL_ROLE, {"role": role})
            yield async_sessionmaker(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
        finally:
            await transaction.rollback()


class BuiltinHarness:
    """:class:`vibesoar_layers.conformance.harness.ConformanceHarness` for ``builtin``."""

    def __init__(
        self,
        sessions: Sessions,
        settings: BronzeSettings | None = None,
        *,
        run_id: str | None = None,
    ) -> None:
        self._sessions = sessions
        self._settings = settings if settings is not None else BronzeSettings()
        self._backend = BuiltinBackend(sessions, self._settings)
        self._run = run_id if run_id is not None else secrets.token_hex(4)

    @property
    def backend(self) -> LayerBackend:
        return self._backend

    @property
    def external(self) -> bool:
        return False

    @property
    def cap(self) -> Classification:
        return Classification.CID

    @property
    def instance_host(self) -> str | None:
        return None

    @property
    def retention_days(self) -> int:
        return self._settings.retention_days

    def source(self, case: str) -> str:
        return f"{SOURCE_PREFIX}-{self._run}-{case.replace('_', '-')}"[:64]

    async def record(self, items: Sequence[BronzeItem]) -> list[BronzeRow]:
        if not items:
            return []
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            await BronzeWriter(self._settings).write(session, items)
            wanted = {i.id for i in items}
            found: list[BronzeRow] = []
            for source in sorted({i.source_id for i in items}):
                times = [i.received_at for i in items if i.source_id == source]
                window = Window(min(times), max(times) + timedelta(microseconds=1))
                async for batch in read_batches(session, source, window, 500, include_testing=True):
                    found.extend(r for r in batch.rows if r.id in wanted)
        return found

    async def seal(self, source: str, hour: datetime) -> None:
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            await seal_hour(session, source, hour)

    async def hold(self, rows: Sequence[BronzeRow]) -> None:
        if not rows:
            return
        ticket_id = f"SEC-INC-{secrets.randbelow(900_000_000) + 100_000_000}"
        now = datetime.now(UTC)
        group_id = f"{SOURCE_PREFIX}-{self._run}"
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            await session.execute(
                pg_insert(AssignmentGroup)
                .values(
                    id=group_id,
                    name=EVIDENCE_TITLE,
                    capability=Capability.DETECTION,
                    topic=Topic.DETECTION_RESPONSE,
                )
                .on_conflict_do_nothing()
            )
            session.add(
                Ticket(
                    id=ticket_id,
                    type=TicketType.INCIDENT,
                    title=EVIDENCE_TITLE,
                    state="in_progress",
                    priority=Priority.LOW,
                    classification=Classification.CID,
                    assignment_group_id=group_id,
                    created_at=now,
                )
            )
            await session.flush()
            session.add_all(
                Signal(
                    id=row.id,
                    source_id=row.source_id,
                    external_id=f"conformance-{uuid.uuid4().hex}",
                    kind=SignalKind.ALERT,
                    severity=SignalSeverity.LOW,
                    title=EVIDENCE_TITLE,
                    observed_at=row.occurred_at,
                    received_at=row.received_at,
                    entity_refs=[],
                    ticket_id=ticket_id,
                    disposition=SignalDisposition.CORRELATED,
                    classification=row.classification,
                )
                for row in rows
            )
            await session.flush()

    async def purge_local(self, before: datetime) -> None:
        await self._backend.purge(before)

    async def spool(self, source: str) -> list[BronzeRow]:
        """Always empty: builtin ships nothing, so there is no spool."""
        del source
        return []

    async def mark_shipped(self, rows: Sequence[BronzeRow]) -> None:
        del rows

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
        wanted = list(ids)
        rows = union_all(
            select(
                BronzeEvent.id.label("id"),
                BronzeEvent.payload_sha256.label("sha"),
                BronzeEvent.testing.label("testing"),
                literal("events").label("store"),
            ).where(BronzeEvent.id.in_(wanted)),
            select(
                BronzeEvidence.id.label("id"),
                BronzeEvidence.payload_sha256.label("sha"),
                BronzeEvidence.testing.label("testing"),
                literal("evidence").label("store"),
            ).where(BronzeEvidence.id.in_(wanted)),
        ).subquery()
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            found = (await session.execute(select(rows.c.id, rows.c.sha, rows.c.testing))).all()
        held: dict[UUID, HeldCopy] = {}
        for row_id, sha, testing in found:
            seen = held.get(row_id)
            held[row_id] = HeldCopy(
                payload_sha256=str(sha),
                testing=bool(testing),
                copies=1 if seen is None else seen.copies + 1,
            )
        return held

    def outbound(self) -> Sequence[Outbound]:
        return ()

    def outage(self) -> AbstractAsyncContextManager[None]:
        return nullcontext()
