"""The built-in backend: the reference (ADR 0019 section 5.2).

Bronze is the local store in PostgreSQL. ``ship`` and ``export_silver`` do nothing,
because there is no copy; ``read_batches`` reads the local partitions, ``reconcile``
compares the local hour with its seal, and ``purge`` drops partitions and makes the
evidence copies. It is always active, and no deployment can switch it off (LG11: the
``layer_backends`` table refuses ``builtin``).

Every call opens its own transaction from ``sessions`` (as ``app_rw``) in system scope.
"""

from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime
from typing import Final

from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.layers import BUILTIN_BACKEND
from vibesoar_db.models import BronzeSeal
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers import VERSION, bronze, retention
from vibesoar_layers.backend import (
    BackendCapability,
    BackendHealth,
    BronzeBatch,
    BronzeRow,
    PurgeReport,
    Reconciliation,
    ShipReport,
    Window,
)
from vibesoar_layers.settings import BronzeSettings

CAPABILITIES: Final = frozenset({BackendCapability.BRONZE_READ})


class BuiltinBackend:
    """:class:`vibesoar_layers.backend.LayerBackend` over the local store."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        settings: BronzeSettings | None = None,
    ) -> None:
        self._sessions = sessions
        self._settings = settings if settings is not None else BronzeSettings()

    @property
    def id(self) -> str:
        return BUILTIN_BACKEND

    @property
    def version(self) -> str:
        return VERSION

    def capabilities(self) -> frozenset[BackendCapability]:
        return CAPABILITIES

    async def ship(self, rows: Sequence[BronzeRow]) -> ShipReport:
        """No copy: the local store is Bronze."""
        return ShipReport(self.id)

    async def export_silver(self, since: datetime) -> ShipReport:
        """No copy: Silver lives in PostgreSQL."""
        return ShipReport(self.id)

    async def reconcile(self, source: str, hour: datetime) -> Reconciliation:
        hour = bronze.hour_of(hour)
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            seal = (
                await session.execute(
                    select(BronzeSeal.row_count, BronzeSeal.root_sha256).where(
                        BronzeSeal.source_id == source, BronzeSeal.hour == hour
                    )
                )
            ).first()
            digest = await bronze.hour_digest(session, source, hour)
        return Reconciliation(
            backend_id=self.id,
            source_id=source,
            hour=hour,
            seal_count=seal[0] if seal is not None else None,
            seal_root=seal[1] if seal is not None else None,
            backend_count=digest.row_count,
            backend_root=digest.root_sha256,
        )

    async def read_batches(
        self, source: str, window: Window, limit: int
    ) -> AsyncIterator[BronzeBatch]:
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            async for batch in bronze.read_batches(session, source, window, limit):
                yield batch

    async def purge(self, before: datetime) -> PurgeReport:
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            return await retention.purge(session, before=before, settings=self._settings)

    async def health(self) -> BackendHealth:
        try:
            async with self._sessions() as session, session.begin():
                await session.execute(text("SELECT 1"))
        except (SQLAlchemyError, OSError):
            return BackendHealth(
                self.id, healthy=False, checked_at=datetime.now(UTC), code="database_unavailable"
            )
        return BackendHealth(self.id, healthy=True, checked_at=datetime.now(UTC))
