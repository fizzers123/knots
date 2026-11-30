"""``DatabricksBackend``: the Bronze copy and the Silver history on a bank's lakehouse
(ADR 0019 sections 5 and 6, LAYERS L10 to L13). Storage only: no flow runs there.

- :meth:`~DatabricksBackend.ship`: the export rows (LG8, at or below the instance's cap,
  refused before any request otherwise) as gzipped NDJSON files of at most 64 MiB, one
  slice per source and hour, uploaded with the Files API and recorded in
  ``layer_shipments``. Idempotent: a file already recorded is not sent again, and the
  rows a recorded file covers never go into a new one (a retry after a partial failure
  ships nothing twice). It raises on a failed upload; the ship task keeps the rows in the
  spool and retries next minute (``shipped_at`` is set only after success, by the task).
- :meth:`~DatabricksBackend.reconcile`: ``bronze.reconcile_hour`` (count and root hash
  over ``(id, payload_sha256)``) against the local seal; a match marks the hour's files
  reconciled.
- :meth:`~DatabricksBackend.read_batches`: replay beyond local retention. Every row is
  re-hashed, and every sealed hour it touches is reconciled against its seal before the
  first batch is returned (LG5); a difference raises ``BronzeIntegrityError``.
- :meth:`~DatabricksBackend.export_silver`: signals at or below the cap without
  ``ticket_id``, and today's entity snapshot without restricted attributes.
- :meth:`~DatabricksBackend.purge`: KNOTS cannot delete what it shipped (the shipper has no
  ``MODIFY``, LY-033); the bank's ``knots-retention`` job does. ``purge`` is the probe:
  ``bronze.count_before`` must answer 0 (``purge_effective``).

Logs: ids, counts, hours and codes only (LG13); never a payload, an entity id or a token.
"""

import json
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import UUID

import structlog
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_db.models import BronzeEvent, BronzeSeal, LayerShipment
from vibesoar_db.rls import apply_system_scope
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
from vibesoar_layers.bronze import (
    MAX_READ_BATCHES,
    BronzeIntegrityError,
    HourDigest,
    IntegrityCheck,
    hour_digest,
    hour_of,
    row_check,
    seal_check,
)
from vibesoar_layers.export import (
    BronzeExportRow,
    ExportRefused,
    check_cap,
    export_row,
    exported_hour_digest,
)
from vibesoar_layers_databricks import VERSION
from vibesoar_layers_databricks.client import (
    Cell,
    LakehouseCallError,
    LakehouseClient,
    cells,
    integer,
)
from vibesoar_layers_databricks.files import LandingFile, bronze_files, silver_files
from vibesoar_layers_databricks.settings import DatabricksSettings
from vibesoar_layers_databricks.silver import (
    ENTITIES_TABLE,
    SIGNALS_TABLE,
    by_day,
    entity_snapshot,
    signals_since,
)
from vibesoar_layers_databricks.statements import (
    COUNT_BEFORE,
    READ_WINDOW,
    RECONCILE_HOUR,
)

log = structlog.get_logger("vibesoar.layers.databricks")

BACKEND_ID: Final = "databricks"
CAPABILITIES: Final = frozenset(
    {
        BackendCapability.BRONZE_COPY,
        BackendCapability.BRONZE_READ,
        BackendCapability.SILVER_HISTORY,
    }
)
EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
Sessions = async_sessionmaker[AsyncSession]


def _moment(cell: Cell, name: str) -> datetime:
    if cell is None:
        raise ValueError(name)
    moment = datetime.fromisoformat(cell)
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


class DatabricksBackend:
    """:class:`vibesoar_layers.backend.LayerBackend` over one Databricks instance."""

    def __init__(
        self, sessions: Sessions, client: LakehouseClient, settings: DatabricksSettings
    ) -> None:
        """Refuses a cap above the highest allowed (``cap_too_high``): CID never leaves in v1
        (LAYERS L12)."""
        check_cap(settings.cap)
        self._sessions = sessions
        self._client = client
        self._settings = settings

    def __repr__(self) -> str:
        return f"DatabricksBackend(catalog={self._settings.catalog!r})"

    @property
    def id(self) -> str:
        return BACKEND_ID

    @property
    def version(self) -> str:
        return VERSION

    @property
    def cap(self) -> Classification:
        return self._settings.cap

    @property
    def client(self) -> LakehouseClient:
        return self._client

    def capabilities(self) -> frozenset[BackendCapability]:
        return CAPABILITIES

    async def ship(self, rows: Sequence[BronzeRow]) -> ShipReport:
        """Rows the export refuses are counted before any request (LG8)."""
        exported: list[BronzeExportRow] = []
        refused: dict[str, int] = {}
        for row in rows:
            try:
                exported.append(export_row(row, cap=self.cap))
            except ExportRefused as refusal:
                refused[refusal.code] = refused.get(refusal.code, 0) + 1
        if refused:
            log.info("layers ship refused rows", backend=self.id, **refused)
        exported = await self._not_yet_shipped(exported)
        files = bronze_files(exported, self._settings.max_file_bytes)
        sent = 0
        for item in files:
            if await self._recorded(item):
                continue
            await self._client.put_bronze(item.folder, item.day, item.name, item.data, item.sha256)
            await self._record(item)
            sent += 1
        log.info(
            "layers shipped files",
            backend=self.id,
            files=sent,
            rows=sum(f.rows for f in files),
            refused=sum(refused.values()),
        )
        return ShipReport(
            self.id,
            rows=sum(f.rows for f in files),
            files=sent,
            refused=sum(refused.values()),
        )

    async def _not_yet_shipped(self, rows: list[BronzeExportRow]) -> list[BronzeExportRow]:
        """Leave out the rows a recorded file of this backend already covers: a file is a
        contiguous run of its source's spool by ``(received_at, id)``."""
        if not rows:
            return rows
        earliest = min(r.received_at for r in rows)
        latest = max(r.received_at for r in rows)
        first, last = aliased(BronzeEvent), aliased(BronzeEvent)
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            ranges = (
                await session.execute(
                    select(
                        LayerShipment.source_id,
                        first.received_at,
                        LayerShipment.first_id,
                        last.received_at,
                        LayerShipment.last_id,
                    )
                    .join(first, first.id == LayerShipment.first_id)
                    .join(last, last.id == LayerShipment.last_id)
                    .where(
                        LayerShipment.backend_id == self.id,
                        LayerShipment.source_id.in_({r.source_id for r in rows}),
                        last.received_at >= earliest,
                        first.received_at <= latest,
                    )
                )
            ).all()
        if not ranges:
            return rows
        covered: dict[str, list[tuple[tuple[datetime, str], tuple[datetime, str]]]] = {}
        for source, start_at, start_id, end_at, end_id in ranges:
            covered.setdefault(source, []).append(
                ((start_at.astimezone(UTC), str(start_id)), (end_at.astimezone(UTC), str(end_id)))
            )
        kept = [
            r
            for r in rows
            if not any(lo <= (r.received_at, r.id) <= hi for lo, hi in covered.get(r.source_id, ()))
        ]
        if len(kept) != len(rows):
            log.info(
                "layers ship skipped shipped rows", backend=self.id, rows=len(rows) - len(kept)
            )
        return kept

    async def _recorded(self, item: LandingFile) -> bool:
        async with self._sessions() as session, session.begin():
            found = await session.scalar(
                select(LayerShipment.id).where(
                    LayerShipment.backend_id == self.id,
                    LayerShipment.source_id == item.folder,
                    LayerShipment.first_id == UUID(item.first_id),
                    LayerShipment.last_id == UUID(item.last_id),
                    LayerShipment.sha256 == item.sha256,
                )
            )
        return found is not None

    async def _record(self, item: LandingFile) -> None:
        async with self._sessions() as session, session.begin():
            await session.execute(
                pg_insert(LayerShipment)
                .values(
                    backend_id=self.id,
                    source_id=item.folder,
                    file_name=item.name,
                    first_id=UUID(item.first_id),
                    last_id=UUID(item.last_id),
                    rows=item.rows,
                    sha256=item.sha256,
                )
                .on_conflict_do_nothing()
            )

    async def _remote_hour(self, source: str, hour: datetime) -> tuple[int, str]:
        rows = await self._client.execute(RECONCILE_HOUR, {"source_id": source, "seal_hour": hour})
        if len(rows) != 1:
            raise LakehouseCallError(RECONCILE_HOUR.name, "rows_differ")
        found = cells(rows[0], RECONCILE_HOUR.columns)
        return integer(found["row_count"], RECONCILE_HOUR.name), found["root_sha256"] or ""

    async def _expected(
        self, session: AsyncSession, source: str, hour: datetime
    ) -> tuple[int, str] | None:
        """What this backend must hold of a sealed hour: the hour's exported digest while
        the local rows still match the seal (NB-026: broker seals that never leave are not
        in the copy), else the seal itself, so a local change shows as a mismatch too."""
        seal = (
            await session.execute(
                select(BronzeSeal.row_count, BronzeSeal.root_sha256).where(
                    BronzeSeal.source_id == source, BronzeSeal.hour == hour
                )
            )
        ).first()
        if seal is None:
            return None
        if seal_check(await hour_digest(session, source, hour), seal[0], seal[1]) is not None:
            return seal[0], seal[1]
        exported: HourDigest = await exported_hour_digest(session, source, hour, datetime.now(UTC))
        return exported.row_count, exported.root_sha256

    async def reconcile(self, source: str, hour: datetime) -> Reconciliation:
        hour = hour_of(hour)
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            seal = await self._expected(session, source, hour)
        count, root = await self._remote_hour(source, hour)
        result = Reconciliation(
            backend_id=self.id,
            source_id=source,
            hour=hour,
            seal_count=seal[0] if seal is not None else None,
            seal_root=seal[1] if seal is not None else None,
            backend_count=count,
            backend_root=root,
        )
        if result.matches:
            await self._mark_reconciled(source, hour)
        return result

    async def _mark_reconciled(self, source: str, hour: datetime) -> None:
        first, last = aliased(BronzeEvent), aliased(BronzeEvent)
        end = hour + timedelta(hours=1)
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            files = select(LayerShipment.id).where(
                LayerShipment.backend_id == self.id,
                LayerShipment.source_id == source,
                LayerShipment.reconciled_at.is_(None),
                LayerShipment.first_id.in_(
                    select(first.id).where(first.received_at >= hour, first.received_at < end)
                ),
                LayerShipment.last_id.in_(
                    select(last.id).where(last.received_at >= hour, last.received_at < end)
                ),
            )
            await session.execute(
                update(LayerShipment)
                .where(LayerShipment.id.in_(files))
                .values(reconciled_at=datetime.now(UTC), reconciled_rows=LayerShipment.rows)
                .execution_options(synchronize_session=False)
            )

    def _row(self, found: dict[str, Cell], source: str) -> BronzeRow:
        name = READ_WINDOW.name
        payload = found["payload"]
        flow_id = found["flow_id"]
        received = _moment(found["received_at"], name)
        sha = found["payload_sha256"] or ""
        row_id, kind = found["id"] or "", found["event_kind"] or ""
        check = row_check(payload, len(payload.encode("utf-8")) if payload else 0, sha)
        if check is not None:
            raise BronzeIntegrityError(source, hour_of(received), check)
        entity_ids = found["entity_ids"]
        return BronzeRow(
            id=UUID(row_id),
            received_at=received,
            source_id=source,
            event_kind=kind,
            occurred_at=_moment(found["occurred_at"], name),
            payload_bytes=len(payload.encode("utf-8")) if payload is not None else 0,
            payload_sha256=sha,
            classification=Classification(found["classification"] or ""),
            outcome=BronzeOutcome(found["outcome"] or ""),
            step=BronzeStep.FLOW if flow_id else BronzeStep.BUILTIN,
            transport_id="",
            entity_ids=tuple(_strings(entity_ids)),
            payload=payload,
            testing=found["testing"] == "true",
            reason=found["reason"],
            flow_id=flow_id,
            flow_version=integer(found["flow_version"], name) if found["flow_version"] else None,
            connector_version=(
                integer(found["connector_version"], name) if found["connector_version"] else None
            ),
            request_name=found["request_name"],
        )

    async def _window_rows(self, source: str, window: Window, limit: int) -> list[BronzeRow]:
        """The rows of the first ``limit`` batches (one ``received_at`` each), first copy
        of an id only."""
        rows: list[BronzeRow] = []
        seen: set[UUID] = set()
        batches: list[datetime] = []
        after_at = window.start - timedelta(microseconds=1)
        after_id = ""
        page = self._settings.read_page_rows
        while True:
            found = await self._client.execute(
                READ_WINDOW,
                {
                    "source_id": source,
                    "window_start": window.start,
                    "window_end": window.end,
                    "include_testing": False,
                    "after_received_at": after_at,
                    "after_id": after_id,
                    "row_limit": page,
                },
            )
            for raw in found:
                row = self._row(cells(raw, READ_WINDOW.columns), source)
                if row.received_at not in batches:
                    if len(batches) == limit:
                        return rows
                    batches.append(row.received_at)
                if row.id not in seen:
                    seen.add(row.id)
                    rows.append(row)
                after_at, after_id = row.received_at, str(row.id)
            if len(found) < page:
                return rows

    async def read_batches(
        self, source: str, window: Window, limit: int
    ) -> AsyncIterator[BronzeBatch]:
        if not 1 <= limit <= MAX_READ_BATCHES:
            msg = f"limit must be between 1 and {MAX_READ_BATCHES}"
            raise ValueError(msg)
        rows = await self._window_rows(source, window, limit)
        hours = sorted({hour_of(r.received_at) for r in rows})
        if hours:
            async with self._sessions() as session, session.begin():
                await apply_system_scope(session)
                sealed_hours = await session.scalars(
                    select(BronzeSeal.hour).where(
                        BronzeSeal.source_id == source, BronzeSeal.hour.in_(hours)
                    )
                )
                seals: list[tuple[datetime, int, str]] = []
                for sealed_hour in sealed_hours.all():
                    found = await self._expected(session, source, sealed_hour.astimezone(UTC))
                    if found is not None:
                        seals.append((sealed_hour, found[0], found[1]))
            for hour, row_count, root in seals:
                sealed = hour.astimezone(UTC)
                count, remote = await self._remote_hour(source, sealed)
                if count != row_count:
                    raise BronzeIntegrityError(source, sealed, IntegrityCheck.SEAL_COUNT)
                if remote != root:
                    raise BronzeIntegrityError(source, sealed, IntegrityCheck.SEAL_ROOT)
        batch: list[BronzeRow] = []
        for row in rows:
            if batch and row.received_at != batch[0].received_at:
                yield BronzeBatch(source, batch[0].received_at, tuple(batch))
                batch = []
            batch.append(row)
        if batch:
            yield BronzeBatch(source, batch[0].received_at, tuple(batch))

    async def export_silver(self, since: datetime) -> ShipReport:
        if since.tzinfo is None or since.utcoffset() is None:
            msg = "since must be timezone aware"
            raise ValueError(msg)
        today = datetime.now(UTC).date()
        async with self._sessions() as session, session.begin():
            await apply_system_scope(session)
            signals = await signals_since(session, since, self.cap)
            entities = await entity_snapshot(session, today)
        limit = self._settings.max_file_bytes
        files: list[LandingFile] = []
        for day, records in sorted(by_day(signals).items()):
            files += silver_files(SIGNALS_TABLE, day, records, limit, "id")
        if entities:
            files += silver_files(ENTITIES_TABLE, today.isoformat(), entities, limit, "entity_id")
        for item in files:
            await self._client.put_silver(item.folder, item.day, item.name, item.data, item.sha256)
        rows = sum(f.rows for f in files)
        log.info(
            "layers silver exported",
            backend=self.id,
            files=len(files),
            signals=len(signals),
            entities=len(entities),
        )
        return ShipReport(self.id, rows=rows, files=len(files))

    async def remaining_before(self, before: datetime) -> int:
        rows = await self._client.execute(COUNT_BEFORE, {"before": before})
        return integer(rows[0][0], COUNT_BEFORE.name) if rows else 0

    async def purge(self, before: datetime) -> PurgeReport:
        """The probe: the bank's ``knots-retention`` job deletes (KNOTS holds no
        ``MODIFY``); this reads what is still there before ``before`` and logs the count."""
        remaining = await self.remaining_before(before)
        log.info(
            "layers purge probe",
            backend=self.id,
            before=before.isoformat(),
            remaining=remaining,
        )
        return PurgeReport(self.id)

    async def health(self) -> BackendHealth:
        """Every failure is a code, never a message."""
        try:
            await self.remaining_before(EPOCH)
        except Exception as error:
            return BackendHealth(
                self.id,
                healthy=False,
                checked_at=datetime.now(UTC),
                code=_health_code(error),
            )
        return BackendHealth(self.id, healthy=True, checked_at=datetime.now(UTC))


def _health_code(error: BaseException) -> str:
    code = getattr(error, "code", None)
    if isinstance(code, str):
        return code[:40]
    value = getattr(code, "value", None)
    return value[:40] if isinstance(value, str) else type(error).__name__.lower()[:40]


def _strings(cell: Cell) -> list[str]:
    if cell is None:
        return []
    loaded = json.loads(cell)
    if not isinstance(loaded, list) or not all(isinstance(v, str) for v in loaded):
        raise ValueError("entity_ids")
    return [str(v) for v in loaded]


__all__ = ["BACKEND_ID", "CAPABILITIES", "DatabricksBackend"]
