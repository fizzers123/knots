"""An external backend as an in-memory test double, with switchable faults.

:class:`FakeBackend` behaves like a correct storage backend (cap ``confidential``, files
idempotent by source, first id, last id and hash, a recording transport in front of one
instance host). :class:`MemoryHarness` is its local store. Each :class:`Faults` flag breaks
exactly one guarantee, so the suite must fail exactly the case that proves it.
"""

import hashlib
import secrets
from collections import Counter
from collections.abc import AsyncIterator, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from uuid import UUID

import structlog
from pydantic import JsonValue

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep, ConformanceCase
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
from vibesoar_layers.bronze import BronzeItem, canonical, hour_of, root_hash, sha256_hex
from vibesoar_layers.conformance.harness import HeldCopy, Outbound
from vibesoar_layers.export import export_row
from vibesoar_policy.classification import rank

log = structlog.get_logger("vibesoar.layers.fake")

HOST = "lakehouse.corp.example"
CAP = Classification.CONFIDENTIAL


@dataclass(frozen=True)
class Faults:
    duplicates_on_reship: bool = False
    alters_hash: bool = False
    ships_above_cap: bool = False
    extra_field: bool = False
    keeps_purged: bool = False
    reships_evidence: bool = False
    blocks_intake: bool = False
    drops_testing: bool = False
    logs_values: bool = False
    wrong_host: bool = False


FAULT_CASES: dict[str, ConformanceCase] = {
    "duplicates_on_reship": ConformanceCase.SHIP_IDEMPOTENT,
    "alters_hash": ConformanceCase.READ_BACK_HASH,
    "ships_above_cap": ConformanceCase.CLASSIFICATION_CAP,
    "extra_field": ConformanceCase.FIELD_ALLOWLIST,
    "keeps_purged": ConformanceCase.PURGE_EFFECTIVE,
    "reships_evidence": ConformanceCase.LINKED_NOT_SHIPPED_TWICE,
    "blocks_intake": ConformanceCase.OUTAGE_BOUNDED,
    "drops_testing": ConformanceCase.TESTING_MARKED,
    "logs_values": ConformanceCase.NO_VALUES_IN_LOGS,
    "wrong_host": ConformanceCase.EGRESS_ONLY_INSTANCE,
}
"""Each fault and the one case that must catch it."""


@dataclass
class World:
    """The fake's remote side and the local store, shared by backend and harness."""

    faults: Faults
    files: dict[tuple[str, ...], list[dict[str, JsonValue]]] = field(default_factory=dict)
    outbound: list[Outbound] = field(default_factory=list)
    down: bool = False
    local: dict[UUID, BronzeRow] = field(default_factory=dict)
    evidence: dict[UUID, BronzeRow] = field(default_factory=dict)
    shipped: set[UUID] = field(default_factory=set)
    linked: set[UUID] = field(default_factory=set)
    gaps: Counter[str] = field(default_factory=Counter)
    seals: dict[tuple[str, datetime], tuple[int, str]] = field(default_factory=dict)


def _export(row: BronzeRow, faults: Faults) -> dict[str, JsonValue]:
    above = rank(row.classification) > rank(CAP)
    data = export_row(replace(row, classification=CAP) if above else row, cap=CAP).model_dump(
        mode="json"
    )
    if above:
        data["classification"] = row.classification.value
    if faults.extra_field:
        data["transport_id"] = row.transport_id
    if faults.drops_testing:
        data["testing"] = False
    if faults.alters_hash:
        data["payload_sha256"] = sha256_hex(b"altered")
    return data


def _moment(value: JsonValue) -> datetime:
    return datetime.fromisoformat(str(value)).astimezone(UTC)


class FakeBackend:
    def __init__(self, world: World) -> None:
        self._world = world

    @property
    def id(self) -> str:
        return "fakelake"

    @property
    def version(self) -> str:
        return "1.0.0"

    def capabilities(self) -> frozenset[BackendCapability]:
        return frozenset({BackendCapability.BRONZE_COPY, BackendCapability.BRONZE_READ})

    async def ship(self, rows: Sequence[BronzeRow]) -> ShipReport:
        world = self._world
        if world.down:
            raise ConnectionError("backend down")
        refused = [r for r in rows if rank(r.classification) > rank(CAP)]
        sent = list(rows) if world.faults.ships_above_cap else [r for r in rows if r not in refused]
        if not sent:
            return ShipReport(self.id, refused=len(refused))
        lines = [_export(r, world.faults) for r in sent]
        digest = hashlib.sha256(
            "".join(f"{r.id}:{r.payload_sha256}\n" for r in sent).encode()
        ).hexdigest()
        key: tuple[str, ...] = (sent[0].source_id, str(sent[0].id), str(sent[-1].id), digest)
        if world.faults.duplicates_on_reship:
            key = (*key, secrets.token_hex(4))
        world.files[key] = lines
        world.outbound.append(
            Outbound(
                host="elsewhere.example" if world.faults.wrong_host else HOST,
                ids=tuple(str(r.id) for r in sent),
                fields=frozenset(k for line in lines for k in line),
            )
        )
        if world.faults.logs_values:
            log.info("shipped", sample=sent[0].payload)
        log.info(
            "shipped",
            rows=len(sent),
            refused=len(refused) if not world.faults.ships_above_cap else 0,
        )
        refused_count = 0 if world.faults.ships_above_cap else len(refused)
        return ShipReport(self.id, rows=len(sent), files=1, refused=refused_count)

    def _rows(self) -> dict[str, dict[str, JsonValue]]:
        found: dict[str, dict[str, JsonValue]] = {}
        for lines in self._world.files.values():
            for line in lines:
                found.setdefault(str(line["id"]), line)
        return found

    async def reconcile(self, source: str, hour: datetime) -> Reconciliation:
        pairs = [
            (str(line["id"]), str(line["payload_sha256"]))
            for line in self._rows().values()
            if line["source_id"] == source
            and hour <= _moment(line["received_at"]) < hour + timedelta(hours=1)
            and not line["testing"]
        ]
        seal = self._world.seals.get((source, hour))
        return Reconciliation(
            backend_id=self.id,
            source_id=source,
            hour=hour,
            seal_count=seal[0] if seal else None,
            seal_root=seal[1] if seal else None,
            backend_count=len(pairs),
            backend_root=root_hash(pairs),
        )

    async def read_batches(
        self, source: str, window: Window, limit: int
    ) -> AsyncIterator[BronzeBatch]:
        rows: list[BronzeRow] = []
        for line in self._rows().values():
            received = _moment(line["received_at"])
            if line["source_id"] != source or not window.start <= received < window.end:
                continue
            payload = line["payload"]
            rows.append(
                BronzeRow(
                    id=UUID(str(line["id"])),
                    received_at=received,
                    source_id=source,
                    event_kind=str(line["event_kind"]),
                    occurred_at=_moment(line["occurred_at"]),
                    payload_bytes=len(str(payload).encode()) if payload is not None else 0,
                    payload_sha256=str(line["payload_sha256"]),
                    classification=Classification(str(line["classification"])),
                    outcome=BronzeOutcome(str(line["outcome"])),
                    step=BronzeStep.BUILTIN,
                    transport_id="",
                    payload=str(payload) if payload is not None else None,
                    testing=bool(line["testing"]),
                )
            )
        rows.sort(key=lambda r: (r.received_at, str(r.id)))
        times = sorted({r.received_at for r in rows})[:limit]
        for moment in times:
            yield BronzeBatch(source, moment, tuple(r for r in rows if r.received_at == moment))

    async def export_silver(self, since: datetime) -> ShipReport:
        del since
        return ShipReport(self.id)

    async def purge(self, before: datetime) -> PurgeReport:
        if not self._world.faults.keeps_purged:
            for key in list(self._world.files):
                kept = [
                    line
                    for line in self._world.files[key]
                    if _moment(line["received_at"]) >= before
                ]
                if kept:
                    self._world.files[key] = kept
                else:
                    del self._world.files[key]
        return PurgeReport(self.id)

    async def health(self) -> BackendHealth:
        return BackendHealth(self.id, healthy=not self._world.down, checked_at=datetime.now(UTC))


def _row(item: BronzeItem) -> BronzeRow:
    data = canonical(item.payload)
    return BronzeRow(
        id=item.id,
        received_at=item.received_at.astimezone(UTC),
        source_id=item.source_id,
        event_kind=item.event_kind,
        occurred_at=item.occurred_at.astimezone(UTC),
        payload_bytes=len(data),
        payload_sha256=sha256_hex(data),
        classification=CAP,
        outcome=item.outcome,
        step=item.step,
        transport_id=item.transport_id,
        entity_ids=tuple(item.entity_ids),
        payload=data.decode(),
        testing=item.testing,
        connector_version=item.connector_version,
        request_name=item.request_name,
    )


class MemoryHarness:
    def __init__(self, faults: Faults | None = None) -> None:
        self.world = World(faults or Faults())
        self._backend = FakeBackend(self.world)

    @property
    def backend(self) -> LayerBackend:
        return self._backend

    @property
    def external(self) -> bool:
        return True

    @property
    def cap(self) -> Classification:
        return CAP

    @property
    def instance_host(self) -> str | None:
        return HOST

    @property
    def retention_days(self) -> int:
        return 14

    def source(self, case: str) -> str:
        return f"fake-{case.replace('_', '-')}"

    async def record(self, items: Sequence[BronzeItem]) -> list[BronzeRow]:
        """A fault that blocks the intake puts the broken adapter in the hot path."""
        rows = [_row(i) for i in items]
        if self.world.faults.blocks_intake:
            await self._backend.ship(rows)
        for row in rows:
            self.world.local[row.id] = row
        return rows

    async def seal(self, source: str, hour: datetime) -> None:
        pairs = [
            (r.id, r.payload_sha256)
            for r in self.world.local.values()
            if r.source_id == source and hour_of(r.received_at) == hour and not r.testing
        ]
        self.world.seals[(source, hour)] = (len(pairs), root_hash(pairs))

    async def hold(self, rows: Sequence[BronzeRow]) -> None:
        self.world.linked.update(r.id for r in rows)

    async def purge_local(self, before: datetime) -> None:
        for row_id, row in list(self.world.local.items()):
            day_end = row.received_at.replace(hour=0, minute=0, second=0, microsecond=0)
            if day_end + timedelta(days=1) > before:
                continue
            if row_id in self.world.linked:
                self.world.evidence[row_id] = row
            elif row_id not in self.world.shipped:
                self.world.gaps[row.source_id] += 1
            del self.world.local[row_id]

    async def spool(self, source: str) -> list[BronzeRow]:
        rows = [
            r
            for r in self.world.local.values()
            if r.source_id == source and r.id not in self.world.shipped
        ]
        if self.world.faults.reships_evidence:
            rows += [r for r in self.world.evidence.values() if r.source_id == source]
        return rows

    async def mark_shipped(self, rows: Sequence[BronzeRow]) -> None:
        self.world.shipped.update(r.id for r in rows)

    async def gaps(self, source: str) -> int:
        return self.world.gaps[source]

    async def held(self, ids: Sequence[UUID]) -> dict[UUID, HeldCopy]:
        wanted = {str(i) for i in ids}
        held: dict[UUID, HeldCopy] = {}
        for lines in self.world.files.values():
            for line in lines:
                if str(line["id"]) not in wanted:
                    continue
                key = UUID(str(line["id"]))
                seen = held.get(key)
                held[key] = HeldCopy(
                    payload_sha256=str(line["payload_sha256"]),
                    testing=bool(line["testing"]),
                    copies=1 if seen is None else seen.copies + 1,
                )
        return held

    def outbound(self) -> Sequence[Outbound]:
        return list(self.world.outbound)

    def outage(self) -> AbstractAsyncContextManager[None]:
        @asynccontextmanager
        async def down() -> AsyncIterator[None]:
            self.world.down = True
            try:
                yield
            finally:
                self.world.down = False

        return down()


class FakeAdapter:
    """:class:`vibesoar_layers.conformance.adapters.BackendAdapter` of the double."""

    def __init__(self, faults: Faults | None = None) -> None:
        self.harness_ = MemoryHarness(faults)

    @property
    def id(self) -> str:
        return "fakelake"

    @property
    def version(self) -> str:
        return "1.0.0"

    @property
    def classification_cap(self) -> Classification:
        return CAP

    def configuration(self) -> dict[str, JsonValue]:
        return {"instanceId": "lakehouse-test", "host": HOST, "cap": CAP.value}

    def backend(self, sessions: object) -> LayerBackend:
        del sessions
        return self.harness_.backend

    def harness(self, sessions: object) -> MemoryHarness:
        del sessions
        return self.harness_

    def purge_statements(self) -> Sequence[str]:
        return ("DELETE FROM knots.bronze.events", "VACUUM knots.bronze.events RETAIN 0 HOURS")

    async def remaining(self, backend: LayerBackend) -> int:
        del backend
        return sum(len(lines) for lines in self.harness_.world.files.values())
