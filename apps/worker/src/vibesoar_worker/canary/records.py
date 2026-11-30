"""Silver and Gold canaries (NB-037): PROD's record notebooks on a canary's registered items.

The canary of a Silver record notebook (``<capability>/silver-<source>``) or a Gold notebook
(``<capability>/gold``) is a flow canary whose definition names the notebook
(``notebookId``, :mod:`vibesoar_worker.canary.definitions`). Its items come one of three
ways, all registered before they exist (LR-1: ``registered_signal_ids`` holds
``signal_id(source, item id)``, ``canary_entity_ids`` the declared entities):

- **events, read by the source's own caller** (``defender-endpoint``, ``entra-id``: detection's
  poll). The poll seals them (step ``intake``) and leaves them out (NB-037,
  ``detection.service``); the Silver runtime leaves them out of PROD's batch too
  (``silver_records.canaries``). This module reads them back from their seals;
- **events, read by a testing tick** of the canary's own (``tick: true``, the sources whose
  events no PROD caller reads): one ``events`` tick of the PROD intake kernel
  (``intake:<source>``) through this worker's kernel host, with a sealer that marks every
  seal ``testing`` and a port whose proposed cursor nobody commits, so the intake's cursor
  never moves. Only while this worker holds the kernel's lease and PROD runs the source's
  Silver version: with Silver off nothing is sent. A scheduled read (NB-041) that read an
  item before the tick sealed it as PROD's; where the tick's seal was a duplicate of that
  row (a Bronze writer before NB-037b), the item counts with that seal, its hash still
  checked (:func:`sealed_keys`);
- **a synthetic batch** (``synthetic``: Gold inputs no canary can publish into a product,
  firewall rules, accounts, CMDB items). The canary builds the items itself, in the canary
  namespace only, hashed as the broker seals (``payload_sha256``) and marked ``testing``;
  nothing is fetched and nothing is written to Bronze, so no consumer can read them.

:class:`RecordProducer` then runs **the source's PROD Silver version** on the items (the
Silver runtime's catalog, the flow sandbox, ``silver_records.runner.run_records``) and, for
a Gold notebook, **the PROD Gold version** in a fresh kernel (no lease) whose port serves
only this run's canary Silver records and answers every own-Gold lookup with nothing. What
they emit is validated by the dataset contracts and kept in ``canary_records`` (migration
0034), never in ``silver_records`` or ``gold_records``.

The runner's steps ``silver_recorded`` and ``gold_recorded`` pass when ``canary_records``
holds the expected datasets of this run, written by the notebook version PROD runs.
Messages carry dataset names, versions, counts and codes, never a value.
"""

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING, Final, Protocol, cast

import structlog
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.datasets import RecordLayer
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.layers import BronzeStep
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.bronze import payload_sha256
from vibesoar_layers.datasets import DatasetRefusedError, PreparedRecord, RecordWriter, resolve
from vibesoar_worker.canary.definitions import CanaryDefinition
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels.tick import JsonObject, PortRefusedError, TickPort
from vibesoar_worker.silver_records.batch import SealedKey, SilverBatch, wire_item

if TYPE_CHECKING:
    from vibesoar_worker.capability_data.catalog import GoldNotebook
    from vibesoar_worker.silver_records.catalog import RecordNotebook

log = structlog.get_logger("vibesoar.canary.records")

Sessions = async_sessionmaker[AsyncSession]
SILVER: Final = RecordLayer.SILVER.value
GOLD: Final = RecordLayer.GOLD.value
NO_PROD_VERSION: Final = "no_prod_version"
"""No PROD version of the source's record notebook (none, or its flow not enabled yet)."""
MAX_RECORDS: Final = 1000
"""What a canary's run may emit: its few items make a handful of records."""
TICK_OVERLAP: Final = timedelta(minutes=1)
"""A testing tick reads from this long before the run's start (clock skew)."""


class Outcome(StrEnum):
    DONE = "done"
    FAILED = "failed"
    """PROD's version ran and failed, or emitted nothing valid: its fault."""
    ERROR = "error"
    """The canary could not run it (no runtime, no lease, an outage): nobody's fault."""


@dataclass(frozen=True)
class Produced:
    outcome: Outcome
    code: str | None = None
    records: int = 0


def _not_kept(code: str) -> Produced:
    """An error the producer does not keep for the run: the next advance tries again
    (no PROD version yet, another version still running, a failed write, items not
    sealed yet, which ``bronze_sealed`` waits for)."""
    return Produced(Outcome.ERROR, code)


class RecordSources(Protocol):
    """PROD's notebook versions and kernels, as this worker runs them."""

    async def silver(self, source: str) -> "RecordNotebook | str | None":
        """The source's PROD Silver record notebook, a refusal code, or ``None``."""
        ...

    async def gold(self, capability: Capability) -> "GoldNotebook | None":
        """The capability's PROD Gold notebook, or ``None``."""
        ...

    async def events_tick(self, source: str, since: datetime) -> str | None:
        """A testing ``events`` tick of the source's PROD intake kernel (seals ``testing``,
        the cursor untouched); ``None`` when it ran, else why not (a code)."""
        ...


class RuntimeSources:
    """This worker's Silver runtime, Gold runtime and kernel host (``connectors.notebooks``)."""

    async def silver(self, source: str) -> "RecordNotebook | str | None":
        from vibesoar_worker.silver_records import runtime as silver

        found = silver.current()
        if found is None:
            return "silver_off"
        return await found.catalog.prod(source)

    async def gold(self, capability: Capability) -> "GoldNotebook | None":
        from vibesoar_worker.connectors import notebooks

        runtime = notebooks.current()
        gold = runtime.gold if runtime is not None else None
        if gold is None:
            return None
        return next((n for n in await gold.prod_notebooks() if n.capability is capability), None)

    async def events_tick(self, source: str, since: datetime) -> str | None:
        """A testing tick of the source's intake kernel; ``None`` when it ran, else its
        code. A testing seal needs this worker's port, so a kernel held elsewhere is
        ``kernel_elsewhere``."""
        from knots.protocol import TickOperation

        from vibesoar_connector_sdk.broker.seal import Sealer
        from vibesoar_worker.connectors import notebooks
        from vibesoar_worker.kernels.host import current as host_current
        from vibesoar_worker.kernels.tick import TickRequest, TickStatus

        runtime = notebooks.current()
        host = host_current()
        if runtime is None or host is None:
            return "no_kernel_host"
        kernel_id = f"intake:{source}"
        notebook = runtime.loaded.get(kernel_id)
        if notebook is None:
            return "not_loaded"
        if kernel_id not in host.held():
            return "kernel_elsewhere"
        broker = runtime.broker(notebook)
        if isinstance(broker, str):
            return broker
        request = TickRequest(TickOperation.EVENTS, since=since.astimezone(UTC).isoformat())
        sealer = Sealer(runtime.sink(), connector_version=notebook.version, testing=True)
        port = notebooks.SealingPort(notebook, request, broker, sealer)
        outcome = await host.tick(kernel_id, request, port=port)
        if outcome.status is not TickStatus.DONE:
            if outcome.code is not None:
                return outcome.code.value
            return outcome.error.code if outcome.error is not None else "tick_failed"
        return None


@dataclass(frozen=True)
class ItemSeal:
    """The ``intake`` seal that holds one canary item: its Bronze key, its hash and whether
    it is a ``testing`` seal (the canary's testing tick) or a PROD read's."""

    key: SealedKey
    sha256: str
    testing: bool


async def sealed_keys(
    session: AsyncSession, source: str, ids: Sequence[uuid.UUID], *, tick: bool
) -> dict[uuid.UUID, ItemSeal]:
    """The ``intake`` seal of each id (``signal_id(source, item id)``, so only this run's
    items) with its hash, which the caller still checks against what the canary published:

    - read by the source's caller (``tick`` false): the first seal of that read (not
      ``testing``);
    - read by the canary's testing tick (``tick`` true): the first ``testing`` seal, else
      the first seal of a PROD read (NB-037b). Since NB-041 a scheduled read
      (``capability_data.runtime``, open once a reading capability is ``gold`` or opted in
      by ``VIBESOAR_SILVER_SCHEDULE_SHADOW``) may read the item before the tick. Today's
      Bronze writer then still writes the tick's own ``testing`` row (it de-duplicates per
      ``testing`` flag). A writer before NB-037b, as a worker of the previous release runs
      it during a rolling update, made the tick's seal of the same item and hash a
      duplicate of the PROD row, so no ``testing`` row existed. The tick still read the
      item then: its receipt names that row, which is what PROD's Silver version reads."""
    query = select(
        db.BronzeEvent.id,
        db.BronzeEvent.received_at,
        db.BronzeEvent.payload_sha256,
        db.BronzeEvent.testing,
    ).where(
        db.BronzeEvent.source_id == source,
        db.BronzeEvent.id.in_(list(ids)),
        db.BronzeEvent.step == BronzeStep.INTAKE,
        db.BronzeEvent.reason.is_(None),
    )
    if not tick:
        query = query.where(db.BronzeEvent.testing.is_(False))
    rows = await session.execute(
        query.order_by(db.BronzeEvent.testing.desc(), db.BronzeEvent.received_at)
    )
    found: dict[uuid.UUID, ItemSeal] = {}
    for item_id, received_at, sha, testing in rows:
        found.setdefault(item_id, ItemSeal(SealedKey(received_at, item_id), sha, bool(testing)))
    return found


def expected_seals(
    definition: CanaryDefinition, run_id: uuid.UUID, at: datetime
) -> dict[uuid.UUID, str]:
    """The seal id and hash of every event the run published."""
    source = definition.source_id
    if source is None:
        return {}
    return {
        signal_id(source, event_id): payload_sha256(payload)
        for event_id, payload in zip(
            definition.event_ids(run_id), definition.render_payloads(run_id, at), strict=True
        )
    }


def synthetic_batches(
    definition: CanaryDefinition, run_id: uuid.UUID, at: datetime
) -> list[SilverBatch]:
    """The synthetic items as the Silver notebook reads them, one batch per source: each
    hashed as the broker seals it, ``testing``, never written to Bronze."""
    by_source: dict[str, list[JsonObject]] = {}
    for rendered in definition.render_synthetic(run_id, at):
        payload: JsonObject = rendered.item.model_dump(mode="json", by_alias=True)
        item_id = signal_id(rendered.source_id, rendered.item_id)
        by_source.setdefault(rendered.source_id, []).append(
            wire_item(item_id, payload_sha256(payload), rendered.request, payload, rendered.item)
        )
    return [
        SilverBatch(
            source,
            "inventory",
            at,
            tuple(items),
            tuple(SealedKey(at, uuid.UUID(str(i["id"]))) for i in items),
            testing=True,
        )
        for source, items in by_source.items()
    ]


@dataclass(frozen=True)
class StoredCanary:
    layer: str
    source_id: str | None
    dataset: str
    record: dict[str, JsonValue]
    notebook_id: str
    notebook_version: int


async def stored(session: AsyncSession, run_id: uuid.UUID) -> list[StoredCanary]:
    rows = await session.scalars(
        select(db.CanaryRecord)
        .where(db.CanaryRecord.canary_run_id == run_id)
        .order_by(db.CanaryRecord.layer, db.CanaryRecord.dataset, db.CanaryRecord.record_key)
    )
    return [
        StoredCanary(
            r.layer,
            r.source_id,
            r.dataset,
            cast(dict[str, JsonValue], r.record),
            r.notebook_id,
            r.notebook_version,
        )
        for r in rows
    ]


async def write(
    sessions: Sessions,
    run_id: uuid.UUID,
    records: Sequence[PreparedRecord],
    *,
    source: str | None,
    capability: Capability | None,
    notebook_id: str,
    version: int,
    observed_at: datetime,
) -> int:
    """Insert ``records`` as this run's canary records (once per layer, dataset and key)."""
    if not records:
        return 0
    rows = [
        {
            "canary_run_id": run_id,
            "layer": r.target.layer.value,
            "source_id": source if r.target.layer is RecordLayer.SILVER else None,
            "capability": capability if r.target.layer is RecordLayer.GOLD else None,
            "dataset": r.target.name,
            "record_key": r.key,
            "record": r.valid.document,
            "record_sha256": r.valid.sha256,
            "classification": r.valid.classification,
            "notebook_id": notebook_id,
            "notebook_version": version,
            "observed_at": r.observed_at or observed_at,
        }
        for r in records
    ]
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        await session.execute(
            insert(db.CanaryRecord)
            .values(rows)
            .on_conflict_do_nothing(
                index_elements=["canary_run_id", "layer", "dataset", "record_key"]
            )
        )
    return len(rows)


@dataclass
class CanaryGoldPort(TickPort):
    """One canary tick of a Gold notebook: its declared inputs read **only this run's
    canary records**, its own Gold is empty, its emits are validated and kept in memory."""

    notebook: "GoldNotebook"
    inputs: Sequence[StoredCanary]
    prepared: list[PreparedRecord] = field(default_factory=list)
    refused: int = 0

    def __post_init__(self) -> None:
        meta = self.notebook.meta
        self.writer = RecordWriter.for_notebook(
            self.notebook.spec.notebook_id, self.notebook.version, meta
        )

    async def read(self, dataset: str, source: str | None) -> list[JsonObject]:
        from vibesoar_worker.capability_data.port import declared_input

        if declared_input(self.notebook.meta, dataset, source) is None:
            raise PortRefusedError("input_undeclared")
        try:
            target = resolve(dataset)
        except DatasetRefusedError as error:
            raise PortRefusedError(error.code.value) from None
        layer = target.layer.value
        return [
            dict(r.record)
            for r in self.inputs
            if r.layer == layer
            and r.dataset == target.name
            and (layer == GOLD or source is None or r.source_id == source)
        ]

    async def gold_records(self, dataset: str, keys: list[JsonObject]) -> list[JsonObject | None]:
        if dataset not in self.notebook.meta.outputs:
            raise PortRefusedError("output_undeclared")
        return [None for _ in keys]

    async def emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        del item
        if len(self.prepared) >= MAX_RECORDS:
            return False
        try:
            self.prepared.append(self.writer.prepare(dataset, record))
        except DatasetRefusedError:
            self.refused += 1
            return False
        return True

    def summary(self) -> JsonObject:
        return {"accepted": len(self.prepared), "refused": self.refused}


@dataclass
class RecordProducer:
    """Runs PROD's versions for a record canary, once per run and layer in this process."""

    sessions: Sessions
    sources: RecordSources = field(default_factory=RuntimeSources)
    _ticked: dict[uuid.UUID, str | None] = field(default_factory=dict)
    _produced: dict[tuple[uuid.UUID, str], Produced] = field(default_factory=dict)
    _waiting: dict[tuple[uuid.UUID, str], str] = field(default_factory=dict)

    def has_ticked(self, run_id: uuid.UUID) -> bool:
        return run_id in self._ticked

    def tick_code(self, run_id: uuid.UUID) -> str | None:
        """The testing tick's code (``None``: it ran)."""
        return self._ticked.get(run_id)

    def produced(self, run_id: uuid.UUID, layer: str) -> Produced | None:
        return self._produced.get((run_id, layer))

    def waiting(self, run_id: uuid.UUID, layer: str) -> str | None:
        """Why the layer's run waits (``no_prod_version``), or ``None``."""
        return self._waiting.get((run_id, layer))

    def forget(self, run_id: uuid.UUID) -> None:
        self._ticked.pop(run_id, None)
        for layer in (SILVER, GOLD):
            self._produced.pop((run_id, layer), None)
            self._waiting.pop((run_id, layer), None)

    async def tick(
        self, definition: CanaryDefinition, run_id: uuid.UUID, started: datetime
    ) -> str | None:
        """The run's testing tick (once): ``None`` when it ran, else its code. The host
        never raises for a kernel, so an exception is a bug: its type is the code."""
        if run_id in self._ticked:
            return self._ticked[run_id]
        source = definition.source_id
        if source is None:
            self._ticked[run_id] = "no_source"
            return "no_source"
        try:
            code = await self.sources.events_tick(source, started - TICK_OVERLAP)
        except Exception as error:
            code = type(error).__name__
        self._ticked[run_id] = code
        return code

    async def silver(
        self,
        definition: CanaryDefinition,
        run_id: uuid.UUID,
        started: datetime,
        version: int | None,
        *,
        wait_for_version: bool = False,
    ) -> Produced:
        """Run each item source's PROD Silver version on the run's items (once).
        ``wait_for_version``: a promotion or rollback canary within its bound, which may
        start before the switched version is visible (the flow's enable, the catalog's
        cache): no PROD version is then not kept, and the next advance looks again."""
        known = self._produced.get((run_id, SILVER))
        if known is not None:
            return known
        batches = await self._batches(definition, run_id, started)
        if isinstance(batches, Produced):
            return batches
        total = 0
        for batch in batches:
            found = await self.sources.silver(batch.source)
            if found is None and wait_for_version:
                self._waiting[(run_id, SILVER)] = NO_PROD_VERSION
                return _not_kept(NO_PROD_VERSION)
            if found is None or isinstance(found, str):
                return self._keep(run_id, SILVER, Produced(Outcome.ERROR, found or NO_PROD_VERSION))
            subject = not definition.is_gold
            if subject and version is not None and found.version != version:
                return _not_kept("other_version_running")
            produced = await self._run_silver(found, batch)
            if isinstance(produced, Produced):
                return self._keep(run_id, SILVER, produced)
            try:
                total += await write(
                    self.sessions,
                    run_id,
                    produced,
                    source=batch.source,
                    capability=None,
                    notebook_id=found.notebook_id,
                    version=found.version,
                    observed_at=batch.observed_at,
                )
            except SQLAlchemyError as error:
                return _not_kept(type(error).__name__)
        return self._keep(run_id, SILVER, Produced(Outcome.DONE, records=total))

    async def gold(
        self, definition: CanaryDefinition, run_id: uuid.UUID, version: int | None
    ) -> Produced:
        """Run the PROD Gold version on this run's canary Silver records (once)."""
        known = self._produced.get((run_id, GOLD))
        if known is not None:
            return known
        capability = Capability((definition.notebook_id or "").partition("/")[0])
        notebook = await self.sources.gold(capability)
        if notebook is None:
            return self._keep(run_id, GOLD, Produced(Outcome.ERROR, "gold_off"))
        if version is not None and notebook.version != version:
            return _not_kept("other_version_running")
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            inputs = await stored(session, run_id)
        port = CanaryGoldPort(notebook, [r for r in inputs if r.layer == SILVER])
        code = await gold_tick(notebook, port)
        if code is not None:
            return self._keep(run_id, GOLD, Produced(Outcome.FAILED, code))
        try:
            count = await write(
                self.sessions,
                run_id,
                port.prepared,
                source=None,
                capability=capability,
                notebook_id=notebook.spec.notebook_id,
                version=notebook.version,
                observed_at=datetime.now(UTC),
            )
        except SQLAlchemyError as error:
            return Produced(Outcome.ERROR, type(error).__name__)
        return self._keep(run_id, GOLD, Produced(Outcome.DONE, records=count))

    def _keep(self, run_id: uuid.UUID, layer: str, produced: Produced) -> Produced:
        self._waiting.pop((run_id, layer), None)
        self._produced[(run_id, layer)] = produced
        return produced

    async def _batches(
        self, definition: CanaryDefinition, run_id: uuid.UUID, started: datetime
    ) -> list[SilverBatch] | Produced:
        if definition.synthetic:
            return synthetic_batches(definition, run_id, started)
        from vibesoar_worker.silver_records.readback import load_batch

        source = definition.source_id or ""
        expected = expected_seals(definition, run_id, started)
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            seals = await sealed_keys(session, source, list(expected), tick=definition.tick)
        if len(seals) < len(expected):
            return _not_kept("not_sealed")
        keys = [seals[i].key for i in expected]
        batch = await load_batch(self.sessions, source, "events", started, keys)
        if batch.unrecoverable or not batch.items:
            return self._keep(run_id, SILVER, Produced(Outcome.ERROR, "seal_without_payload"))
        return [batch]

    @staticmethod
    async def _run_silver(
        notebook: "RecordNotebook", batch: SilverBatch
    ) -> list[PreparedRecord] | Produced:
        """Run the Silver version on the instance in force, as the PROD run does (AN-038).
        The sandbox never raises for a notebook, so an exception is a bug: an error."""
        from vibesoar_worker.flows.sandbox import SandboxSettings
        from vibesoar_worker.silver_records.runner import run_records

        try:
            run = await run_records(
                notebook,
                batch,
                sandbox=SandboxSettings(),
                max_records=MAX_RECORDS,
                configured=True,
            )
        except Exception as error:
            return Produced(Outcome.ERROR, type(error).__name__)
        if not run.executed:
            return Produced(Outcome.ERROR, (run.summary or "not_run")[:60])
        if not run.succeeded:
            return Produced(Outcome.FAILED, f"run_{run.status.value}")
        return list(run.prepared)


async def gold_tick(notebook: "GoldNotebook", port: CanaryGoldPort) -> str | None:
    """One tick of ``notebook`` in a fresh kernel (no lease, no host); ``None`` when done.
    A broken protocol fails the canary's tick and nothing else."""
    from knots.protocol import TickOperation

    from vibesoar_worker.capability_data.settings import GoldSettings
    from vibesoar_worker.kernels.process import KernelProcess, KernelStartError
    from vibesoar_worker.kernels.settings import KernelSettings
    from vibesoar_worker.kernels.tick import TickRequest

    process = KernelProcess(notebook.spec, KernelSettings())
    try:
        await process.start()
        done = await process.tick(
            TickRequest(TickOperation.SCHEDULE), port, GoldSettings().tick_timeout_seconds
        )
    except (KernelStartError, TimeoutError, OSError) as error:
        return f"kernel_{type(error).__name__}"[:60]
    except Exception as error:
        return f"kernel_{type(error).__name__}"[:60]
    finally:
        await process.close()
    if done.error is not None:
        return f"notebook_{done.error.code}"[:60]
    return None


def missing(
    expected: Sequence[tuple[str, str, str | None, int]],
    found: Sequence[StoredCanary],
    versions: Mapping[str, int],
) -> list[str]:
    """``<dataset>`` of every expected ``(layer, dataset name, source, at least)`` that the
    run's records lack, counting only records of the version PROD runs (``versions``: the
    notebook id to that version)."""
    gaps: list[str] = []
    for layer, name, source, least in expected:
        count = sum(
            1
            for r in found
            if r.layer == layer
            and r.dataset == name
            and (source is None or r.source_id == source)
            and versions.get(r.notebook_id) == r.notebook_version
        )
        if count < least:
            gaps.append(f"{layer}.{name}")
    return gaps


__all__ = [
    "CanaryGoldPort",
    "ItemSeal",
    "Outcome",
    "Produced",
    "RecordProducer",
    "RecordSources",
    "RuntimeSources",
    "StoredCanary",
    "expected_seals",
    "gold_tick",
    "missing",
    "sealed_keys",
    "stored",
    "synthetic_batches",
    "write",
]
