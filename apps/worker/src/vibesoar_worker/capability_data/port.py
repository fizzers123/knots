"""The port of one Gold tick (ND11, ND11a, NB-034, NB-035): what a Gold notebook may read
and emit.

**Reads** go through :class:`~vibesoar_layers.datasets.DatasetReader` in system scope (the
kernel host's scope, NB-013): only the declared inputs the capability may read (its home
sources, its contract's Silver inputs, NB2), every record re-hashed and validated. A
Silver input declared without a source reads every source the capability may read it
from. All reads of a tick share one transaction per read call. Each input declares how it
is read (``DatasetInput.read``, ND11a):

- ``all``: every record, up to ``VIBESOAR_GOLD_MAX_INPUT_RECORDS``;
- ``window``: every record observed within the input's window before the tick (a full
  recompute over that window);
- ``changes``: only the Silver records numbered above the input's watermark, in commit order
  (``change_seq``, migration 0030), at most ``VIBESOAR_GOLD_CHUNK_RECORDS`` per source and
  tick. Without a watermark (a new version, a restart, a lease that came here) the input
  bootstraps: the records at or below the dataset's watermark of that moment, in key order,
  one chunk per tick, then the changes above it. The port only proposes the next
  watermarks (:attr:`GoldPort.proposed`); the runtime keeps them once the tick's records
  are committed, so a failed tick reads the same records again.

A read beyond the bounds, an integrity failure or a database error refuses the read and the
tick writes nothing. A candidate's run starts without watermarks, so its ``changes`` inputs
bootstrap chunk after chunk (``equivalence.candidate_gold``).

**Emits** are validated strictly against the capability's contract
(:meth:`RecordWriter.prepare`): accepted records are kept for the commit after the tick, a
record that fails its contract is answered ``accepted: false``, **counted**
(``knots_gold_records_refused_total``) and never stored. ``gold_records`` reads the
capability's own stored Gold records of a declared output by key (``knots.gold_records``).

Errors and the summary carry dataset names, codes and counts, never a value.
"""

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.datasets import RecordLayer
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import DatasetInput, InputRead, NotebookMeta
from vibesoar_layers.datasets import (
    ChangeCursor,
    DatasetReader,
    DatasetRefusedError,
    PageCursor,
    PreparedRecord,
    RecordWriter,
    resolve,
    source_datasets,
)
from vibesoar_layers.datasets.reader import MAX_PAGE
from vibesoar_worker.capability_data import metrics
from vibesoar_worker.capability_data.settings import Sessions
from vibesoar_worker.kernels.tick import JsonObject, PortRefusedError, TickPort

INPUT_TOO_LARGE: Final = "input_too_large"
READ_FAILED: Final = "read_failed"
KEY_INVALID: Final = "key_invalid"

type InputKey = tuple[str, str]
"""``(dataset reference, source)`` of one Silver input that reads changes."""


@dataclass(frozen=True)
class Mark:
    """Where a ``changes`` input stands: its watermark once bootstrapped, or the bootstrap's
    watermark (``below``) and how far its key-ordered read came (``after``)."""

    seq: int | None = None
    below: int | None = None
    after: str | None = None

    @property
    def bootstrapped(self) -> bool:
        return self.seq is not None


def readable_sources(capability: Capability, dataset: str) -> tuple[str, ...]:
    """The sources a capability may read the Silver dataset ``dataset`` (a name) from: its
    home sources that emit it, then the contract's Silver inputs of that name (NB2)."""
    contract = CAPABILITY_CONTRACTS.get(capability)
    if contract is None:
        return ()
    homes = [s for s in contract.home_sources if dataset in source_datasets(s)]
    inputs = [i.source for i in contract.silver_inputs if i.dataset == dataset]
    return tuple(dict.fromkeys([*homes, *inputs]))


def declared_input(meta: NotebookMeta, dataset: str, source: str | None) -> DatasetInput | None:
    """The declaration a read of ``dataset`` (narrowed to ``source``) falls under: the one
    naming that source, else the one without a source."""
    exact = [i for i in meta.inputs if i.dataset == dataset and i.source == source]
    if exact:
        return exact[0]
    return next((i for i in meta.inputs if i.dataset == dataset and i.source is None), None)


def change_inputs(meta: NotebookMeta) -> list[DatasetInput]:
    return [i for i in meta.inputs if i.read is InputRead.CHANGES]


@dataclass
class GoldPort(TickPort):
    """One Gold tick's reads and emits. ``store=False`` validates and counts but keeps
    nothing for a commit (a tick another process sent through ``kernel_calls``)."""

    capability: Capability
    notebook_id: str
    version: int
    meta: NotebookMeta
    sessions: Sessions
    max_input_records: int
    store: bool = True
    marks: Mapping[InputKey, Mark] = field(default_factory=dict)
    """The ``changes`` inputs' watermarks (the runtime's), read only here."""
    chunk_records: int = 5000
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    prepared: list[PreparedRecord] = field(default_factory=list)
    refused: Counter[tuple[str, str]] = field(default_factory=Counter)
    failed: str | None = None
    """The first reason this tick may not be committed (a refused read)."""
    newest: datetime | None = None
    """The newest ``observedAt`` of the records read."""
    reads: int = 0
    records_read: int = 0
    proposed: dict[InputKey, Mark] = field(default_factory=dict)
    """The watermarks once this tick is committed."""
    more: bool = False
    """A ``changes`` input has more to read (a bootstrap chunk, or a full chunk of changes)."""
    bootstrap: bool = False
    """This tick read a bootstrap chunk."""

    def __post_init__(self) -> None:
        self.reader = DatasetReader(self.capability, self.meta.inputs)
        self.writer = RecordWriter.for_notebook(self.notebook_id, self.version, self.meta)
        self.outputs = DatasetReader(
            self.capability, [DatasetInput(dataset=o) for o in self.meta.outputs]
        )

    async def read(self, dataset: str, source: str | None) -> list[JsonObject]:
        """The records of a declared input. A ``changes`` input takes its ceiling once, before
        any read of this transaction; a database outage refuses the read, so the tick writes
        nothing."""
        try:
            target = resolve(dataset)
        except DatasetRefusedError as error:
            raise PortRefusedError(error.code.value) from None
        declared = declared_input(self.meta, dataset, source)
        if declared is None:
            raise PortRefusedError("input_undeclared")
        if target.layer is RecordLayer.SILVER and source is None:
            sources: Sequence[str | None] = [
                s for s in readable_sources(self.capability, target.name) if self._may(dataset, s)
            ]
        else:
            sources = [source]
        found: list[JsonObject] = []
        try:
            async with self.sessions() as session, session.begin():
                ceiling: int | None = None
                for each in sources:
                    if declared.read is InputRead.CHANGES and each is not None:
                        if ceiling is None:
                            ceiling = await self.reader.watermark(
                                session, dataset, source=each, above=self._lowest(dataset)
                            )
                        await self._changes(session, dataset, each, found, ceiling)
                    else:
                        since = (
                            self.now() - declared.window
                            if declared.read is InputRead.WINDOW and declared.window is not None
                            else None
                        )
                        await self._all(session, dataset, each, since, found)
        except DatasetRefusedError as error:
            self._fail(error.code.value)
            raise PortRefusedError(error.code.value) from None
        except PortRefusedError:
            raise
        except Exception as error:
            self._fail(READ_FAILED)
            raise PortRefusedError("unavailable") from error
        self.reads += 1
        self.records_read += len(found)
        return found

    def _lowest(self, dataset: str) -> int:
        """The lowest watermark this input's sources hold (0 when one has none yet)."""
        held = [m.seq for (d, _), m in self.marks.items() if d == dataset]
        sources = {s for (d, s) in self.marks if d == dataset}
        if not held or any(h is None for h in held) or not sources:
            return 0
        return min(h for h in held if h is not None)

    def _may(self, dataset: str, source: str) -> bool:
        try:
            self.reader.check(dataset, source)
        except DatasetRefusedError:
            return False
        return True

    def _add(
        self, stored_record: JsonObject, observed_at: datetime, found: list[JsonObject]
    ) -> None:
        if len(found) >= self.max_input_records:
            self._fail(INPUT_TOO_LARGE)
            raise PortRefusedError(INPUT_TOO_LARGE)
        found.append(stored_record)
        if self.newest is None or observed_at > self.newest:
            self.newest = observed_at

    async def _all(
        self,
        session: AsyncSession,
        dataset: str,
        source: str | None,
        since: datetime | None,
        found: list[JsonObject],
    ) -> None:
        after: PageCursor | None = None
        while True:
            page = await self.reader.read(
                session, dataset, source=source, since=since, after=after, limit=MAX_PAGE
            )
            for stored in page.records:
                self._add(
                    stored.record.model_dump(mode="json", by_alias=True), stored.observed_at, found
                )
            if page.next is None:
                return
            after = page.next

    async def _changes(
        self,
        session: AsyncSession,
        dataset: str,
        source: str,
        found: list[JsonObject],
        ceiling: int,
    ) -> None:
        """``ceiling`` is the dataset's watermark taken before this read: every number up to
        it is visible to the read (the lock rule of migration 0030), so a source whose
        changes are all read moves its watermark there, also when it changed nothing. A
        quiet source never scans the other sources' changes again. A finished bootstrap
        moves the watermark to the one it read below: what came later is a change."""
        key: InputKey = (dataset, source)
        mark = self.proposed.get(key) or self.marks.get(key) or Mark()
        limit = min(self.chunk_records, MAX_PAGE)
        if mark.seq is None:
            self.bootstrap = True
            below = mark.below
            if below is None:
                below = await self.reader.watermark(session, dataset, source=source)
            page = await self.reader.settled(
                session,
                dataset,
                source=source,
                below=below,
                after=None if mark.after is None else ChangeCursor(seq=0, key=mark.after),
                limit=limit,
            )
            for change in page.changes:
                stored = change.stored
                self._add(
                    stored.record.model_dump(mode="json", by_alias=True), stored.observed_at, found
                )
            if page.next is None:
                self.proposed[key] = Mark(seq=below)
            else:
                self.proposed[key] = Mark(below=below, after=page.next.key)
                self.more = True
            return
        since = mark.seq
        taken = 0
        while taken < self.chunk_records:
            page = await self.reader.changes(
                session,
                dataset,
                source=source,
                since=since,
                limit=min(limit, self.chunk_records - taken),
            )
            for change in page.changes:
                stored = change.stored
                self._add(
                    stored.record.model_dump(mode="json", by_alias=True), stored.observed_at, found
                )
                since = max(since, change.seq)
            taken += len(page.changes)
            if page.next is None:
                since = max(since, ceiling)
                break
        else:
            self.more = True
        self.proposed[key] = replace(mark, seq=since)

    def _fail(self, code: str) -> None:
        if self.failed is None:
            self.failed = code

    async def gold_records(self, dataset: str, keys: list[JsonObject]) -> list[JsonObject | None]:
        """The capability's stored Gold records of the output ``dataset`` by key."""
        if dataset not in self.meta.outputs:
            raise PortRefusedError("output_undeclared")
        try:
            async with self.sessions() as session, session.begin():
                found = await self.outputs.get_gold(session, dataset, keys)
        except ValueError:
            raise PortRefusedError(KEY_INVALID) from None
        except DatasetRefusedError as error:
            raise PortRefusedError(error.code.value) from None
        return [
            None if f is None else f.record.model_dump(mode="json", by_alias=True) for f in found
        ]

    async def emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        """``item`` is dropped: the lineage of a Gold record is its inputs, never stored as
        a value."""
        del item
        try:
            prepared = self.writer.prepare(dataset, record)
        except DatasetRefusedError as error:
            self.refused[(dataset, error.code.value)] += 1
            metrics.REFUSED.labels(self.capability.value, _name(dataset), error.code.value).inc()
            return False
        if self.store:
            self.prepared.append(prepared)
        return True

    def summary(self) -> JsonObject:
        return {
            "reads": self.reads,
            "recordsRead": self.records_read,
            "accepted": len(self.prepared),
            "refused": sum(self.refused.values()),
            "failed": self.failed,
            "bootstrap": self.bootstrap,
        }


def _name(dataset: str) -> str:
    """The dataset name for a metric label: the last part of a known reference."""
    try:
        return resolve(dataset).name
    except DatasetRefusedError:
        return "unknown"


__all__ = [
    "INPUT_TOO_LARGE",
    "KEY_INVALID",
    "READ_FAILED",
    "GoldPort",
    "InputKey",
    "Mark",
    "change_inputs",
    "declared_input",
    "readable_sources",
]
