"""The typed readers of ``silver_records`` and ``gold_records`` (ND10, ND11, NB-013).

A :class:`DatasetReader` belongs to one capability and its declared inputs
(``metadata.knots.inputs`` of a notebook, or what a Gold consumer declares). It reads:

- **only declared inputs:** a read of a dataset the caller did not declare, or of a
  Silver dataset outside what its capability may read (its home sources' datasets and
  its contract's Silver inputs, NB2), is refused with ``input_undeclared`` before any
  statement runs. A Silver read always names its source;
- **under the caller's row level security:** the session is the caller's, scoped by the
  caller (``vibesoar.max_classification`` and ``vibesoar.need_to_know`` for a person,
  system scope for the kernel host). A record above the clearance, or with a topic the
  caller lacks, is simply not there. The reader never sets a scope;
- **typed:** every record is validated again into its dataset's model, and its hash is
  checked. A stored record that no longer matches raises ``record_integrity`` (nothing of
  the page is returned).

Pages are ordered by ``observedAt`` and key; :attr:`RecordPage.next` continues after the
last record.

**Changes in commit order (ND11a, NB-035).** Every Silver row carries its number in commit
order (``change_seq``, migration 0030): the trigger hands numbers out under a
transaction-scoped advisory lock, so a visible number means every lower number is visible
too, or never will be (rolled back). :meth:`DatasetReader.changes` reads the rows numbered
above a watermark in that order; the highest number read is the next watermark, and a
transaction still in flight during the read is read next time with its higher number: no
record is missed, none is read twice. :meth:`DatasetReader.watermark` is the highest number
of a dataset now, and :meth:`DatasetReader.settled` reads the rows at or below a watermark
in key order: a full recompute in bounded pages (the bootstrap of a Gold input that reads
changes), which a concurrent change never shifts (a row written later leaves it and is one
of the changes above the watermark).
"""

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from pydantic import JsonValue, ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.datasets import RecordLayer
from vibesoar_contracts.enums import Capability, Classification
from vibesoar_contracts.notebooks import DatasetInput
from vibesoar_layers.bronze import canonical
from vibesoar_layers.datasets.records import (
    DatasetRefusedError,
    DatasetTarget,
    RecordRefusal,
    record_key,
    resolve,
    source_datasets,
    source_prefix,
)

MAX_PAGE: Final = 5000
DEFAULT_PAGE: Final = 500

_COLUMNS: Final = (
    "record_key, record, record_sha256, classification, need_to_know, version, notebook_id, "
    "notebook_version, observed_at, written_at"
)
_PAGE: Final = (
    "AND (CAST(:since AS timestamptz) IS NULL OR observed_at >= :since) "
    "AND (CAST(:after_at AS timestamptz) IS NULL OR (observed_at, record_key) > "
    "(CAST(:after_at AS timestamptz), CAST(:after_key AS text))) "
    "ORDER BY observed_at, record_key LIMIT :limit"
)
SILVER_PAGE_SQL: Final = text(
    f"SELECT {_COLUMNS} FROM silver_records WHERE dataset = :dataset "  # noqa: S608 - fixed column list, values bound
    "AND (record_key = :exact OR starts_with(record_key, :prefix)) " + _PAGE
)
GOLD_PAGE_SQL: Final = text(
    f"SELECT {_COLUMNS} FROM gold_records WHERE capability = :capability "  # noqa: S608 - fixed column list, values bound
    "AND dataset = :dataset " + _PAGE
)
SILVER_GET_SQL: Final = text(
    f"SELECT {_COLUMNS} FROM silver_records WHERE dataset = :dataset "  # noqa: S608 - fixed column list, values bound
    "AND record_key = :key"
)
GOLD_GET_MANY_SQL: Final = text(
    f"SELECT g.* FROM unnest(CAST(:keys AS text[])) AS k(key) CROSS JOIN LATERAL "  # noqa: S608 - fixed column list, values bound
    f"(SELECT {_COLUMNS} FROM gold_records WHERE capability = :capability "
    "AND dataset = :dataset AND record_key = k.key) AS g"
)
"""One lookup on the unique key per key, whatever the statistics say."""
GOLD_GET_SQL: Final = text(
    f"SELECT {_COLUMNS} FROM gold_records WHERE capability = :capability "  # noqa: S608 - fixed column list, values bound
    "AND dataset = :dataset AND record_key = :key"
)


_CHANGE_FILTER: Final = "AND (record_key = :exact OR starts_with(record_key, :prefix)) "
SILVER_CHANGES_SQL: Final = text(
    f"SELECT {_COLUMNS}, change_seq FROM silver_records WHERE dataset = :dataset "  # noqa: S608 - fixed column list, values bound
    + _CHANGE_FILTER
    + "AND change_seq > :since ORDER BY change_seq LIMIT :limit"
)
SILVER_SETTLED_SQL: Final = text(
    f"SELECT {_COLUMNS}, change_seq FROM silver_records WHERE dataset = :dataset "  # noqa: S608 - fixed column list, values bound
    + _CHANGE_FILTER
    + "AND change_seq <= :below AND (CAST(:after_key AS text) IS NULL OR "
    "record_key > CAST(:after_key AS text)) ORDER BY record_key LIMIT :limit"
)
WATERMARK_SQL: Final = text(
    "SELECT max(change_seq) FROM silver_records WHERE dataset = :dataset AND change_seq > :above"
)
"""The highest number above ``above``: bounded below, so it touches only the newer records
whatever the plan (an unbounded ``max()`` under row level security filtered every record
of the dataset, 31 ms at 50,000)."""


@dataclass(frozen=True)
class StoredRecord[M: ContractModel]:
    """One stored record, typed, with its store metadata."""

    dataset: str
    """The reference, ``silver.<name>`` or ``gold.<capability>.<name>``."""
    key: str
    record: M
    classification: Classification
    need_to_know: str | None
    version: int
    notebook_id: str
    notebook_version: int
    observed_at: datetime
    written_at: datetime


@dataclass(frozen=True)
class PageCursor:
    """Where the next page starts: after this observation time and key."""

    observed_at: datetime
    key: str


@dataclass(frozen=True)
class ChangeCursor:
    """Where the next page starts: after this change number (changes) or key (settled)."""

    seq: int
    key: str


@dataclass(frozen=True)
class Change[M: ContractModel]:
    """A stored record with its number in commit order."""

    stored: StoredRecord[M]
    seq: int


@dataclass(frozen=True)
class ChangePage[M: ContractModel]:
    changes: tuple[Change[M], ...]
    next: ChangeCursor | None
    """Set when the page was full: pass it as ``after`` for the next one."""


@dataclass(frozen=True)
class RecordPage[M: ContractModel]:
    records: tuple[StoredRecord[M], ...]
    next: PageCursor | None
    """Set when the page was full: pass it as ``after`` for the next one."""


class DatasetReader:
    """Reads the declared Silver and Gold inputs of one capability."""

    def __init__(self, capability: Capability, inputs: Iterable[DatasetInput]) -> None:
        self.capability = capability
        self.inputs = tuple(inputs)
        contract = CAPABILITY_CONTRACTS.get(capability)
        self._home = frozenset(contract.home_sources) if contract is not None else frozenset()
        self._silver_inputs = (
            frozenset((i.source, i.dataset) for i in contract.silver_inputs)
            if contract is not None
            else frozenset()
        )

    def check(self, dataset: str, source: str | None = None) -> DatasetTarget:
        """The target of a read the caller may make, or ``DatasetRefusedError``:
        ``dataset_unknown`` or ``input_undeclared``."""
        target = resolve(dataset)
        declared = [i for i in self.inputs if i.dataset == dataset]
        if target.layer is RecordLayer.GOLD:
            if source is not None or not declared:
                raise DatasetRefusedError(RecordRefusal.INPUT_UNDECLARED, dataset)
            return target
        if (
            source is None
            or not any(i.source is None or i.source == source for i in declared)
            or target.name not in source_datasets(source)
            or not (source in self._home or (source, target.name) in self._silver_inputs)
        ):
            raise DatasetRefusedError(RecordRefusal.INPUT_UNDECLARED, dataset)
        return target

    async def read(
        self,
        session: AsyncSession,
        dataset: str,
        *,
        source: str | None = None,
        since: datetime | None = None,
        after: PageCursor | None = None,
        limit: int = DEFAULT_PAGE,
    ) -> RecordPage[ContractModel]:
        """One page of ``dataset`` (of ``source`` for Silver), as the dataset's model."""
        target = self.check(dataset, source)
        return await self._page(session, target, target.dataset.record, source, since, after, limit)

    async def read_as[M: ContractModel](
        self,
        session: AsyncSession,
        dataset: str,
        model: type[M],
        *,
        source: str | None = None,
        since: datetime | None = None,
        after: PageCursor | None = None,
        limit: int = DEFAULT_PAGE,
    ) -> RecordPage[M]:
        """As :meth:`read`, typed as ``model``, which must be the dataset's record model."""
        target = self.check(dataset, source)
        if target.dataset.record is not model:
            msg = f"{dataset} holds {target.dataset.record.__name__} records"
            raise TypeError(msg)
        return await self._page(session, target, model, source, since, after, limit)

    async def get[M: ContractModel](
        self,
        session: AsyncSession,
        dataset: str,
        model: type[M],
        key: Mapping[str, JsonValue],
        *,
        source: str | None = None,
    ) -> StoredRecord[M] | None:
        """The record with these key fields (JSON names and values, as in the record), or
        ``None`` when there is none the caller may see."""
        target = self.check(dataset, source)
        if target.dataset.record is not model:
            msg = f"{dataset} holds {target.dataset.record.__name__} records"
            raise TypeError(msg)
        fields = [k for k in target.dataset.key if source is None or k != "sourceId"]
        if set(key) != set(fields):
            msg = "a lookup names exactly the key fields: " + ", ".join(fields)
            raise ValueError(msg)
        stored_key = record_key([key[k] for k in fields], source)
        params: dict[str, str] = {"dataset": target.name, "key": stored_key}
        if target.capability is not None:
            params["capability"] = target.capability.value
            statement = GOLD_GET_SQL
        else:
            statement = SILVER_GET_SQL
        row = (await session.execute(statement, params)).one_or_none()
        return None if row is None else _stored(target, model, row)

    async def get_gold(
        self, session: AsyncSession, dataset: str, keys: Sequence[Mapping[str, JsonValue]]
    ) -> list[StoredRecord[ContractModel] | None]:
        """Gold records of ``dataset`` by key fields (JSON names), in one statement: the
        record or ``None`` for each key, in order (NB-035, a Gold reading its own records).
        ``ValueError`` for a key that names other fields than the dataset's key."""
        target = self.check(dataset, None)
        if target.capability is None:
            msg = "only Gold records are read by key in a batch"
            raise ValueError(msg)
        fields = list(target.dataset.key)
        wanted: list[str] = []
        for key in keys:
            if set(key) != set(fields):
                msg = "a lookup names exactly the key fields: " + ", ".join(fields)
                raise ValueError(msg)
            wanted.append(record_key([key[k] for k in fields], None))
        if not wanted:
            return []
        rows = (
            await session.execute(
                GOLD_GET_MANY_SQL,
                {
                    "capability": target.capability.value,
                    "dataset": target.name,
                    "keys": sorted(set(wanted)),
                },
            )
        ).all()
        found = {str(row[0]): _stored(target, target.dataset.record, row) for row in rows}
        return [found.get(k) for k in wanted]

    async def watermark(
        self, session: AsyncSession, dataset: str, *, source: str, above: int = 0
    ) -> int:
        """The highest change number of ``dataset`` now, at least ``above`` (a number known
        to be settled, such as an earlier watermark; 0 without records): every record at or
        below it is visible to a later read, or never will be. Pass the lowest watermark
        held so that only the newer records are touched."""
        target = self._silver(dataset, source)
        found = await session.scalar(WATERMARK_SQL, {"dataset": target.name, "above": above})
        if found is None:
            return above
        if not isinstance(found, int):
            msg = "the database answered no watermark"
            raise TypeError(msg)
        return found

    def _silver(self, dataset: str, source: str | None) -> DatasetTarget:
        target = self.check(dataset, source)
        if target.layer is not RecordLayer.SILVER or source is None:
            msg = "only Silver records of one source carry their commit order"
            raise ValueError(msg)
        return target

    async def changes(
        self,
        session: AsyncSession,
        dataset: str,
        *,
        source: str,
        since: int,
        limit: int = DEFAULT_PAGE,
    ) -> ChangePage[ContractModel]:
        """The Silver records of ``source`` numbered above ``since`` (a watermark), in commit
        order; the next page starts at the last number (:attr:`ChangePage.next`)."""
        target = self._silver(dataset, source)
        exact, prefix = source_prefix(source)
        params: dict[str, str | int | None] = {
            "dataset": target.name,
            "exact": exact,
            "prefix": prefix,
            "since": since,
            "limit": _limit(limit),
        }
        rows = (await session.execute(SILVER_CHANGES_SQL, params)).all()
        return _changes(target, rows, limit, by_key=False)

    async def settled(
        self,
        session: AsyncSession,
        dataset: str,
        *,
        source: str,
        below: int,
        after: ChangeCursor | None = None,
        limit: int = DEFAULT_PAGE,
    ) -> ChangePage[ContractModel]:
        """The Silver records of ``source`` numbered at or below ``below`` (a watermark), in
        key order: a full read in pages that a concurrent change never shifts (a row
        written later leaves this read and is one of the changes above ``below``)."""
        target = self._silver(dataset, source)
        exact, prefix = source_prefix(source)
        params: dict[str, str | int | None] = {
            "dataset": target.name,
            "exact": exact,
            "prefix": prefix,
            "below": below,
            "after_key": None if after is None else after.key,
            "limit": _limit(limit),
        }
        rows = (await session.execute(SILVER_SETTLED_SQL, params)).all()
        return _changes(target, rows, limit, by_key=True)

    async def _page[M: ContractModel](
        self,
        session: AsyncSession,
        target: DatasetTarget,
        model: type[M],
        source: str | None,
        since: datetime | None,
        after: PageCursor | None,
        limit: int,
    ) -> RecordPage[M]:
        """One page of ``target``. A Silver read names its ``source``: ``check()`` requires
        it."""
        if not 1 <= limit <= MAX_PAGE:
            msg = f"a page holds 1 to {MAX_PAGE} records"
            raise ValueError(msg)
        params: dict[str, str | int | datetime | None] = {
            "dataset": target.name,
            "since": since,
            "after_at": None if after is None else after.observed_at,
            "after_key": None if after is None else after.key,
            "limit": limit,
        }
        if target.capability is not None:
            params["capability"] = target.capability.value
            statement = GOLD_PAGE_SQL
        elif source is not None:
            params["exact"], params["prefix"] = source_prefix(source)
            statement = SILVER_PAGE_SQL
        else:
            raise DatasetRefusedError(RecordRefusal.INPUT_UNDECLARED, target.ref)
        rows = (await session.execute(statement, params)).all()
        records = tuple(_stored(target, model, row) for row in rows)
        last = records[-1] if len(records) == limit else None
        cursor = None if last is None else PageCursor(observed_at=last.observed_at, key=last.key)
        return RecordPage(records=records, next=cursor)


def _limit(limit: int) -> int:
    if not 1 <= limit <= MAX_PAGE:
        msg = f"a page holds 1 to {MAX_PAGE} records"
        raise ValueError(msg)
    return limit


def _changes(
    target: DatasetTarget, rows: Sequence[Sequence[object]], limit: int, *, by_key: bool
) -> ChangePage[ContractModel]:
    found: list[Change[ContractModel]] = []
    for row in rows:
        seq = row[-1]
        if not isinstance(seq, int):
            raise DatasetRefusedError(RecordRefusal.RECORD_INTEGRITY, target.ref)
        found.append(Change(stored=_stored(target, target.dataset.record, row[:-1]), seq=seq))
    last = found[-1] if len(found) == limit else None
    cursor = (
        None if last is None else ChangeCursor(seq=0 if by_key else last.seq, key=last.stored.key)
    )
    return ChangePage(changes=tuple(found), next=cursor)


def _stored[M: ContractModel](
    target: DatasetTarget, model: type[M], row: Sequence[object]
) -> StoredRecord[M]:
    (
        key,
        document,
        sha,
        classification,
        need_to_know,
        version,
        notebook_id,
        notebook_version,
        observed_at,
        written_at,
    ) = row
    if not isinstance(document, dict):
        raise DatasetRefusedError(RecordRefusal.RECORD_INTEGRITY, target.ref)
    try:
        body = canonical(document)
    except ValueError:
        raise DatasetRefusedError(RecordRefusal.RECORD_INTEGRITY, target.ref) from None
    if hashlib.sha256(body).hexdigest() != sha:
        raise DatasetRefusedError(RecordRefusal.RECORD_INTEGRITY, target.ref)
    try:
        record = model.model_validate_json(body, strict=True, by_alias=True, by_name=False)
    except ValidationError:
        raise DatasetRefusedError(RecordRefusal.RECORD_INTEGRITY, target.ref) from None
    if not (
        isinstance(key, str)
        and isinstance(classification, str)
        and (need_to_know is None or isinstance(need_to_know, str))
        and isinstance(version, int)
        and isinstance(notebook_id, str)
        and isinstance(notebook_version, int)
        and isinstance(observed_at, datetime)
        and isinstance(written_at, datetime)
    ):
        raise DatasetRefusedError(RecordRefusal.RECORD_INTEGRITY, target.ref)
    return StoredRecord(
        dataset=target.ref,
        key=key,
        record=record,
        classification=Classification(classification),
        need_to_know=need_to_know,
        version=version,
        notebook_id=notebook_id,
        notebook_version=notebook_version,
        observed_at=observed_at,
        written_at=written_at,
    )
