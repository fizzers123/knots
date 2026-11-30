"""The writers of ``silver_records`` and ``gold_records`` (ND10, ND11, NB-013).

One :class:`RecordWriter` per notebook version: a Silver notebook writes the datasets of
its source, a Gold notebook the datasets of its capability's contract, and each only the
outputs its metadata declares. Two steps:

- :meth:`RecordWriter.prepare` validates one record strictly against its contract and
  keys and classifies it (``DatasetRefusedError`` otherwise; nothing is written). The
  kernel host can answer the SDK's ``emit_record`` with it (``accepted``);
- :meth:`RecordWriter.write` upserts the prepared records in the caller's transaction,
  which must be in **system scope** as ``app_rw`` (the tables have no write policy for a
  person). One ``INSERT ... SELECT FROM unnest(...) ON CONFLICT DO UPDATE`` per 1,000
  records.

The upsert by key writes the next version (``version + 1``), never lowers the
classification (the higher of the stored one and the dataset's ceiling) and never drops a
need-to-know topic. A record is replaced only by a newer observation (``observedAt``
later), or by another content at the same time; an older or identical one leaves the
stored record as it is (``kept``), so a late batch never overwrites newer data.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Final

from pydantic import JsonValue, TypeAdapter, ValidationError
from sqlalchemy import TextClause, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.datasets import RecordLayer
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.ids import NotebookId
from vibesoar_contracts.notebooks import NotebookKind, NotebookMeta
from vibesoar_layers.bronze import RS, array_literal
from vibesoar_layers.datasets.records import (
    MAX_KEY_CHARS,
    SOURCE_FIELD,
    DatasetRefusedError,
    DatasetTarget,
    RecordRefusal,
    ValidRecord,
    key_values,
    record_key,
    resolve,
    silver_key,
    source_datasets,
    validate,
)

INSERT_CHUNK: Final = 1000
FUTURE_TOLERANCE: Final = timedelta(minutes=5)
"""How far ahead of this process's clock an ``observedAt`` may be (clock skew)."""

_NOTEBOOK_ID: Final = TypeAdapter(NotebookId)

_UPSERT_SET: Final = (
    "record = EXCLUDED.record, record_sha256 = EXCLUDED.record_sha256, "
    "classification = CASE WHEN classification_rank(EXCLUDED.classification) "
    "> classification_rank(t.classification) THEN EXCLUDED.classification "
    "ELSE t.classification END, "
    "need_to_know = coalesce(EXCLUDED.need_to_know, t.need_to_know), "
    "version = t.version + 1, notebook_id = EXCLUDED.notebook_id, "
    "notebook_version = EXCLUDED.notebook_version, observed_at = EXCLUDED.observed_at, "
    "written_at = now() "
    "WHERE EXCLUDED.observed_at > t.observed_at OR (EXCLUDED.observed_at = t.observed_at "
    "AND EXCLUDED.record_sha256 <> t.record_sha256) "
    "RETURNING (t.xmax::text = '0') AS inserted"
)
_LATEST_SET: Final = (
    "record = EXCLUDED.record, record_sha256 = EXCLUDED.record_sha256, "
    "classification = CASE WHEN classification_rank(EXCLUDED.classification) "
    "> classification_rank(t.classification) THEN EXCLUDED.classification "
    "ELSE t.classification END, "
    "need_to_know = coalesce(EXCLUDED.need_to_know, t.need_to_know), "
    "version = t.version + 1, notebook_id = EXCLUDED.notebook_id, "
    "notebook_version = EXCLUDED.notebook_version, "
    "observed_at = greatest(EXCLUDED.observed_at, t.observed_at), written_at = now() "
    "WHERE EXCLUDED.record_sha256 <> t.record_sha256 "
    "RETURNING (t.xmax::text = '0') AS inserted"
)
"""``latest_wins`` (NB-035): the later write's content replaces the stored one whenever it
differs, the observation time never goes back, identical content is kept as stored."""
_ROWS: Final = (
    "FROM unnest(CAST(:dataset AS text[]), CAST(:record_key AS text[]), "
    "string_to_array(CAST(:record AS text), chr(30)), CAST(:record_sha256 AS text[]), "
    "CAST(:classification AS text[]), CAST(:need_to_know AS text[]), "
    "CAST(:observed_at AS timestamptz[])) "
    "AS r(dataset, record_key, record, record_sha256, classification, need_to_know, observed_at) "
)
SILVER_UPSERT_SQL: Final = text(
    "INSERT INTO silver_records AS t (dataset, record_key, record, record_sha256, "
    "classification, need_to_know, notebook_id, notebook_version, observed_at) "
    "SELECT r.dataset, r.record_key, r.record::jsonb, r.record_sha256, r.classification, "
    "r.need_to_know, :notebook_id, :notebook_version, coalesce(r.observed_at, now()) "
    + _ROWS
    + "ON CONFLICT (dataset, record_key) DO UPDATE SET "
    + _UPSERT_SET
)
GOLD_UPSERT_SQL: Final = text(
    "INSERT INTO gold_records AS t (capability, dataset, record_key, record, record_sha256, "
    "classification, need_to_know, notebook_id, notebook_version, observed_at) "
    "SELECT :capability, r.dataset, r.record_key, r.record::jsonb, r.record_sha256, "
    "r.classification, r.need_to_know, :notebook_id, :notebook_version, "
    "coalesce(r.observed_at, now()) "
    + _ROWS
    + "ON CONFLICT (capability, dataset, record_key) DO UPDATE SET "
    + _UPSERT_SET
)


GOLD_LATEST_UPSERT_SQL: Final = text(
    "INSERT INTO gold_records AS t (capability, dataset, record_key, record, record_sha256, "
    "classification, need_to_know, notebook_id, notebook_version, observed_at) "
    "SELECT :capability, r.dataset, r.record_key, r.record::jsonb, r.record_sha256, "
    "r.classification, r.need_to_know, :notebook_id, :notebook_version, "
    "coalesce(r.observed_at, now()) "
    + _ROWS
    + "ON CONFLICT (capability, dataset, record_key) DO UPDATE SET "
    + _LATEST_SET
)


@dataclass(frozen=True)
class RecordWrite:
    """One record a notebook emitted: the dataset reference, the record as JSON and when it
    was observed (``None``: the database's ``now()`` at the write)."""

    dataset: str
    record: Mapping[str, JsonValue]
    observed_at: datetime | None = None


@dataclass(frozen=True)
class PreparedRecord:
    """A record :meth:`RecordWriter.prepare` accepted: valid, keyed and classified."""

    target: DatasetTarget
    key: str
    valid: ValidRecord
    observed_at: datetime | None
    origin: "RecordWriter" = field(repr=False, compare=False)


@dataclass(frozen=True)
class Refused:
    """A record :meth:`RecordWriter.prepare_all` refused: its position and the refusal."""

    index: int
    error: DatasetRefusedError


@dataclass(frozen=True)
class RecordWriteReport:
    """Counts only: new records, new versions, and records left as stored (an older or
    identical observation, or superseded by a newer one of the same batch)."""

    inserted: int = 0
    updated: int = 0
    kept: int = 0


class RecordWriter:
    """Writes the records of one notebook version to the Silver or Gold store."""

    def __init__(
        self,
        *,
        layer: RecordLayer,
        notebook_id: str,
        notebook_version: int,
        outputs: Iterable[str],
        source: str | None = None,
        capability: Capability | None = None,
    ) -> None:
        try:
            self.notebook_id: str = _NOTEBOOK_ID.validate_python(notebook_id)
        except ValidationError:
            msg = "a notebook id is <capability>/<stem>"
            raise ValueError(msg) from None
        if notebook_version < 1:
            msg = "a notebook version is at least 1"
            raise ValueError(msg)
        if (layer is RecordLayer.SILVER) != (source is not None) or (layer is RecordLayer.GOLD) != (
            capability is not None
        ):
            msg = "a Silver writer names its source, a Gold writer its capability"
            raise ValueError(msg)
        if capability is not None and not notebook_id.startswith(f"{capability.value}/"):
            msg = "a Gold notebook is of its capability"
            raise ValueError(msg)
        self.layer = layer
        self.notebook_version = notebook_version
        self.source = source
        self.capability = capability
        self.outputs: dict[str, DatasetTarget] = {}
        for ref in outputs:
            target = resolve(ref)
            self._check_reach(target)
            self.outputs[ref] = target

    @classmethod
    def silver(
        cls, *, source: str, notebook_id: str, notebook_version: int, outputs: Iterable[str]
    ) -> "RecordWriter":
        return cls(
            layer=RecordLayer.SILVER,
            notebook_id=notebook_id,
            notebook_version=notebook_version,
            outputs=outputs,
            source=source,
        )

    @classmethod
    def gold(
        cls,
        *,
        capability: Capability,
        notebook_id: str,
        notebook_version: int,
        outputs: Iterable[str],
    ) -> "RecordWriter":
        return cls(
            layer=RecordLayer.GOLD,
            notebook_id=notebook_id,
            notebook_version=notebook_version,
            outputs=outputs,
            capability=capability,
        )

    @classmethod
    def for_notebook(cls, notebook_id: str, version: int, meta: NotebookMeta) -> "RecordWriter":
        """The writer of a Silver or Gold notebook from its ``metadata.knots``."""
        if meta.kind is NotebookKind.SILVER and meta.source is not None:
            return cls.silver(
                source=meta.source,
                notebook_id=notebook_id,
                notebook_version=version,
                outputs=meta.outputs,
            )
        if meta.kind is NotebookKind.GOLD:
            return cls.gold(
                capability=meta.capability,
                notebook_id=notebook_id,
                notebook_version=version,
                outputs=meta.outputs,
            )
        msg = "only Silver and Gold notebooks write records"
        raise ValueError(msg)

    def _check_reach(self, target: DatasetTarget) -> None:
        """A declared output this writer may never write fails at construction (the sync
        refuses such a notebook first, NB-015)."""
        if target.layer is not self.layer:
            raise DatasetRefusedError(RecordRefusal.OUTPUT_UNDECLARED, target.ref)
        if self.source is not None and target.name not in source_datasets(self.source):
            raise DatasetRefusedError(RecordRefusal.DATASET_NOT_OF_SOURCE, target.ref)
        if self.capability is not None and (
            target.capability is not self.capability or self.capability not in CAPABILITY_CONTRACTS
        ):
            raise DatasetRefusedError(RecordRefusal.GOLD_OUTPUT_OUTSIDE_CONTRACT, target.ref)

    def prepare(
        self,
        dataset: str,
        record: Mapping[str, JsonValue],
        *,
        observed_at: datetime | None = None,
    ) -> PreparedRecord:
        """``record`` validated, keyed and classified for ``dataset``, or
        ``DatasetRefusedError``. Pure: nothing is written. An unknown name is refused by
        ``resolve`` as ``dataset_unknown``; a known one is undeclared."""
        target = self.outputs.get(dataset)
        if target is None:
            resolve(dataset)
            code = (
                RecordRefusal.GOLD_OUTPUT_OUTSIDE_CONTRACT
                if self.layer is RecordLayer.GOLD and not dataset.startswith(self._gold_prefix())
                else RecordRefusal.OUTPUT_UNDECLARED
            )
            raise DatasetRefusedError(code, dataset)
        if observed_at is not None:
            if observed_at.tzinfo is None:
                msg = "observed_at is timezone-aware"
                raise ValueError(msg)
            if observed_at > datetime.now(UTC) + FUTURE_TOLERANCE:
                raise DatasetRefusedError(RecordRefusal.OBSERVED_IN_FUTURE, dataset)
        valid = validate(target.dataset, dataset, record)
        if self.source is not None:
            claimed = valid.document.get(SOURCE_FIELD, self.source)
            if claimed != self.source:
                raise DatasetRefusedError(
                    RecordRefusal.SOURCE_MISMATCH, dataset, fields=[SOURCE_FIELD]
                )
            key = silver_key(target.dataset, valid.document, self.source)
        else:
            key = record_key(key_values(target.dataset, valid.document), None)
        if len(key) > MAX_KEY_CHARS:
            raise DatasetRefusedError(
                RecordRefusal.KEY_TOO_LONG, dataset, fields=list(target.dataset.key)
            )
        return PreparedRecord(
            target=target, key=key, valid=valid, observed_at=observed_at, origin=self
        )

    def _gold_prefix(self) -> str:
        return f"gold.{self.capability.value}." if self.capability is not None else "gold."

    def prepare_all(
        self, writes: Iterable[RecordWrite]
    ) -> tuple[list[PreparedRecord], list[Refused]]:
        """Every write prepared, or refused with its position: a refused record is never
        stored, and the others still are (NB-034 counts the refusals)."""
        prepared: list[PreparedRecord] = []
        refused: list[Refused] = []
        for index, write in enumerate(writes):
            try:
                prepared.append(
                    self.prepare(write.dataset, write.record, observed_at=write.observed_at)
                )
            except DatasetRefusedError as error:
                refused.append(Refused(index=index, error=error))
        return prepared, refused

    async def write(
        self,
        session: AsyncSession,
        records: Sequence[PreparedRecord],
        *,
        latest_wins: bool = False,
    ) -> RecordWriteReport:
        """Upsert ``records`` in the caller's transaction (system scope, ``app_rw``).
        Database errors propagate, as for every statement of the caller's transaction.

        ``latest_wins`` (Gold only, NB-035): a record whose content differs from the stored
        one always replaces it, with the later of the two observation times; identical
        content is ``kept``. The Gold runtime writes so, because a capability's ticks
        commit one after the other and the later tick is the newer state; the lookup of
        the stored hashes is the unique key's, inside the same statement."""
        if any(r.origin is not self for r in records):
            msg = "a record is written by the writer that prepared it"
            raise ValueError(msg)
        if latest_wins and self.capability is None:
            msg = "only a Gold writer writes the latest state"
            raise ValueError(msg)
        latest = _latest(records)
        statement, params = self._statement()
        if latest_wins:
            statement = GOLD_LATEST_UPSERT_SQL
        inserted = updated = 0
        for start in range(0, len(latest), INSERT_CHUNK):
            chunk = latest[start : start + INSERT_CHUNK]
            result = await session.execute(statement, {**params, **_columns(chunk)})
            for (was_inserted,) in result:
                if was_inserted:
                    inserted += 1
                else:
                    updated += 1
        return RecordWriteReport(
            inserted=inserted, updated=updated, kept=len(records) - inserted - updated
        )

    def _statement(self) -> tuple[TextClause, dict[str, str | int]]:
        params: dict[str, str | int] = {
            "notebook_id": self.notebook_id,
            "notebook_version": self.notebook_version,
        }
        if self.capability is not None:
            params["capability"] = self.capability.value
            return GOLD_UPSERT_SQL, params
        return SILVER_UPSERT_SQL, params


def _latest(records: Sequence[PreparedRecord]) -> list[PreparedRecord]:
    """One record per dataset and key (one statement may not update a row twice): the newest
    observation, the later one of a batch on a tie. ``None`` (now) is the newest."""
    by_key: dict[tuple[str, str], PreparedRecord] = {}
    for record in records:
        slot = (record.target.ref, record.key)
        current = by_key.get(slot)
        if current is None or _newer_or_same(record, current):
            by_key[slot] = record
    return list(by_key.values())


def _newer_or_same(candidate: PreparedRecord, current: PreparedRecord) -> bool:
    if candidate.observed_at is None:
        return True
    if current.observed_at is None:
        return False
    return candidate.observed_at >= current.observed_at


def _columns(rows: Sequence[PreparedRecord]) -> dict[str, list[str | None] | str]:
    return {
        "dataset": array_literal((r.target.name for r in rows), quote=True),
        "record_key": [r.key for r in rows],
        "record": RS.join(r.valid.canonical for r in rows),
        "record_sha256": array_literal(r.valid.sha256 for r in rows),
        "classification": array_literal((r.valid.classification.value for r in rows), quote=True),
        "need_to_know": array_literal((r.valid.need_to_know for r in rows), quote=True),
        "observed_at": array_literal(
            (None if r.observed_at is None else r.observed_at.isoformat() for r in rows),
            quote=True,
        ),
    }
