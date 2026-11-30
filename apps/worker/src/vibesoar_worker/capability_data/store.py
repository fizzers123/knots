"""The commit of one Gold tick (ND11, ND11a, NB-034, NB-035): the accepted records in one
transaction.

- One record per dataset and key, the last one the tick emitted;
- written with :meth:`RecordWriter.write` in ``latest_wins`` mode (system scope,
  ``app_rw``): a record whose content differs from the stored one replaces it, the version
  moves up, the classification never goes down, a topic never goes away (NB-013); a record
  whose SHA-256 equals the stored one is left as it is (``unchanged``: no new version, no
  new ``observedAt``), so a tick that re-emits the whole Gold state writes only what moved;
- a written record takes the newest ``observedAt`` of the tick's inputs (``GoldPort.newest``;
  the database's ``now()`` when the tick read nothing), and never an older one than its
  stored record's: ticks of a capability commit one after the other, so the later tick's
  content always replaces the earlier one's, also when its inputs were observed earlier (a
  ``changes`` tick after a bootstrap chunk, ND11a);
- the comparison with the stored record is the upsert's own, on the unique key, in the same
  statement: no lookup whose plan depends on the table's statistics (a bulk load left them
  stale and a separate lookup filtered every record of the dataset, NB-035);
- the transaction is all or nothing: a database error writes nothing, and the capability
  stays on its last Gold state;
- **the mark** (AN-043, migration 0058): the same transaction upserts the capability's row
  of ``gold_commit_marks`` with the tick's Gold version and notebook hash, also for a tick
  that emitted nothing. ``caught_up_at`` moves to the commit's time when the tick left
  nothing more to read (``GoldPort.more`` false: the bootstrap complete, no full chunk of
  changes pending); a tick of the same version that left more keeps the previous time, a
  tick of another version or hash that left more clears it. The equivalence run of the PROD
  version compares the stored Gold only once the mark names that version, its hash and a
  ``caught_up_at`` (``equivalence.py``): stored Gold is the version's output, never the
  previous version's or none.
"""

import dataclasses
from collections.abc import Sequence
from dataclasses import dataclass

from sqlalchemy import case, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_db import models as db
from vibesoar_layers.datasets import PreparedRecord
from vibesoar_worker.capability_data.catalog import GOLD_STEM
from vibesoar_worker.capability_data.port import GoldPort
from vibesoar_worker.capability_data.settings import Sessions


@dataclass(frozen=True)
class CommitReport:
    """Counts only, per dataset name: ``(inserted, updated, unchanged)``."""

    by_dataset: dict[str, tuple[int, int, int]]

    @property
    def written(self) -> int:
        return sum(i + u for i, u, _ in self.by_dataset.values())


def latest(records: Sequence[PreparedRecord]) -> list[PreparedRecord]:
    """One record per dataset and key: the last one emitted."""
    by_key: dict[tuple[str, str], PreparedRecord] = {}
    for record in records:
        by_key[(record.target.name, record.key)] = record
    return list(by_key.values())


async def version_sha256(session: AsyncSession, capability: Capability, version: int) -> str | None:
    """The notebook hash of the capability's Gold ``version`` (``flow_versions``)."""
    found: str | None = await session.scalar(
        select(db.FlowVersion.notebook_sha256)
        .join(db.Flow, db.Flow.id == db.FlowVersion.flow_id)
        .where(
            db.Flow.capability_id == capability,
            db.Flow.notebook_stem == GOLD_STEM,
            db.Flow.notebook_kind == NotebookKind.GOLD,
            db.FlowVersion.version == version,
        )
    )
    return found


async def write_mark(
    session: AsyncSession,
    capability: Capability,
    version: int,
    notebook_sha256: str,
    *,
    caught_up: bool,
) -> None:
    """Upsert the capability's ``gold_commit_marks`` row in ``session``'s transaction."""
    table = db.GoldCommitMark.__table__
    now = func.now()
    statement = insert(db.GoldCommitMark).values(
        capability=capability,
        notebook_version=version,
        notebook_sha256=notebook_sha256,
        committed_at=now,
        caught_up_at=now if caught_up else None,
    )
    new = statement.excluded
    same = (table.c.notebook_version == new.notebook_version) & (
        table.c.notebook_sha256 == new.notebook_sha256
    )
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=[table.c.capability],
            set_={
                "notebook_version": new.notebook_version,
                "notebook_sha256": new.notebook_sha256,
                "committed_at": new.committed_at,
                "caught_up_at": case(
                    (new.caught_up_at.is_not(None), new.caught_up_at),
                    (same, table.c.caught_up_at),
                    else_=None,
                ),
            },
        )
    )


async def commit(
    sessions: Sessions, port: GoldPort, *, notebook_sha256: str | None = None
) -> CommitReport:
    """Commit ``port``'s records and the capability's mark in one transaction.

    ``notebook_sha256`` is the hash of the notebook the tick ran (the runtime's kernel
    spec); without it, the hash of the port's version in ``flow_versions``. A version
    without a row there (a shipped baseline outside the life cycle) writes no mark: no
    equivalence run can name it."""
    records = [dataclasses.replace(r, observed_at=port.newest) for r in latest(port.prepared)]
    by_dataset: dict[str, tuple[int, int, int]] = {}
    async with sessions() as session, session.begin():
        for name in sorted({r.target.name for r in records}):
            chunk = [r for r in records if r.target.name == name]
            written = await port.writer.write(session, chunk, latest_wins=True)
            by_dataset[name] = (written.inserted, written.updated, written.kept)
        digest = notebook_sha256 or await version_sha256(session, port.capability, port.version)
        if digest is not None:
            await write_mark(
                session, port.capability, port.version, digest, caught_up=not port.more
            )
    return CommitReport(by_dataset=by_dataset)


__all__ = ["CommitReport", "commit", "latest", "version_sha256", "write_mark"]
