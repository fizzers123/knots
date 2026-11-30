"""The equivalence shadow of a capability switch (ND11, NB-034): the evidence a switch to
``gold`` needs.

**The hook.** Each Gold issue of wave J4 registers its consumer once, at import
(:func:`register`): a :class:`Consumer` with a name (a slug), its capability and two
functions that compute the consumer's output on PROD data, ``legacy`` (as today: the
connector reads, the Python parsers) and ``gold`` (from the capability's Gold records,
given as a :class:`GoldView`). Each returns the outputs by a key of the consumer's choice
(an alert's provider and external id, a policy id), as JSON objects.

**A run** (``vibesoar.notebooks.gold_equivalence``, queued by the API with its run id,
capability, Gold version, requester, start and justification) computes every registered
consumer of the capability both ways and compares them output by output:

- an output present on one side only, or with any field of another value, differs; the
  run counts outputs (``compared``, ``differing``) and names the consumers that differ.
  Field names of differences are logged; values never are, anywhere;
- the Gold side is the stored Gold of the PROD version when the run names it, or, for the
  version in TEST (the promotion gate's equivalence of exactly the candidate), the records
  the candidate emits in one tick of a fresh kernel over PROD Silver, validated and kept
  in memory, never stored;
- a run passes only when at least one output was compared and none differed; a consumer
  that raises, a capability without a registered consumer, a version neither in PROD nor
  in TEST or a candidate tick that fails make it ``failed``;
- **the stored Gold is the version's** (AN-043): a run of the PROD version compares only
  once the capability's ``gold_commit_marks`` row names that version, its notebook hash
  and a ``caught_up_at`` (the Gold runtime committed the version's complete recompute,
  ``store.py``). Until then it waits, polling every ``poll_seconds``, at most
  ``equivalence_wait_seconds``; then it fails with ``gold_not_current`` and nothing
  compared. Before AN-043 a run asked for right after a promotion compared the Gold of
  before: none after a first promotion (every output ``(missing)``, then a pass a minute
  later with the same version and the same Silver), or the previous version's after a
  later one, which could pass as the new version's evidence.

The finished run is one append-only row of ``gold_equivalence_runs`` (``status``,
consumers, counts, and for a failed run that compared nothing its ``code``; the running
state lives in the job queue). A job delivered twice writes
the row once (its id is the API's run id).
"""

import asyncio
import json
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final, Protocol

import structlog
from knots.notebook import sha256
from knots.protocol import TickOperation
from knots.repository import ContentRepository
from pydantic import AwareDatetime, Field, JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.config import Justification
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import IN_PROD_STATUSES, FlowVersionStatus
from vibesoar_contracts.ids import SLUG_PATTERN, UserId, Uuid
from vibesoar_contracts.notebooks import DatasetInput, EquivalenceRunStatus, NotebookKind
from vibesoar_db import models as db
from vibesoar_layers.datasets import DatasetReader, PageCursor, PreparedRecord
from vibesoar_layers.datasets.reader import MAX_PAGE
from vibesoar_worker.capability_data.catalog import (
    GOLD_STEM,
    CatalogError,
    GoldNotebook,
    repository_reader,
)
from vibesoar_worker.capability_data.port import GoldPort, InputKey, Mark
from vibesoar_worker.capability_data.settings import GoldSettings, Sessions
from vibesoar_worker.capability_data.store import latest
from vibesoar_worker.kernels.tick import TickRequest

log = structlog.get_logger(__name__)

MAX_CONSUMERS: Final = 20
"""``ck_gold_equivalence_runs_consumers_named``."""
VERSION_MISMATCH: Final = "version_mismatch"
NO_CONSUMER: Final = "no_consumer"
CANDIDATE_FAILED: Final = "candidate_failed"
GOLD_NOT_CURRENT: Final = "gold_not_current"

type Outputs = Mapping[str, Mapping[str, JsonValue]]


class GoldView(Protocol):
    async def records(self, dataset: str) -> list[ContractModel]:
        """Every record of the capability's Gold dataset ``dataset`` (a name)."""
        ...


@dataclass(frozen=True)
class EquivalenceContext:
    """What a consumer computes its output with: system scope sessions on PROD data, the
    Gold side and the run's clock."""

    capability: Capability
    sessions: Sessions
    gold: GoldView
    now: datetime


Compute = Callable[[EquivalenceContext], Awaitable[Outputs]]


@dataclass(frozen=True)
class Consumer:
    """One consumer of a capability's Gold, registered by its Gold issue (J4)."""

    name: str
    capability: Capability
    legacy: Compute
    gold: Compute

    def __post_init__(self) -> None:
        if not re.fullmatch(SLUG_PATTERN, self.name):
            msg = "a consumer is named by a slug"
            raise ValueError(msg)
        if self.capability not in CAPABILITY_CONTRACTS:
            msg = "a consumer reads a capability with Gold"
            raise ValueError(msg)


_CONSUMERS: dict[str, Consumer] = {}


def register(consumer: Consumer) -> Consumer:
    """Register ``consumer`` (idempotent by name; a second one of that name replaces it)."""
    _CONSUMERS[consumer.name] = consumer
    return consumer


def unregister(name: str) -> None:
    _CONSUMERS.pop(name, None)


def consumers_of(capability: Capability) -> list[Consumer]:
    return [c for _, c in sorted(_CONSUMERS.items()) if c.capability is capability]


@dataclass(frozen=True)
class ConsumerResult:
    name: str
    compared: int
    differing: int
    fields: tuple[str, ...] = ()
    """The field names that differ (``(missing)`` and ``(extra)`` for an output on one side
    only): for the log, never stored with a value."""
    error: str | None = None


def _canonical(value: JsonValue) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compare(name: str, legacy: Outputs, gold: Outputs) -> ConsumerResult:
    """Output by output: counts and the names of the fields that differ."""
    keys = sorted(set(legacy) | set(gold))
    differing = 0
    fields: set[str] = set()
    for key in keys:
        left, right = legacy.get(key), gold.get(key)
        if left is None or right is None:
            differing += 1
            fields.add("(missing)" if right is None else "(extra)")
            continue
        names = {
            n for n in set(left) | set(right) if _canonical(left.get(n)) != _canonical(right.get(n))
        }
        if names:
            differing += 1
            fields.update(names)
    return ConsumerResult(
        name=name, compared=len(keys), differing=differing, fields=tuple(sorted(fields))
    )


@dataclass
class StoredGold:
    """The capability's stored Gold records (system scope), every page."""

    capability: Capability
    sessions: Sessions

    async def records(self, dataset: str) -> list[ContractModel]:
        ref = f"gold.{self.capability.value}.{dataset}"
        reader = DatasetReader(self.capability, [DatasetInput(dataset=ref)])
        found: list[ContractModel] = []
        after: PageCursor | None = None
        async with self.sessions() as session, session.begin():
            while True:
                page = await reader.read(session, ref, after=after, limit=MAX_PAGE)
                found.extend(r.record for r in page.records)
                if page.next is None:
                    return found
                after = page.next


@dataclass
class CandidateGold:
    """The records a candidate emitted in its tick, by dataset name; never stored."""

    by_dataset: dict[str, list[ContractModel]] = field(default_factory=dict)

    async def records(self, dataset: str) -> list[ContractModel]:
        return list(self.by_dataset.get(dataset, ()))


MAX_CANDIDATE_TICKS: Final = 1000
"""A candidate's bootstrap ends within this many ticks (50 million records at 5,000 a tick
per source), or the run fails."""


async def candidate_gold(
    notebook: GoldNotebook,
    sessions: Sessions,
    settings: GoldSettings,
) -> CandidateGold | None:
    """``notebook`` in a fresh kernel (no lease, no host) over PROD Silver, its records kept
    in memory; ``None`` when a tick did not run through or a read was refused. An input
    that reads ``changes`` starts without a watermark, so the candidate bootstraps in
    chunks like a restarted runtime (ND11a), one tick per chunk; the last record of each
    key wins. Any other error (a broken protocol) fails the candidate, nothing else."""
    from vibesoar_worker.kernels.process import KernelProcess, KernelStartError
    from vibesoar_worker.kernels.settings import KernelSettings

    marks: dict[InputKey, Mark] = {}
    kept: dict[tuple[str, str], PreparedRecord] = {}
    process = KernelProcess(notebook.spec, KernelSettings())
    try:
        await process.start()
        for _ in range(MAX_CANDIDATE_TICKS):
            port = GoldPort(
                capability=notebook.capability,
                notebook_id=notebook.spec.notebook_id,
                version=notebook.version,
                meta=notebook.meta,
                sessions=sessions,
                max_input_records=settings.max_input_records,
                marks=dict(marks),
                chunk_records=settings.chunk_records,
            )
            done = await process.tick(
                TickRequest(TickOperation.SCHEDULE), port, settings.tick_timeout_seconds
            )
            if done.error is not None or port.failed is not None:
                return None
            for record in latest(port.prepared):
                kept[(record.target.name, record.key)] = record
            marks.update(port.proposed)
            if not port.more:
                break
        else:
            log.warning("gold.candidate_failed", error="bootstrap_too_long")
            return None
    except (KernelStartError, TimeoutError, OSError) as error:
        log.warning("gold.candidate_failed", error=type(error).__name__)
        return None
    except Exception as error:
        log.warning("gold.candidate_failed", error=type(error).__name__)
        return None
    finally:
        await process.close()
    view = CandidateGold()
    for record in kept.values():
        view.by_dataset.setdefault(record.target.name, []).append(record.valid.record)
    return view


class EquivalenceJob(ContractModel):
    """The args the API queues (``vibesoar_api.notebooks.switch.start_equivalence``)."""

    run_id: Uuid
    capability: Capability
    gold_version: int = Field(ge=1)
    requested_by: UserId
    started_at: AwareDatetime
    justification: Justification


@dataclass(frozen=True)
class RunResult:
    status: EquivalenceRunStatus
    consumers: tuple[str, ...]
    compared: int
    differing: int
    differing_consumers: tuple[str, ...]
    code: str | None = None


async def _gold_versions(
    session: AsyncSession, capability: Capability
) -> list[tuple[int, FlowVersionStatus, str, str]]:
    rows = await session.execute(
        select(
            db.FlowVersion.version,
            db.FlowVersion.status,
            db.FlowVersion.commit_sha,
            db.FlowVersion.notebook_sha256,
        )
        .join(db.Flow, db.Flow.id == db.FlowVersion.flow_id)
        .where(
            db.Flow.capability_id == capability,
            db.Flow.notebook_stem == GOLD_STEM,
            db.Flow.notebook_kind == NotebookKind.GOLD,
        )
    )
    return [(v, s, c, d) for v, s, c, d in rows]


async def stored_is_version(
    session: AsyncSession, capability: Capability, version: int, digest: str
) -> bool:
    """The stored Gold is ``version``'s (hash ``digest``), its recompute complete."""
    mark = await session.get(db.GoldCommitMark, capability)
    return (
        mark is not None
        and mark.notebook_version == version
        and mark.notebook_sha256 == digest
        and mark.caught_up_at is not None
    )


async def _wait_stored(
    sessions: Sessions, capability: Capability, version: int, settings: GoldSettings
) -> str | None:
    """Wait until the stored Gold is the PROD ``version``'s; the failure code otherwise
    (:data:`VERSION_MISMATCH` when the version was rolled back or replaced while waiting)."""
    deadline = time.monotonic() + settings.equivalence_wait_seconds
    while True:
        async with sessions() as session, session.begin():
            versions = await _gold_versions(session, capability)
            found = next((v for v in versions if v[0] == version), None)
            if found is None or found[1] not in IN_PROD_STATUSES:
                return VERSION_MISMATCH
            if await stored_is_version(session, capability, version, found[3]):
                return None
        if time.monotonic() >= deadline:
            return GOLD_NOT_CURRENT
        await asyncio.sleep(settings.poll_seconds)


Loader = Callable[[str, int, str, str], Awaitable[GoldNotebook | None]]
"""``(notebook id, version, commit, SHA-256)`` to the Gold notebook, or ``None``."""


def repository_loader(repository: ContentRepository | None) -> Loader:
    """Reads a Gold version at its commit with its hash checked (``notebook_at``)."""
    read = repository_reader(repository)

    async def load(notebook_id: str, version: int, commit: str, digest: str) -> GoldNotebook | None:
        try:
            data = await read(notebook_id, commit, digest)
            if sha256(data) != digest:
                raise CatalogError("hash_mismatch")
            return GoldNotebook.load(notebook_id, version, data)
        except CatalogError as error:
            log.warning("gold.candidate_refused", notebook_id=notebook_id, code=error.code)
            return None

    return load


async def evaluate(
    job: EquivalenceJob,
    sessions: Sessions,
    load: Loader,
    *,
    settings: GoldSettings | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> RunResult:
    """Compute the run's result (nothing written)."""
    use = settings or GoldSettings()
    capability = job.capability
    consumers = consumers_of(capability)[:MAX_CONSUMERS]
    names = tuple(c.name for c in consumers)
    async with sessions() as session, session.begin():
        versions = await _gold_versions(session, capability)
    found = next((v for v in versions if v[0] == job.gold_version), None)
    gold: GoldView
    if found is None or not (found[1] in IN_PROD_STATUSES or found[1] is FlowVersionStatus.IN_TEST):
        return RunResult(EquivalenceRunStatus.FAILED, names, 0, 0, (), VERSION_MISMATCH)
    if not consumers:
        return RunResult(EquivalenceRunStatus.FAILED, (), 0, 0, (), NO_CONSUMER)
    if found[1] in IN_PROD_STATUSES:
        code = await _wait_stored(sessions, capability, found[0], use)
        if code is not None:
            log.info("gold.equivalence_waited", run_id=job.run_id, code=code)
            return RunResult(EquivalenceRunStatus.FAILED, names, 0, 0, (), code)
        gold = StoredGold(capability, sessions)
    else:
        notebook = await load(f"{capability.value}/{GOLD_STEM}", found[0], found[2], found[3])
        candidate = None if notebook is None else await candidate_gold(notebook, sessions, use)
        if candidate is None:
            return RunResult(EquivalenceRunStatus.FAILED, names, 0, 0, (), CANDIDATE_FAILED)
        gold = candidate
    context = EquivalenceContext(capability=capability, sessions=sessions, gold=gold, now=now())
    results = [await _one(consumer, context) for consumer in consumers]
    compared = sum(r.compared for r in results)
    differing = sum(r.differing for r in results)
    differing_consumers = tuple(r.name for r in results if r.differing or r.error)
    for result in results:
        log.info(
            "gold.equivalence_consumer",
            run_id=job.run_id,
            consumer=result.name,
            compared=result.compared,
            differing=result.differing,
            fields=list(result.fields)[:50],
            error=result.error,
        )
    passed = compared > 0 and differing == 0 and not differing_consumers
    return RunResult(
        EquivalenceRunStatus.PASSED if passed else EquivalenceRunStatus.FAILED,
        names,
        compared,
        differing,
        differing_consumers,
    )


async def _one(consumer: Consumer, context: EquivalenceContext) -> ConsumerResult:
    """One consumer's comparison; a consumer that fails differs, and the run goes on."""
    try:
        legacy = await consumer.legacy(context)
        gold = await consumer.gold(context)
    except Exception as error:
        return ConsumerResult(consumer.name, 0, 0, error=type(error).__name__)
    return compare(consumer.name, legacy, gold)


async def record(
    sessions: Sessions,
    job: EquivalenceJob,
    result: RunResult,
    ended_at: datetime,
) -> bool:
    """The finished run's row; ``False`` when the job's row was already written."""
    values: dict[str, object] = {
        "id": job.run_id,
        "capability": job.capability,
        "gold_version": job.gold_version,
        "requested_by": job.requested_by,
        "justification": job.justification,
        "started_at": job.started_at,
        "ended_at": max(ended_at, job.started_at),
        "status": result.status,
        "consumers": list(result.consumers),
        "compared": result.compared,
        "differing": result.differing,
        "differing_consumers": list(result.differing_consumers),
        "code": result.code,
    }
    statement = (
        insert(db.GoldEquivalenceRunRow)
        .values(values)
        .on_conflict_do_nothing(index_elements=["id"])
        .returning(db.GoldEquivalenceRunRow.id)
    )
    async with sessions() as session, session.begin():
        inserted = (await session.execute(statement)).first()
    return inserted is not None


async def run_equivalence(
    job: EquivalenceJob,
    sessions: Sessions,
    load: Loader,
    *,
    settings: GoldSettings | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> RunResult:
    """Evaluate ``job`` and write its row (once)."""
    started = time.monotonic()
    result = await evaluate(job, sessions, load, settings=settings, now=now)
    written = await record(sessions, job, result, now())
    log.info(
        "gold.equivalence_run",
        run_id=job.run_id,
        capability=job.capability.value,
        gold_version=job.gold_version,
        status=result.status.value,
        compared=result.compared,
        differing=result.differing,
        code=result.code,
        written=written,
        seconds=round(time.monotonic() - started, 3),
    )
    return result


def parse_job(args: Mapping[str, JsonValue]) -> EquivalenceJob | None:
    try:
        return EquivalenceJob.model_validate(dict(args))
    except ValidationError:
        log.warning("gold.equivalence_job_rejected")
        return None


__all__ = [
    "GOLD_NOT_CURRENT",
    "CandidateGold",
    "Consumer",
    "ConsumerResult",
    "EquivalenceContext",
    "EquivalenceJob",
    "GoldView",
    "Outputs",
    "RunResult",
    "StoredGold",
    "candidate_gold",
    "compare",
    "consumers_of",
    "evaluate",
    "parse_job",
    "record",
    "register",
    "repository_loader",
    "run_equivalence",
    "stored_is_version",
    "unregister",
]
