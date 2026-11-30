"""Which counts a read has, and the two places outside the Silver commit that write them
(AN-050).

- :func:`ingest_of_run`: a ``taxii-cti`` batch's counts from its Silver run (or from no run,
  for a batch that failed before one): the batch's items, its seal-refused items and its
  unrecoverable seals are the objects read; the run's prepared records are accepted, its
  ignored items context, its skips refused per reason. A run that ran through accounts for
  every object (``unaccounted`` otherwise); a failed one keeps what it counted so far.
- :func:`write_failed_batch`: a batch's final failure, in its own transaction.
- :func:`after_events_read`: the poll itself (``capability_data.runtime``'s ``events``
  tick), for a read that failed in Bronze, delivered nothing, or has no Silver runtime in
  this process to count it. Every other read is counted by Silver.

The instance and collection come from the run's parameters (the configuration the run
used, AN-038) and else from the configuration in force; without a ``taxii-cti`` instance
there is no collection to name, so nothing is written (``knots_cti_reads_unrecorded_total``).
"""

import re
from collections import Counter
from collections.abc import Callable, Mapping
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Final

import structlog
from pydantic import JsonValue, ValidationError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk.stix.counts import IngestCounts
from vibesoar_contracts.cti import CTI_CONNECTOR, READ_FAILURE_PATTERN
from vibesoar_worker.cti_reads import metrics
from vibesoar_worker.cti_reads.record import observe, write

if TYPE_CHECKING:
    from vibesoar_worker.capability_data.catalog import SilverSchedule
    from vibesoar_worker.kernels.tick import TickOutcome
    from vibesoar_worker.silver_records.batch import SilverBatch
    from vibesoar_worker.silver_records.runner import RecordRun

log = structlog.get_logger(__name__)

type Sessions = Callable[[], AbstractAsyncContextManager[AsyncSession]]

UNRECOVERABLE: Final = "unrecoverable"
"""The reason of a read's item whose seal holds no payload (never reached Silver)."""
READ_FAILED: Final = "read_failed"
"""The failure code of a read whose own code is not one."""
SILVER_NOT_RUNNING: Final = "silver_not_running"
"""A read that delivered items to a process without a Silver runtime: nothing counted them."""
NOT_CONFIGURED: Final = "instance_not_configured"
COUNTS_INVALID: Final = "counts_invalid"
WRITE_FAILED: Final = "write_failed"
_CODE: Final = re.compile(READ_FAILURE_PATTERN)


def failure_code(raw: str) -> str:
    """``raw`` when it is a code, else :data:`READ_FAILED` (never a server's text)."""
    return raw if _CODE.fullmatch(raw) else READ_FAILED


def _named(parameters: Mapping[str, JsonValue]) -> tuple[str, str] | None:
    instance, collection = parameters.get("instance_id"), parameters.get("collection_id")
    if isinstance(instance, str) and isinstance(collection, str):
        return instance, collection
    return None


def configured_collection() -> tuple[str, str] | None:
    """The instance and read collection of the ``taxii-cti`` instance in force."""
    from vibesoar_worker.cti_indicators.silver_parameters import taxii_parameters
    from vibesoar_worker.silver_records.parameters import ParametersRefusedError

    try:
        return _named(taxii_parameters())
    except ParametersRefusedError:
        return None


def _counts(
    named: tuple[str, str] | None,
    *,
    read: int,
    accepted: int,
    context: int,
    refused: Mapping[str, int],
    failed: str | None,
) -> IngestCounts | None:
    if named is None:
        metrics.UNRECORDED.labels(NOT_CONFIGURED).inc()
        log.warning("cti.read_unrecorded", code=NOT_CONFIGURED)
        return None
    try:
        return IngestCounts.of_read(
            named[0],
            named[1],
            read=read,
            accepted=accepted,
            context=context,
            refused=refused,
            failed=None if failed is None else failure_code(failed),
        )
    except ValidationError:
        metrics.UNRECORDED.labels(COUNTS_INVALID).inc()
        log.warning("cti.read_unrecorded", code=COUNTS_INVALID)
        return None


def ingest_of_run(
    batch: "SilverBatch", run: "RecordRun | None", *, failed: str | None
) -> IngestCounts | None:
    """The counts of ``batch``'s read from ``run`` (``None``: no run counted anything);
    ``None`` for a batch of another source or without a configured collection."""
    if batch.source != CTI_CONNECTOR:
        return None
    named = _named(run.parameters) if run is not None and run.parameters else None
    refused: Counter[str] = Counter(dict(batch.sealed_refused))
    if batch.unrecoverable:
        refused[UNRECOVERABLE] += batch.unrecoverable
    if run is not None:
        refused.update(run.reasons)
    return _counts(
        named or configured_collection(),
        read=len(batch.items) + batch.unrecoverable + sum(n for _, n in batch.sealed_refused),
        accepted=len(run.prepared) if run is not None else 0,
        context=run.ignored if run is not None else 0,
        refused=refused,
        failed=failed,
    )


def ingest_without_run(
    *, delivered: int, sealed_refused: tuple[tuple[str, int], ...], failed: str | None
) -> IngestCounts | None:
    """The counts of a poll no Silver run counts: ``delivered`` items nobody processed and
    the seal's refusals (a read that failed in Bronze sealed nothing: zero and its code)."""
    return _counts(
        configured_collection(),
        read=delivered + sum(n for _, n in sealed_refused),
        accepted=0,
        context=0,
        refused=dict(sealed_refused),
        failed=failed,
    )


async def _write_alone(sessions: Sessions, counts: IngestCounts, read_key: str) -> None:
    try:
        async with sessions() as session, session.begin():
            written = await write(session, counts, read_key=read_key, finished_at=datetime.now(UTC))
    except (SQLAlchemyError, OSError) as error:
        metrics.UNRECORDED.labels(WRITE_FAILED).inc()
        log.warning("cti.read_unrecorded", code=WRITE_FAILED, error=type(error).__name__)
        return
    if written:
        observe(counts)


async def write_failed_batch(
    sessions: Sessions,
    batch: "SilverBatch",
    run: "RecordRun | None",
    *,
    failed: str,
    read_key: str,
) -> None:
    """A ``taxii-cti`` batch's final failure: the last attempt's counts so far and its
    code, in a transaction of its own. Never raises."""
    counts = ingest_of_run(batch, run, failed=failed)
    if counts is not None:
        await _write_alone(sessions, counts, read_key)


async def after_events_read(
    sessions: Sessions,
    schedule: "SilverSchedule",
    started: datetime,
    outcome: "TickOutcome",
    code: str | None,
) -> None:
    """The scheduled ``events`` poll of ``schedule``'s source (a ``taxii-cti`` read only):
    its record when no Silver run will count it (a delivered poll with the Silver runtime
    running is counted by that runtime, at its commit or its final failure). Never
    raises."""
    if schedule.source != CTI_CONNECTOR:
        return
    from vibesoar_worker.silver_records import runtime as silver
    from vibesoar_worker.silver_records.readback import keys_of_summary, refused_of_summary

    delivered = len(keys_of_summary(outcome.port))
    sealed_refused = refused_of_summary(outcome.port)
    if code is None and delivered and silver.current() is not None:
        return
    failed = code if code is not None else (SILVER_NOT_RUNNING if delivered else None)
    counts = ingest_without_run(delivered=delivered, sealed_refused=sealed_refused, failed=failed)
    if counts is not None:
        await _write_alone(sessions, counts, f"poll:{schedule.source}:{started.isoformat()}")


__all__ = [
    "READ_FAILED",
    "SILVER_NOT_RUNNING",
    "UNRECOVERABLE",
    "after_events_read",
    "configured_collection",
    "failure_code",
    "ingest_of_run",
    "ingest_without_run",
    "write_failed_batch",
]
