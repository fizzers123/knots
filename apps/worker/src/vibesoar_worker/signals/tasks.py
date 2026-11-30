"""Procrastinate tasks: poll the sources, take reports handed over by the portal, purge.

``vibesoar.signals.poll`` runs every five seconds (lock and queueing lock, so polls never
overlap or pile up). ``vibesoar.signals.ingest_reported`` takes one staff report the API
queued (``vibesoar_api.signals.intake``, used by KN-015) and stores it as a signal of
``portal`` or ``report-phishing``, linked to the work item the portal created. The job
arguments are validated here, at the queue boundary (NFR-11). ``vibesoar.signals.purge``
runs daily at 03:17 and deletes unlinked signals older than the retention (``retention``).
``vibesoar.signals.phishing_triage_notes`` runs every ten seconds and writes the system
note of each recorded phishing triage verdict (``phishing_triage``, SM-014).

Bronze (LY-011): the daily purge also purges Bronze (``retention.purge_bronze``).
``vibesoar.layers.seal`` runs hourly at minute 7 and seals the hour before last per
source (and any earlier hour of the retention left unsealed), ``vibesoar.layers.partitions``
runs daily at 00:41 and creates the partitions 7 days ahead. Each task has its lock and
queueing lock, so runs never overlap or pile up.
"""

import json
from datetime import UTC, datetime
from typing import Literal

import structlog
from pydantic import Field, JsonValue, TypeAdapter, ValidationError

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.ids import TicketId
from vibesoar_worker.app import app
from vibesoar_worker.layers.tasks import loader as layers_loader
from vibesoar_worker.signals import metrics, phishing_triage, retention, runtime
from vibesoar_worker.signals.intake import SourceReport

POLL_TASK = "vibesoar.signals.poll"
REPORTED_TASK = "vibesoar.signals.ingest_reported"
QUEUE = "signals"
CRON = "* * * * * */5"
LOCK = "signals-poll"
PURGE_TASK = "vibesoar.signals.purge"
PURGE_CRON = "17 3 * * *"
PURGE_LOCK = "signals-purge"
TRIAGE_NOTES_TASK = "vibesoar.signals.phishing_triage_notes"
TRIAGE_NOTES_CRON = "* * * * * */10"
TRIAGE_NOTES_LOCK = "signals-phishing-triage-notes"
LAYERS_QUEUE = "layers"
SEAL_TASK = "vibesoar.layers.seal"
SEAL_CRON = "7 * * * *"
SEAL_LOCK = "layers-seal"
PARTITIONS_TASK = "vibesoar.layers.partitions"
PARTITIONS_CRON = "41 0 * * *"
PARTITIONS_LOCK = "layers-partitions"
MAX_REPORT_BYTES = 16 * 1024

log = structlog.get_logger("vibesoar.signals")
_PAYLOAD: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])


class ReportedItem(ContractModel):
    """The job of ``ingest_reported``: one item, in the source's raw shape."""

    source_id: Literal["portal", "report-phishing"]
    ticket_id: TicketId
    item_id: str = Field(pattern=r"^[A-Za-z0-9._:@<>+=-]{1,200}$")
    kind: Literal["portal_report", "reported_mail"]
    payload: str = Field(min_length=2, max_length=MAX_REPORT_BYTES)


@app.periodic(cron=CRON, periodic_id="signals-poll", queueing_lock=LOCK)
@app.task(name=POLL_TASK, queue=QUEUE, lock=LOCK)
async def poll_signals(timestamp: int) -> None:
    intake = await runtime.get_intake()
    await intake.poll_once()


@app.periodic(cron=PURGE_CRON, periodic_id="signals-purge", queueing_lock=PURGE_LOCK)
@app.task(name=PURGE_TASK, queue=QUEUE, lock=PURGE_LOCK)
async def purge_signals(timestamp: int) -> None:
    """``timestamp`` is the schedule slot, unused: the cutoff is always relative to now."""
    del timestamp
    intake = await runtime.get_intake()
    await retention.purge_unlinked(intake.sessions, now=datetime.now(UTC))
    adapter = (await layers_loader().refresh()).adapter
    gaps = adapter if isinstance(adapter, retention.GapRecorder) else None
    await retention.purge_bronze(intake.sessions, gaps=gaps)


@app.periodic(cron=SEAL_CRON, periodic_id="layers-seal", queueing_lock=SEAL_LOCK)
@app.task(name=SEAL_TASK, queue=LAYERS_QUEUE, lock=SEAL_LOCK)
async def seal_bronze(timestamp: int) -> None:
    """``timestamp`` is the schedule slot, unused: the hours are always relative to now."""
    del timestamp
    intake = await runtime.get_intake()
    await retention.seal_due(intake.sessions, now=datetime.now(UTC))


@app.periodic(cron=PARTITIONS_CRON, periodic_id="layers-partitions", queueing_lock=PARTITIONS_LOCK)
@app.task(name=PARTITIONS_TASK, queue=LAYERS_QUEUE, lock=PARTITIONS_LOCK)
async def bronze_partitions(timestamp: int) -> None:
    del timestamp
    intake = await runtime.get_intake()
    await retention.ensure_bronze_partitions(intake.sessions)


@app.periodic(
    cron=TRIAGE_NOTES_CRON,
    periodic_id="signals-phishing-triage-notes",
    queueing_lock=TRIAGE_NOTES_LOCK,
)
@app.task(name=TRIAGE_NOTES_TASK, queue=QUEUE, lock=TRIAGE_NOTES_LOCK)
async def phishing_triage_notes(timestamp: int) -> None:
    """``timestamp`` is the schedule slot, unused: the window is always relative to now."""
    del timestamp
    intake = await runtime.get_intake()
    await phishing_triage.write_notes(intake.sessions, datetime.now(UTC))


async def ingest_reported_item(item: ReportedItem) -> SourceReport:
    intake = await runtime.get_intake()
    payload = _PAYLOAD.validate_python(json.loads(item.payload))
    now = datetime.now(UTC)
    event = ConnectorEvent(
        id=f"{item.source_id}:{item.item_id}", kind=item.kind, occurred_at=now, payload=payload
    )
    return await intake.ingest(
        item.source_id, [event], received_at=lambda _e: now, link_ticket_id=item.ticket_id
    )


@app.task(name=REPORTED_TASK, queue=QUEUE)
async def ingest_reported(
    source_id: str, ticket_id: str, item_id: str, kind: str, payload: str
) -> None:
    """A job that does not validate is counted and dropped, never retried; its content
    is not logged."""
    try:
        item = ReportedItem.model_validate(
            {
                "source_id": source_id,
                "ticket_id": ticket_id,
                "item_id": item_id,
                "kind": kind,
                "payload": payload,
            }
        )
        await ingest_reported_item(item)
    except (ValidationError, ValueError, RecursionError):
        label = source_id if source_id in ("portal", "report-phishing") else "unknown"
        metrics.REJECTED.labels(label, "schema").inc()
        log.warning("reported item rejected", source=label)
