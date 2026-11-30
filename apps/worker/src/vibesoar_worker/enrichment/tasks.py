"""Procrastinate tasks: enrich one ticket, and a periodic sweep for tickets without sections."""

import structlog
from pydantic import Field

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import ContextSectionKind
from vibesoar_contracts.ids import EntityId, TicketId
from vibesoar_worker.app import app
from vibesoar_worker.enrichment import runtime, store

log = structlog.get_logger("vibesoar.enrichment")

TASK_NAME = "vibesoar.enrichment.enrich_ticket"
"""Stable name: detection (VS-020) and the API defer it by name on ticket creation."""
SWEEP_TASK_NAME = "vibesoar.enrichment.sweep"
QUEUE = "enrichment"
SWEEP_CRON = "* * * * * */10"
"""Every 10 seconds (the 6th column is seconds), so a ticket created without a deferral
still has its sections within 15 seconds."""
SWEEP_PERIODIC_ID = "enrichment-sweep"


class EnrichJob(ContractModel):
    """The job payload, validated when it comes off the queue."""

    ticket_id: TicketId
    entity_ids: list[EntityId] = Field(default_factory=list, max_length=50)
    kinds: list[ContextSectionKind] | None = Field(default=None, min_length=1, max_length=7)


@app.task(name=TASK_NAME, queue=QUEUE)
async def enrich_ticket(
    ticket_id: str, entity_ids: list[str] | None = None, kinds: list[str] | None = None
) -> None:
    job = EnrichJob.model_validate(
        {"ticket_id": ticket_id, "entity_ids": entity_ids or [], "kinds": kinds}
    )
    service = await runtime.get_service()
    await service.enrich(job.ticket_id, entity_ids=job.entity_ids, kinds=job.kinds)


async def defer_enrichment(
    ticket_id: str,
    *,
    entity_ids: list[str] | None = None,
    kinds: list[ContextSectionKind] | None = None,
) -> int:
    """Queue an enrichment. The per-ticket lock runs enrichments of one ticket one at a time.

    Returns the job id. The payload is validated before it is queued.
    """
    job = EnrichJob(ticket_id=ticket_id, entity_ids=entity_ids or [], kinds=kinds)
    return await enrich_ticket.configure(lock=store.lock_for(job.ticket_id)).defer_async(
        ticket_id=job.ticket_id,
        entity_ids=list(job.entity_ids),
        kinds=[kind.value for kind in job.kinds] if job.kinds is not None else None,
    )


async def run_sweep() -> int:
    """Queue enrichment for every ticket that needs it. Returns how many were queued."""
    config = runtime.settings()
    service = await runtime.get_service()
    items = await service.sweep_candidates(
        task_name=TASK_NAME,
        max_age=config.max_age,
        retry_degraded_after=config.retry_degraded_after,
        limit=config.enrichment_sweep_limit,
    )
    for item in items:
        await defer_enrichment(
            item.ticket_id, kinds=list(item.kinds) if item.kinds is not None else None
        )
    if items:
        log.info("enrichment.sweep_queued", count=len(items))
    return len(items)


@app.periodic(cron=SWEEP_CRON, periodic_id=SWEEP_PERIODIC_ID)
@app.task(name=SWEEP_TASK_NAME, queue=QUEUE, queueing_lock=SWEEP_TASK_NAME)
async def sweep_enrichment(timestamp: int) -> None:
    """The periodic sweep. ``timestamp`` is the schedule slot, unused: the sweep always looks
    at the current state."""
    del timestamp
    await run_sweep()
