"""Enrichment: fill a ticket's seven context sections from the connectors (VS-021).

Importing this package registers the ``vibesoar.enrichment.enrich_ticket`` task and the
periodic ``vibesoar.enrichment.sweep``. See ``README.md`` in this folder.
"""

from vibesoar_worker.enrichment.pipeline import (
    ENRICHED_TYPES,
    EnrichmentReport,
    EnrichmentService,
    combine,
)
from vibesoar_worker.enrichment.sections import SECTIONS, Part, SectionSpec
from vibesoar_worker.enrichment.subjects import Subjects
from vibesoar_worker.enrichment.tasks import (
    QUEUE,
    SWEEP_TASK_NAME,
    TASK_NAME,
    EnrichJob,
    defer_enrichment,
    enrich_ticket,
    run_sweep,
    sweep_enrichment,
)

__all__ = [
    "ENRICHED_TYPES",
    "QUEUE",
    "SECTIONS",
    "SWEEP_TASK_NAME",
    "TASK_NAME",
    "EnrichJob",
    "EnrichmentReport",
    "EnrichmentService",
    "Part",
    "SectionSpec",
    "Subjects",
    "combine",
    "defer_enrichment",
    "enrich_ticket",
    "run_sweep",
    "sweep_enrichment",
]
