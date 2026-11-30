"""Prometheus metrics of the Silver runtime (NB-036). Labels: sources, datasets, outcomes,
codes; never a value."""

from typing import Final

from prometheus_client import Counter, Gauge

BATCHES: Final = Counter(
    "knots_silver_batches_total",
    "Batches of sealed items the Silver runtime handled, by source and outcome.",
    ["source", "outcome"],
)
RECORDS: Final = Counter(
    "knots_silver_records_total",
    "Records committed to silver_records, by source and outcome (inserted, updated, kept).",
    ["source", "outcome"],
)
REFUSED: Final = Counter(
    "knots_silver_records_refused_total",
    "Records a Silver notebook emitted that the store refused, by source, dataset and code.",
    ["source", "dataset", "code"],
)
REJECTED: Final = Counter(
    "knots_silver_items_rejected_total",
    "Items a Silver notebook rejected (silver_outcomes), by source and reason.",
    ["source", "reason"],
)
UNRECOVERABLE: Final = Counter(
    "knots_silver_items_unrecoverable_total",
    "Sealed items a queued Silver batch could not read back (a seal without its payload).",
    ["source"],
)
LAST_SUCCESS: Final = Gauge(
    "knots_silver_last_success_timestamp_seconds",
    "When the Silver runtime last committed a batch of the source.",
    ["source"],
)
CANARY_ITEMS: Final = Counter(
    "knots_silver_canary_items_total",
    "Items of a PROD batch that look like a canary (NB-037), by source and outcome: "
    "left_out (registered by a canary run, LR-1: never a Silver record) or impersonation "
    "(no registration: a real item, kept and flagged).",
    ["source", "outcome"],
)
