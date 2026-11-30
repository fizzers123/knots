"""The Gold runtime's metrics (NFR-15). Labels are capabilities, dataset names and fixed
codes, never a record value."""

from typing import Final

from prometheus_client import Counter, Gauge, Histogram

TICKS: Final = Counter(
    "knots_gold_ticks_total",
    "Gold ticks by capability and outcome (written, failed, or the code of a tick that did "
    "not run).",
    ["capability", "outcome"],
)
RECORDS: Final = Counter(
    "knots_gold_records_total",
    "Gold records of committed ticks by capability, dataset and outcome (inserted, updated, "
    "unchanged).",
    ["capability", "dataset", "outcome"],
)
REFUSED: Final = Counter(
    "knots_gold_records_refused_total",
    "Gold records refused by their contract (never stored), by capability, dataset and code.",
    ["capability", "dataset", "code"],
)
LAG: Final = Histogram(
    "knots_gold_lag_seconds",
    "From the Silver change a Gold tick took up to the commit of its Gold records.",
    ["capability"],
    buckets=(0.01, 0.025, 0.05, 0.1, 0.15, 0.2, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)
LAST_SUCCESS: Final = Gauge(
    "knots_gold_last_success_timestamp_seconds",
    "When the capability's last Gold tick committed (Unix time).",
    ["capability"],
)
