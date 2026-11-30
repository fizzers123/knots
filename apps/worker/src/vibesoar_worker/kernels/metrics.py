"""The kernel host's metrics (NFR-15). Labels are kernel ids, kinds and fixed reason codes,
never a notebook's data."""

from typing import Final

from prometheus_client import Counter, Gauge, Histogram

RUNNING: Final = Gauge(
    "knots_kernels_running", "Long-lived kernels running in this process, by kind.", ["kind"]
)
RESTARTS: Final = Counter(
    "knots_kernel_restarts_total",
    "Kernels replaced or restarted, by kernel and reason.",
    ["kernel", "reason"],
)
TICK_SECONDS: Final = Histogram(
    "knots_kernel_tick_seconds",
    "Tick round trips of long-lived kernels (the notebook's calls included).",
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0),
)
RSS_BYTES: Final = Gauge(
    "knots_kernel_rss_bytes", "Resident memory of a long-lived kernel.", ["kernel"]
)
TICKS: Final = Counter(
    "knots_kernel_ticks_total",
    "Ticks by kind and outcome (done, failed, or the code of a tick that did not run).",
    ["kind", "outcome"],
)
