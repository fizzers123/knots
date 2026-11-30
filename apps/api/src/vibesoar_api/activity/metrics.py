"""Prometheus metrics of the outbox-to-activity consumer (NFR-15).

The consumer process serves them on ``/metrics`` when ``VIBESOAR_ACTIVITY_METRICS_PORT``
is set (``__main__``).
"""

from prometheus_client import Counter, Gauge

RETRIES = Counter(
    "vibesoar_activity_consumer_retries_total",
    "Batches the activity consumer ran again after a transient database error, per reason "
    "(deadlock, serialization, lock_timeout, connection).",
    ["reason"],
)
FAILURES = Counter(
    "vibesoar_activity_consumer_failures_total",
    "Failures the activity consumer survived: an event that could not be turned into "
    "activity (kind=event, it stays pending and is tried again) or a pass that gave up "
    "after its retries (kind=pass).",
    ["kind"],
)
LAG = Gauge(
    "vibesoar_activity_consumer_lag_seconds",
    "Age of the oldest outbox event without its activity entry; 0 when none is pending.",
)
PENDING = Gauge(
    "vibesoar_activity_consumer_pending_events",
    "Outbox events without their activity entry yet.",
)
HELD = Gauge(
    "vibesoar_activity_consumer_held_events",
    "Events that failed and wait for their next attempt (they are never skipped).",
)
