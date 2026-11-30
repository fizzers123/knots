"""Prometheus metrics per source (NFR-15). Labels are connector ids from the worker's
configuration and fixed reason codes, never values from a payload, so a source cannot
grow the label set."""

from collections.abc import Iterable

from prometheus_client import Counter, Gauge, Histogram

REASONS = frozenset(
    {
        "schema",
        "transport_schema",
        "too_deep",
        "record_schema",
        "contract",
        "oversize",
        "bad_time",
        "future",
        "too_old",
        "empty_title",
        "no_normaliser",
        "normaliser_error",
        "other",
    }
)
"""Rejection reasons a metric may carry; anything else is counted as ``other``."""

RECEIVED = Counter("vibesoar_signals_received_total", "Signals stored, per source.", ["source"])
DUPLICATES = Counter(
    "vibesoar_signals_duplicates_total",
    "Items a source sent again (same external id); counted, not stored twice.",
    ["source"],
)
REJECTED = Counter(
    "vibesoar_signals_rejected_total",
    "Items rejected at the boundary (malformed, oversize, bad time), per source and reason.",
    ["source", "reason"],
)
IGNORED = Counter(
    "vibesoar_signals_ignored_total",
    "Items of a source that are not signals (other event kinds).",
    ["source"],
)
CORRELATED = Counter(
    "vibesoar_signals_correlated_total",
    "Signals that became or joined a work item.",
    ["source"],
)
SUPPRESSED = Counter(
    "vibesoar_signals_suppressed_total", "Signals matched by a suppression.", ["source"]
)
FALSE_POSITIVE = Counter(
    "vibesoar_signals_false_positive_total",
    "Signals a suppression marks as known false positives.",
    ["source"],
)
REFETCHED = Counter(
    "vibesoar_signals_refetched_total",
    "Items read again that were already stored (cursor boundary, retries): not duplicates.",
    ["source"],
)
CORRELATION_ERRORS = Counter(
    "vibesoar_signals_correlation_errors_total",
    "Signals stored but not correlated because detection failed; they stay new.",
    ["source"],
)
PURGED = Counter(
    "vibesoar_signals_purged_total",
    "Unlinked signals deleted by the retention purge (VIBESOAR_SIGNALS_RETENTION_DAYS).",
)
SOURCE_ERRORS = Counter(
    "vibesoar_signal_source_errors_total",
    "Failed reads of a source (unreachable, timeout, circuit open).",
    ["source"],
)
LAG = Histogram(
    "vibesoar_signal_lag_seconds",
    "Seconds between a source seeing an item and KNOTS storing it.",
    ["source"],
    buckets=(5, 15, 30, 60, 120, 300, 600, 1800, 3600, 4 * 3600, 24 * 3600),
)
LAST_LAG = Gauge(
    "vibesoar_signal_source_lag_seconds",
    "Median lag of the last batch read from a source.",
    ["source"],
)
CANARY_IMPERSONATION = Counter(
    "vibesoar_signals_canary_impersonation_total",
    "Real signals that look like a KNOTS canary without a canary run that registered them "
    "(possible tampering, LR-1). Alert on any increase.",
    ["source"],
)
POLL_LAG = Gauge(
    "vibesoar_signal_source_poll_lag_seconds",
    "Seconds since the last successful read of a source; grows during an outage.",
    ["source"],
)
LAST_SUCCESS = Gauge(
    "vibesoar_signal_source_last_success_timestamp_seconds",
    "Unix time of the last successful read of a source.",
    ["source"],
)


def reason_label(reason: str | None) -> str:
    return reason if reason in REASONS else "other"


def observe_lags(source: str, lags: Iterable[float]) -> None:
    values = sorted(max(0.0, lag) for lag in lags)
    for value in values:
        LAG.labels(source).observe(value)
    if values:
        LAST_LAG.labels(source).set(values[len(values) // 2])
