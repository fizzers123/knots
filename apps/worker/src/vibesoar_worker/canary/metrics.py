"""Prometheus metrics of canaries (NFR-15). Labels: subject kind, subject id (flow or
rule ids from the catalog), trigger and status only."""

from prometheus_client import Counter, Gauge

from vibesoar_contracts.content_tests import CanaryRun, CanaryRunStatus

RUNS = Counter(
    "vibesoar_canary_runs_total",
    "Finished canary runs.",
    ["subject", "subject_id", "trigger", "status"],
)
LAST_PASSED = Gauge(
    "vibesoar_canary_last_passed_timestamp_seconds",
    "When a canary of the subject last passed.",
    ["subject", "subject_id"],
)
DEGRADED = Counter(
    "vibesoar_canary_degraded_total",
    "Flow versions marked degraded by a failing canary.",
    ["flow_id"],
)


def record(run: CanaryRun, *, degraded: bool) -> None:
    subject, subject_id = (
        ("flow", run.flow_id) if run.flow_id is not None else ("automation", run.automation_id)
    )
    label = subject_id or "unknown"
    RUNS.labels(subject, label, run.trigger.value, run.status.value).inc()
    if run.status is CanaryRunStatus.PASSED and run.ended_at is not None:
        LAST_PASSED.labels(subject, label).set(run.ended_at.timestamp())
    if degraded and run.flow_id is not None:
        DEGRADED.labels(run.flow_id).inc()
