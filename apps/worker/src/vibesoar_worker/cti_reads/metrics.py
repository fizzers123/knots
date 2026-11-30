"""Prometheus metrics of the CTI reads (AN-050). Labels: instance ids, outcomes and reason
codes (at most 32 per read, ``stix.counts``); never a value."""

from typing import Final

from prometheus_client import Counter

READS: Final = Counter(
    "knots_cti_reads_total",
    "CTI reads recorded as cti.ingested, by instance and outcome (succeeded, failed).",
    ["instance", "outcome"],
)
OBJECTS: Final = Counter(
    "knots_cti_read_objects_total",
    "Objects of the recorded CTI reads, by instance and outcome (read, accepted, context, "
    "refused).",
    ["instance", "outcome"],
)
REFUSED: Final = Counter(
    "knots_cti_read_refused_total",
    "Objects the recorded CTI reads refused, by instance and reason code.",
    ["instance", "reason"],
)
UNRECORDED: Final = Counter(
    "knots_cti_reads_unrecorded_total",
    "CTI reads whose cti.ingested could not be written, by code (instance_not_configured, "
    "write_failed).",
    ["code"],
)

__all__ = ["OBJECTS", "READS", "REFUSED", "UNRECORDED"]
