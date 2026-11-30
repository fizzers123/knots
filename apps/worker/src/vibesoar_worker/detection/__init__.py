"""Detection intake and correlation (VS-020).

Importing this package registers the periodic task ``vibesoar.detection.poll``.
"""

from vibesoar_worker.detection.models import (
    BUILTIN,
    Alert,
    AlertSeverity,
    IngestAction,
    IngestOutcome,
    PollReport,
)
from vibesoar_worker.detection.normalize import AlertRejectedError, normalize
from vibesoar_worker.detection.routing import RoutingTable, default_routing, load_routing
from vibesoar_worker.detection.service import DetectionService, DetectionSettings
from vibesoar_worker.detection.sigma import SigmaRule, SigmaRunner, load_rules, packaged_rules
from vibesoar_worker.detection.store import SYSTEM_ACTOR_ID
from vibesoar_worker.detection.tasks import TASK_NAME, poll_detection

__all__ = [
    "BUILTIN",
    "SYSTEM_ACTOR_ID",
    "TASK_NAME",
    "Alert",
    "AlertRejectedError",
    "AlertSeverity",
    "DetectionService",
    "DetectionSettings",
    "IngestAction",
    "IngestOutcome",
    "PollReport",
    "RoutingTable",
    "SigmaRule",
    "SigmaRunner",
    "default_routing",
    "load_routing",
    "load_rules",
    "normalize",
    "packaged_rules",
    "poll_detection",
]
