"""KNOTS Simple UEBA (VS-025, SM-010): peer groups, an explainable insider-risk score
decided by the decision flow ``simple-ueba`` (or the KNOTS default), overlay import.

Importing this package registers the ``vibesoar.ueba.score_users`` tasks;
``decision_spec`` registers the decision point ``ueba_user_risk``. See ``README.md`` for
the factors, weights, the decision and the HR need-to-know rule.
"""

from vibesoar_worker.ueba.collect import Collector, DirectoryUnavailableError, UebaSources
from vibesoar_worker.ueba.models import (
    RESTRICTED_ATTRIBUTE,
    UEBA_ATTRIBUTE,
    Factor,
    Mode,
    RestrictedUeba,
    ScoredUser,
    UebaScore,
)
from vibesoar_worker.ueba.overlay import OverlayImporter, OverlayProviderError
from vibesoar_worker.ueba.restricted import HR_GRANT, may_read, redact_attributes
from vibesoar_worker.ueba.scoring import score_all, score_user
from vibesoar_worker.ueba.service import RunSummary, UebaService, resolve_provider
from vibesoar_worker.ueba.store import store_score
from vibesoar_worker.ueba.tasks import TASK_NAME, defer_run, score_users, score_users_hourly

__all__ = [
    "HR_GRANT",
    "RESTRICTED_ATTRIBUTE",
    "TASK_NAME",
    "UEBA_ATTRIBUTE",
    "Collector",
    "DirectoryUnavailableError",
    "Factor",
    "Mode",
    "OverlayImporter",
    "OverlayProviderError",
    "RestrictedUeba",
    "RunSummary",
    "ScoredUser",
    "UebaScore",
    "UebaService",
    "UebaSources",
    "defer_run",
    "may_read",
    "redact_attributes",
    "resolve_provider",
    "score_all",
    "score_user",
    "score_users",
    "score_users_hourly",
    "store_score",
]
