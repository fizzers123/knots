"""The SOC's suppressions in the worker (FT-030 step 2b, ADR 0025): the sweep and the
review trigger. The matching itself is ``vibesoar_worker.detection.suppressions`` (step 2a).

Importing this package registers the periodic task ``vibesoar.suppressions.sweep`` (every
minute): lapse, expiry, the three-day reminder, suspension when the guardrails narrowed,
the daily digests, the volume and true-positive reviews, and the ``detection`` shadow
evaluation. The detection paths call :func:`review_on_true_positive` in the transaction
that opens or joins a ``high`` or ``critical`` incident, so a review suspends at once (Q3).
See ``README.md`` in this folder.
"""

from vibesoar_worker.suppressions.review import review_on_true_positive, suspend_for_review
from vibesoar_worker.suppressions.settings import SUPPRESSIONS_DISABLED, readiness_warnings
from vibesoar_worker.suppressions.sweep import SweepReport, sweep
from vibesoar_worker.suppressions.tasks import QUEUE, TASK_NAME, run_sweep, sweep_suppressions

__all__ = [
    "QUEUE",
    "SUPPRESSIONS_DISABLED",
    "TASK_NAME",
    "SweepReport",
    "readiness_warnings",
    "review_on_true_positive",
    "run_sweep",
    "suspend_for_review",
    "sweep",
    "sweep_suppressions",
]
