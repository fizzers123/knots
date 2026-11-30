"""Signals and sources (KN-013): intake, store, metrics, simulator backfill.

Importing this package registers the tasks ``vibesoar.signals.poll`` and
``vibesoar.signals.ingest_reported``. See ``README.md``.
"""

from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake, SourceReport
from vibesoar_worker.signals.tasks import POLL_TASK, REPORTED_TASK, poll_signals

__all__ = [
    "POLL_TASK",
    "REPORTED_TASK",
    "IntakeSettings",
    "SignalIntake",
    "SourceReport",
    "poll_signals",
]
