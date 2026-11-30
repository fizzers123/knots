"""When a kernel is replaced or restarted, and how long it waits first (ADR 0021 section 4).

Pure rules, on the host's clock (injected, so a test can move it 24 h):

- **Replaced** (a new process with the new spec, no wait): a new PROD version
  (``new_version``), a lower one (``rollback``), the daily restart after
  ``VIBESOAR_KERNELS_RESTART_HOURS`` (``daily``). A stop (``source_stop``) ends it.
- **Restarted after a backoff:** two missed ticks in a row (``missed_ticks``), the memory
  limit (``memory``: RSS over ``VIBESOAR_KERNELS_RSS_LIMIT_MB``, or a tick that ended in
  ``MemoryError``), an exit nobody asked for or a broken protocol (``crash``). The wait
  doubles from ``VIBESOAR_KERNELS_BACKOFF_SECONDS`` up to
  ``VIBESOAR_KERNELS_BACKOFF_MAX_SECONDS``, and starts again from the first step once the
  kernel answered a tick.

A replacement or a restart never moves a call in progress: the tick finishes or fails
on the old process first. Calls still in the queue go to the new process.
"""

from dataclasses import dataclass
from typing import Final

from vibesoar_contracts.notebooks import KernelRestartReason

BACKED_OFF: Final = frozenset(
    {KernelRestartReason.MISSED_TICKS, KernelRestartReason.MEMORY, KernelRestartReason.CRASH}
)
"""Restarts that wait for the backoff; the others start the new process at once."""
MEMORY_ERRORS: Final = frozenset({"MemoryError"})


def version_change(old: int, new: int) -> KernelRestartReason:
    return KernelRestartReason.ROLLBACK if new < old else KernelRestartReason.NEW_VERSION


def due_daily(started: float, now: float, restart_hours: int) -> bool:
    return now - started >= restart_hours * 3600


@dataclass
class Backoff:
    """Doubling waits between restarts of one kernel."""

    initial: float
    maximum: float
    failures: int = 0

    def next_wait(self) -> float:
        wait = min(self.initial * (1 << min(self.failures, 30)), self.maximum)
        self.failures += 1
        return wait

    def reset(self) -> None:
        self.failures = 0
