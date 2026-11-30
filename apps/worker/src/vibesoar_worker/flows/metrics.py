"""File descriptors of the worker process and the flow runs' budget of them (NFR-12, NFR-15).

Every flow run opens a handful of descriptors for its duration (the channel's Unix socket,
the kernel's zmq sockets, the git read, the private directory) and must give all of them
back. :func:`fd_budget_refusal` is the guard in front of every run: when the process is
within ``reserve`` descriptors of its soft ``RLIMIT_NOFILE``, the run is refused as
``SandboxUnavailable: fd_budget`` (the intake holds that batch and reads it again,
LR-7; the worker keeps running) instead of failing somewhere inside libzmq, where
running out of descriptors aborts the whole process. Labels are fixed reason codes only.
"""

import os
import resource
from typing import Final

from prometheus_client import Counter, Gauge

FD_BUDGET: Final = "SandboxUnavailable: fd_budget"
"""The error summary of a run refused by the guard."""
_FD_DIR: Final = "/proc/self/fd"


def open_fds() -> int | None:
    """Open file descriptors of this process (``None`` where ``/proc`` is unavailable).

    The scan's own descriptor is one of the entries, and is not counted.
    """
    try:
        with os.scandir(_FD_DIR) as entries:
            return max(0, sum(1 for _ in entries) - 1)
    except OSError:
        return None


def fd_soft_limit() -> int | None:
    """The soft ``RLIMIT_NOFILE`` of this process; ``None`` if unlimited."""
    soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    return None if soft == resource.RLIM_INFINITY or soft < 0 else int(soft)


OPEN_FDS = Gauge("vibesoar_worker_open_fds", "Open file descriptors of this worker process.")
OPEN_FDS.set_function(lambda: float(open_fds() or 0))
FD_LIMIT = Gauge(
    "vibesoar_worker_fd_soft_limit", "Soft RLIMIT_NOFILE of this worker process (0: unlimited)."
)
FD_LIMIT.set_function(lambda: float(fd_soft_limit() or 0))
REFUSED = Counter(
    "vibesoar_flows_runs_refused_total",
    "Flow runs refused before they started, by reason.",
    ["reason"],
)


def fd_budget_refusal(reserve: int) -> str | None:
    """:data:`FD_BUDGET` if fewer than ``reserve`` descriptors are left below the soft
    limit (the run must not start), else ``None``. Unknown counts never refuse."""
    limit, used = fd_soft_limit(), open_fds()
    if limit is None or used is None or used + reserve < limit:
        return None
    REFUSED.labels("fd_budget").inc()
    return FD_BUDGET
