"""``VIBESOAR_KERNELS_*``: the kernel host's switch and limits (NB-014).

The host is behind ``VIBESOAR_KERNELS_ENABLED`` (default ``false``): with the default,
nothing in the worker starts a kernel, takes a lease or serves a kernel call (wave J1
changes no runtime behaviour). NB-021 turns it on together with
``VIBESOAR_CONNECTOR_SOURCE=notebooks``.

The defaults come from ADR 0021 section 4, ND6 and NB-003's measurements
(``docs/notebooks/kernel-measurements.md``):

- ``memory_mb`` 512: the kernel's ``RLIMIT_AS``. A measured kernel's virtual size was
  235 MiB after 50 ticks of 500 items, its RSS 59 MiB at most;
- ``rss_limit_mb`` 256: the host kills a kernel above this resident size (about four
  times the measured 59 MiB, half the address space): a notebook that keeps state
  across ticks shows here long before ``RLIMIT_AS`` stops it;
- ``cpu_seconds`` 3600: the kernel's own CPU budget for its whole life (``RLIMIT_CPU``).
  A measured kernel used 5.6 CPU seconds per hour at a 500-item page every 5 s, so the
  run mode's 95 s would kill it after about 17 h; 3600 s lasts the 24 h restart with
  ample room, and the host times each tick itself;
- ``restart_hours`` 24, ``idle_minutes`` 15, ``queue`` 4: ADR 0021 section 4 and the
  contract's defaults (``vibesoar_contracts.notebooks``);
- ``heartbeat_seconds`` 3: well under the lease's 15 s TTL (``kernel_leases``), so one
  slow heartbeat never loses a lease.

A tick's timeout is the caller's; the intake passes today's read timeout
(``VIBESOAR_SIGNALS_READ_TIMEOUT_SECONDS``, :func:`intake_tick_timeout`).
"""

from typing import Final

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_contracts.notebooks import (
    DEFAULT_IDLE_MINUTES,
    DEFAULT_QUEUE,
    DEFAULT_RESTART_HOURS,
    MISSED_TICKS_LIMIT,
)

MISSED_TICKS: Final = MISSED_TICKS_LIMIT
"""Ticks in a row a kernel may miss before it is killed and started again (ADR 0021)."""


class KernelSettings(BaseSettings):
    """``VIBESOAR_KERNELS_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_KERNELS_", env_file=".env", extra="ignore", frozen=True
    )

    enabled: bool = False
    """The switch. ``false`` (default): no kernel, no lease, no kernel call served."""
    memory_mb: int = Field(default=512, ge=256, le=16384)
    rss_limit_mb: int = Field(default=256, ge=64, le=16384)
    cpu_seconds: int = Field(default=3600, ge=60, le=86400)
    restart_hours: int = Field(default=DEFAULT_RESTART_HOURS, ge=1, le=168)
    idle_minutes: int = Field(default=DEFAULT_IDLE_MINUTES, ge=1, le=1440)
    queue: int = Field(default=DEFAULT_QUEUE, ge=1, le=64)
    """Calls that may wait for one kernel; beyond them a call fails ``kernel_busy``."""
    poll_seconds: float = Field(default=5.0, gt=0, le=300)
    """How often the host reads its catalog (versions, stops) and checks its kernels."""
    heartbeat_seconds: float = Field(default=3.0, gt=0, le=5)
    start_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    """From the process start until the kernel waits for its first tick."""
    stop_seconds: float = Field(default=2.0, gt=0, le=60)
    """How long a kernel told ``stop`` may take before it is killed."""
    backoff_seconds: float = Field(default=1.0, gt=0, le=60)
    backoff_max_seconds: float = Field(default=60.0, gt=0, le=3600)
    tick_timeout_seconds: float = Field(default=20.0, gt=0, le=600)
    """A tick whose caller names no timeout (Gold, the stack's checks)."""
    process_instance: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_.:-]{0,127}$")
    """This process as a lease holder; default ``worker:<host>:<pid>:<random>``."""

    @property
    def memory_bytes(self) -> int:
        return self.memory_mb * 1024 * 1024

    @property
    def rss_limit_bytes(self) -> int:
        return self.rss_limit_mb * 1024 * 1024


def intake_tick_timeout() -> float:
    """Today's fetch timeout of the signal intake, the timeout of an intake tick."""
    from vibesoar_worker.signals.intake import IntakeSettings

    return IntakeSettings().read_timeout_seconds
