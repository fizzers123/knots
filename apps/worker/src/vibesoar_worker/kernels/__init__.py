"""The kernel host (ND6, NB-014): long-lived sandboxed kernels for intake, requests and
Gold notebooks, one lease per kernel, calls through ``kernel_calls``. See ``README.md``.

Importing this package starts nothing (the worker imports every subpackage for its
tasks); a host runs only where :func:`vibesoar_worker.kernels.runtime.build_host` is
called with ``VIBESOAR_KERNELS_ENABLED=true``.
"""

from vibesoar_worker.kernels.host import KernelHost, current, install, readiness_warnings
from vibesoar_worker.kernels.settings import KernelSettings
from vibesoar_worker.kernels.spec import DirectoryCatalog, KernelCatalog, KernelSpec, StaticCatalog
from vibesoar_worker.kernels.tick import (
    Code,
    Fetched,
    PortRefusedError,
    Query,
    TickOutcome,
    TickPort,
    TickRequest,
    TickStatus,
)

__all__ = [
    "Code",
    "DirectoryCatalog",
    "Fetched",
    "KernelCatalog",
    "KernelHost",
    "KernelSettings",
    "KernelSpec",
    "PortRefusedError",
    "Query",
    "StaticCatalog",
    "TickOutcome",
    "TickPort",
    "TickRequest",
    "TickStatus",
    "current",
    "install",
    "readiness_warnings",
]
