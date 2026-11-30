"""Canaries (LIVE LV-013, ADR 0015): canary runs, the canary overview and the rollback
of a degraded flow version. The canaries themselves run in the worker
(``vibesoar_worker.canary``). See ``README.md``."""

from vibesoar_api.canary.routes import install as setup
from vibesoar_api.canary.routes import router

__all__ = ["router", "setup"]
