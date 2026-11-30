"""The notebook life cycle (NB-015, ADR 0021, ND16): sync of ``capabilities/``, deploy to
TEST, owner approval, the gate per kind, four-eyes promotion, degraded and the bounded
rollback, the source stop and resume, the capability switch and its equivalence runs,
evidence, the baseline on first start and break-glass. See ``README.md``."""

from vibesoar_api.notebooks.routes import install as setup
from vibesoar_api.notebooks.routes import router

__all__ = ["router", "setup"]
