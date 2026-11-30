"""Configuration as versioned content, RBAC first (CF-020, ADR 0017): versions from git,
validation, TEST with a justification, owner approval, four-eyes promotion, degraded
and the bounded rollback, the baseline on first start and break-glass. See ``README.md``."""

from vibesoar_api.config.routes import install as setup
from vibesoar_api.config.routes import router

__all__ = ["router", "setup"]
