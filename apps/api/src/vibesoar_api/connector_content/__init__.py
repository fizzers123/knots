"""Connectors and actions as versioned content (CN-020, ADR 0018): versions from git,
validation, TEST with a justification, scenarios and shadow queued to the worker,
owner approval, four-eyes promotion, degraded and the bounded rollback, the emergency
stop and resume, evidence, the baseline on first start and break-glass. See ``README.md``."""

from vibesoar_api.connector_content.routes import install as setup
from vibesoar_api.connector_content.routes import router

__all__ = ["router", "setup"]
