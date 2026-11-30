"""Flows (KN-014): Jupyter notebook flows for the data flow, versioned in git, deployed to
TEST and promoted to PROD by another platform admin (ADR 0011). See ``README.md``."""

from vibesoar_api.flows.routes import install as setup
from vibesoar_api.flows.routes import router

__all__ = ["router", "setup"]
