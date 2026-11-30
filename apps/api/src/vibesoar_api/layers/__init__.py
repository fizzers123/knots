"""Admin → Layers (LY-022, ADR 0019 sections 5 and 10): the layer status, Bronze counts,
the backends, and the activation life cycle of an external backend (conformance report,
owner approval, activation, deactivation). See ``README.md``."""

from vibesoar_api.layers.routes import install as setup
from vibesoar_api.layers.routes import router

__all__ = ["router", "setup"]
