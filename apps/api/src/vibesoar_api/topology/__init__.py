"""Admin → Topology (GP-011): the live star of connectors and sources, the totals that
show the scale and a live strip of connector calls and flow runs. Counts and ids only.
See ``README.md``."""

from vibesoar_api.topology.routes import router

__all__ = ["router"]
