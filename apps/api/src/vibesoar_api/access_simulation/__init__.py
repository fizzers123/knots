"""Impact report read counts and the simulation of one person's access (CF-022, ADR 0017
section 3). ``compute_impact`` is what ``vibesoar_api.config`` computes its impact report
with; ``impact_for`` is the report as a caller reads it. See ``README.md``."""

from vibesoar_api.access_simulation.routes import install as setup
from vibesoar_api.access_simulation.routes import router
from vibesoar_api.access_simulation.service import compute_impact, impact_for

__all__ = ["compute_impact", "impact_for", "router", "setup"]
