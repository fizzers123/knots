"""Sightings back to the CTI platform (ADR 0030 CT6, AN-034). See ``README.md``.

Importing it registers ``cti.publish_objects`` as a module action of the action routes
(key prefix ``cti-sighting:``), so ``decideApproval`` and the approvals inbox decide and
show its runs; ``GET /actions`` never offers it and ``createActionRun`` never accepts it.
"""

from vibesoar_api.cti.routes import router

__all__ = ["router"]
