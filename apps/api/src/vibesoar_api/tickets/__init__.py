"""Ticketing core (VS-013): tickets, workflows, assignment, child tasks, SLA, four-eyes.

See ``README.md``. ``router`` holds the ticket and reference routes; queues live in
``vibesoar_api.queues``.
"""

from vibesoar_api.tickets import reference as _reference  # noqa: F401 registers its routes
from vibesoar_api.tickets.routes import router

__all__ = ["router"]
