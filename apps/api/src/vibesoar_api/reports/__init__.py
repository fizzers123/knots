"""Security report triage (KN-016): convert into an incident, or close with a reason.

See ``README.md`` in this folder.
"""

from vibesoar_api.reports.routes import router

__all__ = ["router"]
