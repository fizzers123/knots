"""Identity module (VS-024): joiner, mover, leaver, access requests, reviews, response.

See ``README.md``. ``router`` holds the routes under ``/api/v1/identity``; the
reconciler (``python -m vibesoar_api.identity``) does the scheduled and follow-up work.
"""

from vibesoar_api.identity.routes import router

__all__ = ["router"]
