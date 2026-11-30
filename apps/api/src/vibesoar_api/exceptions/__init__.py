"""Security exception details (KN-016): time-limited risk acceptances.

The automatic reminder and expiry run in the worker (``vibesoar_worker.exceptions``).
See ``README.md`` in this folder.
"""

from vibesoar_api.exceptions.routes import router

__all__ = ["router"]
