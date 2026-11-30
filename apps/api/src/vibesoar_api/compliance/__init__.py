"""Compliance mapping and reporting clocks (VS-027). Decision support, not legal advice.

Frameworks and regimes are data in ``vibesoar_compliance``; this module serves them and
keeps the per-ticket assessment, clocks, drafts and recorded submissions. See ``README.md``.
"""

from vibesoar_api.compliance.routes import router

__all__ = ["router"]
