"""Role activation (LV-040): switch into eligible roles for a time box. See ``README.md``.

The session, its eligibility and the activation store live in ``vibesoar_api.auth``;
the rules in ``vibesoar_policy.roles``.
"""

from vibesoar_api.roles.routes import router

__all__ = ["router"]
