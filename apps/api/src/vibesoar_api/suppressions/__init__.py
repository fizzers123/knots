"""Suppressions the SOC sets inside guardrails the owners set (FT-030, ADR 0025).

Step 2a: the records and their service. Step 2b: the routes (``routes.router``), the
approvals (subject ``suppression``) and their inbox items (``inbox.inbox_items``), the
review (Q3: suspended at once, a SOC lead other than the creator resumes or ends), the kill
switch, the evidence report and the impact report's detection lines (``impact``). The
sweep (expiry, reminder, lapse, daily digests, review triggers, the shadow evaluation) runs
in the worker (``vibesoar_worker.suppressions``). See ``README.md`` in this folder.
"""

from fastapi import FastAPI

from vibesoar_api.suppressions.routes import install, router


def setup(app: FastAPI) -> None:
    """Discovered by convention: the rate limiter of this app instance."""
    install(app)


__all__ = ["router", "setup"]
