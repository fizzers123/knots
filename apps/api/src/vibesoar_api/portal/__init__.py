"""Staff portal API (KN-015, ADR 0012): security reports, access and firewall requests by
any employee, the entitlement catalog and the requester view. See ``README.md``."""

from fastapi import FastAPI

from vibesoar_api.portal.intake import ReportedMail, SignalIntake, set_signal_intake
from vibesoar_api.portal.ratelimit import BodyLimitMiddleware
from vibesoar_api.portal.routes import router

__all__ = ["ReportedMail", "SignalIntake", "router", "set_signal_intake", "setup"]


def setup(app: FastAPI) -> None:
    """Discovery hook: cap portal request bodies before anything parses them."""
    app.add_middleware(BodyLimitMiddleware)
