"""Authentication: OIDC login with MFA, server-side sessions, step-up (VS-010, NFR-03).

Other modules use ``get_principal`` from the kernel and ``require_step_up`` from here.
"""

import structlog
from fastapi import FastAPI
from starlette.middleware.base import BaseHTTPMiddleware

from vibesoar_api.auth.dependencies import STEP_UP_PATH, require_step_up
from vibesoar_api.auth.middleware import session_middleware
from vibesoar_api.auth.readiness import DemoModeReadiness, publish_mode
from vibesoar_api.auth.routes import router
from vibesoar_api.auth.runtime import AuthRuntime, attach_runtime
from vibesoar_api.auth.settings import AuthSettings

log = structlog.get_logger("vibesoar.auth")

__all__ = [
    "STEP_UP_PATH",
    "AuthRuntime",
    "AuthSettings",
    "install",
    "require_step_up",
    "router",
    "setup",
    "warn_demo_password_only",
]


def install(app: FastAPI, runtime: AuthRuntime) -> None:
    """Attach ``runtime`` and the session middleware. Tests pass a runtime with fakes."""
    attach_runtime(app, runtime)
    app.add_middleware(BaseHTTPMiddleware, dispatch=session_middleware)
    app.add_middleware(DemoModeReadiness, settings=lambda: runtime.settings)


def setup(app: FastAPI) -> None:
    """Discovery hook called by ``create_app``."""
    settings = AuthSettings()
    warn_demo_password_only(settings)
    install(app, AuthRuntime.from_settings(settings))


def warn_demo_password_only(settings: AuthSettings) -> None:
    """The start-up warning and the ``vibesoar_auth_demo_password_only`` gauge (RR-2)."""
    publish_mode(settings)
    if settings.auth_demo_password_only:
        log.warning(
            "auth.demo_password_only",
            detail="password-only sign-in and step-up accepted (demo only, no MFA)",
        )
