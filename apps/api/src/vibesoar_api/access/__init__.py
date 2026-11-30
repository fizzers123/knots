"""Just-in-time privileged access (VS-026): connect from a ticket through PAM.

See ``README.md``. ``router`` holds the contract routes, ``setup(app)`` attaches the
runtime and starts the revocation loop with the app's lifespan.
"""

from fastapi import FastAPI

from vibesoar_api.access.revocation import install_loop, sweep
from vibesoar_api.access.routes import router
from vibesoar_api.access.runtime import AccessRuntime, add_connector_factory, attach_runtime
from vibesoar_api.access.service import decide
from vibesoar_api.access.settings import AccessSettings

__all__ = [
    "AccessRuntime",
    "AccessSettings",
    "add_connector_factory",
    "decide",
    "install",
    "router",
    "setup",
    "sweep",
]


def install(app: FastAPI, runtime: AccessRuntime) -> None:
    """Attach ``runtime`` and the revocation loop. Tests pass a runtime with mock connectors."""
    attach_runtime(app, runtime)
    install_loop(app)


def setup(app: FastAPI) -> None:
    """Discovery hook called by ``create_app``."""
    install(app, AccessRuntime.from_settings(AccessSettings()))
