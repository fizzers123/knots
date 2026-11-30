"""Application factory. Run with ``python -m vibesoar_api``."""

from fastapi import FastAPI

import vibesoar_api
from vibesoar_api.discovery import discover_routers, discover_setup_hooks
from vibesoar_api.health import router as health_router
from vibesoar_api.kernel.errors import install_error_handlers


def create_app() -> FastAPI:
    """The API with every discovered router and setup hook. Swagger UI and ReDoc are off:
    they load assets from a CDN (NFR-01). The schema stays at ``/openapi.json``."""
    app = FastAPI(
        title="KNOTS API",
        version=vibesoar_api.__version__,
        docs_url=None,
        redoc_url=None,
    )
    install_error_handlers(app)
    app.include_router(health_router)
    for router in discover_routers(vibesoar_api):
        app.include_router(router)
    for setup in discover_setup_hooks(vibesoar_api):
        setup(app)
    return app


app = create_app()
