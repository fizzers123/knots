"""Run the API: ``python -m vibesoar_api``.

The logs are set up first, when the module runs as the program (AN-080,
``vibesoar_db.logs``; not on import, so a test that calls :func:`main` keeps its own log
setup): every line of the process, also uvicorn's (``log_config=None``), is one value-free
JSON line. The database URL is checked before uvicorn starts: a malformed one stops the
start, named by its part.

With ``VIBESOAR_API_RELOAD=true`` (``make dev`` only) uvicorn serves from a child process
that never runs this module as the program; it builds the app with
:func:`vibesoar_api.reload.app`, which sets up the same logs in the child first (AN-084).
"""

if __name__ == "__main__":
    from vibesoar_db.logs import configure_process_logging

    configure_process_logging()

from collections.abc import Mapping

import uvicorn

from vibesoar_api.config_runtime.core.content import ContentUnavailableError
from vibesoar_api.security import SecuritySettings, server_options
from vibesoar_api.security.settings import ServerOptions
from vibesoar_api.settings import Settings
from vibesoar_db.logs import StartupReason, register_reasons
from vibesoar_db.settings import DbSettings

REASONS: Mapping[type[BaseException], str] = {
    ContentUnavailableError: StartupReason.CONFIG_UNAVAILABLE.value
}
"""The API's own classes that name why a start failed (AN-080)."""

RELOAD_FACTORY = "vibesoar_api.reload:app"
"""The app factory of uvicorn's reload child (AN-084)."""


def _serve_reloading(settings: Settings, server: ServerOptions) -> None:
    """Development only: the same server, from a reload child that sets up its own logs."""
    uvicorn.run(
        RELOAD_FACTORY,
        factory=True,
        host=settings.api_host,
        port=settings.api_port,
        reload=True,
        access_log=False,
        log_config=None,
        proxy_headers=server.proxy_headers,
        forwarded_allow_ips=server.forwarded_allow_ips,
        server_header=server.server_header,
    )


def main() -> None:
    """Start the API. A malformed database URL (AN-080) stops the start at ``DbSettings()``
    with a ``DatabaseUrlError`` that names the part. Forwarding headers are honoured only
    from ``VIBESOAR_TRUSTED_PROXIES``, and no Server banner is sent (VS-040)."""
    register_reasons(REASONS)
    settings = Settings()
    DbSettings()
    server = server_options(SecuritySettings())
    if settings.api_reload:
        _serve_reloading(settings, server)
        return
    uvicorn.run(
        "vibesoar_api.main:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=settings.api_reload,
        access_log=False,
        log_config=None,
        proxy_headers=server.proxy_headers,
        forwarded_allow_ips=server.forwarded_allow_ips,
        server_header=server.server_header,
    )


if __name__ == "__main__":
    main()
