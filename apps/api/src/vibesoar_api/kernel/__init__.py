"""Shared API kernel owned by the orchestrator: errors, DB session, principal, events.

Feature modules import from here. Changes go through a [CONTRACT] commit on main.

Its discovery hook installs the startup check of :mod:`vibesoar_api.kernel.session_scope`
(AN-066): the app refuses to start while any route reaches a request-scoped session.
"""

from fastapi import FastAPI


def setup(app: FastAPI) -> None:
    """Discovery hook called by ``create_app``."""
    from vibesoar_api.kernel.session_scope import install

    install(app)
