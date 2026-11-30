"""The app of uvicorn's reload child (AN-084): ``VIBESOAR_API_RELOAD=true``, ``make dev`` only.

Uvicorn serves a reload from a child process started fresh (spawn): it never runs
``python -m vibesoar_api`` as the program, so the parent's log setup does not reach it.
Uvicorn calls :func:`app` in the child. It sets up AN-080's value-free logs and the API's
reason codes first, and only then imports the app, so every line of the child, uvicorn's
and ours, is one value-free JSON line. A plain module: the API's discovery skips it.
"""

from fastapi import FastAPI

from vibesoar_db.logs import configure_process_logging, register_reasons


def app() -> FastAPI:
    configure_process_logging()
    from vibesoar_api.__main__ import REASONS
    from vibesoar_api.main import app as application

    register_reasons(REASONS)
    return application
