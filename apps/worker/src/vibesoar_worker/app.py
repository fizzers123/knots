"""The Procrastinate app shared by every worker module."""

import procrastinate

import vibesoar_worker
from vibesoar_worker.discovery import discover_task_modules
from vibesoar_worker.queueing import QuietJobManager
from vibesoar_worker.settings import Settings


def create_app(settings: Settings) -> procrastinate.App:
    connector = procrastinate.PsycopgConnector(conninfo=settings.database_url.get_secret_value())
    app = procrastinate.App(
        connector=connector,
        import_paths=discover_task_modules(vibesoar_worker),
    )
    # EXTERNAL(procrastinate 3.10.0): every Task.configure reads app.job_manager
    app.job_manager = QuietJobManager(connector=connector)
    return app


app = create_app(Settings())
