"""How a worker process builds its Silver runtime (NB-036).

- **With the kernel host** (``connectors.notebooks.start_host``, ``VIBESOAR_CONNECTOR_SOURCE``
  ``notebooks`` or ``notebooks-baseline``): :func:`attach` builds the runtime when
  ``VIBESOAR_SILVER_RECORDS_ENABLED`` is on, installs the notebook connector's Silver hook
  (the sealed items of every PROD intake tick) and NB-034's Silver sink (scheduled ticks);
- **in a queue worker** (``tasks.run_batch``): :func:`process_runtime` builds one on first
  use, without hook or sink, to run batches from the durable queue.

PROD reads the record notebooks of the database at their commit (``ProdRecords``), the
baseline the shipped ``capabilities/`` folder (``BaselineRecords``).
"""

from pathlib import Path

from vibesoar_worker.silver_records.catalog import (
    BaselineRecords,
    ProdRecords,
    RecordCatalog,
    Sessions,
)
from vibesoar_worker.silver_records.runtime import SilverRuntime, current, install
from vibesoar_worker.silver_records.settings import SilverSettings
from vibesoar_worker.silver_records.shadow import SilverShadow


def build(
    sessions: Sessions,
    *,
    repository: Path | None,
    branch: str,
    baseline: Path | None = None,
    settings: SilverSettings | None = None,
) -> SilverRuntime:
    from vibesoar_worker.capability_data.catalog import repository_reader
    from vibesoar_worker.flows.sandbox import SandboxSettings
    from vibesoar_worker.silver_records.tasks import defer_batch

    config = settings if settings is not None else SilverSettings()
    catalog: RecordCatalog
    if baseline is not None:
        catalog = BaselineRecords(baseline)
    else:
        from knots.repository import LocalGitRepository

        git = LocalGitRepository(repository, branch=branch) if repository is not None else None
        catalog = ProdRecords(sessions, repository_reader(git), seconds=config.catalog_seconds)
    sandbox = SandboxSettings()
    return SilverRuntime(
        sessions,
        catalog,
        settings=config,
        sandbox=sandbox,
        defer=defer_batch,
        shadow=SilverShadow(sessions, catalog, sandbox, max_batches=config.shadow_max_batches),
    )


def process_runtime() -> SilverRuntime:
    """This process's runtime (built once: the database's sessions, PROD notebooks)."""
    found = current()
    if found is not None:
        return found
    from vibesoar_db.engine import async_engine
    from vibesoar_db.rls import system_sessions
    from vibesoar_db.settings import DbSettings
    from vibesoar_worker.flows.runner import RepositorySettings

    sessions = system_sessions(async_engine(DbSettings().database_url.get_secret_value()))
    repository = RepositorySettings()
    runtime = build(sessions, repository=repository.repository, branch=repository.branch)
    install(runtime)
    return runtime


__all__ = ["build", "process_runtime"]
