"""Act notebook canaries: the dry-run canary of a switched Act notebook version (NB-037c;
the gate table's ``act`` row in ``docs/history/notebooks/NOTEBOOKS_BACKLOG.md`` section 5,
ADR 0021 ND9).

Since NB-050 an action executes through the PROD version of its Act notebook
(``capabilities/<capability>/act-<source>-<action>.ipynb``, stored as the connector
version chain ``<capability>--<stem>``). Every promotion, rollback and baseline activation
of such a version gets **one round** from the notebook canaries
(:mod:`vibesoar_worker.canary.notebooks`), recorded as ``notebook.canaries_run``. The round
is CN-024's action canary (:mod:`vibesoar_worker.canary.connectors`), unchanged:

- **The same params:** the kind's example params with every demo entity replaced by its
  canary entity and every free text by the canary note (:func:`canary_params`); a kind
  without a canary entity is ``no_canary_entity`` and never fails
  (``firewall.update_policy``, ``sandbox.submit_file``).
- **The same call:** ``dry_run=True`` inside ``run_marks(testing=True)``, so the broker
  refuses every write but a proven native dry run (CG7, CG14). **Canaries only ever run
  dry.** A result that is not a dry run fails the canary (``not_dry_run``).
- **The same verdicts** (:func:`classify`): ``would_act``, the product's own not-found
  (``entity_unknown``, including a script's ``not_found`` after its lookup, CN-031) or its
  own refusal of the target (``entity_refused``) pass; anything else fails, and a failure
  degrades the version at once.

**Through the version PROD runs.** :class:`RuntimeActs` asks this worker's notebook
runtime (``vibesoar_worker.connectors.notebooks``, the one the action engine executes
through) for the loaded Act version of the action and runs the canary on its connector
(``NotebookRuntime.act_connector``): the same compiled definition, broker, instance,
egress and, for a script form, the same notebook in the action sandbox. When that runtime
runs another version, or none, the round waits for it to load and fails after the grace,
as a Bronze round does (NB-026). Codes in :data:`CANNOT_RUN` (no instance, PROD not on
notebooks, the source stopped, the version's files unreadable) make the round ``error``,
which degrades nothing (CN-024, LR-4).

Nothing here records a parameter or an answer: action ids, outcomes and codes only.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Protocol

import structlog

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorError,
    ExecutionResult,
)
from vibesoar_connector_sdk.broker.broker import run_marks
from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_worker.canary.connectors import (
    ActionCanary,
    ConnectorCanarySettings,
    Outcome,
    canary_params,
    classify,
)
from vibesoar_worker.secrets_provider import connector_secrets

if TYPE_CHECKING:
    from vibesoar_worker.connectors.notebooks import NotebookRuntime

log = structlog.get_logger("vibesoar.canary.acts")

STOPPED: Final = "stopped"
"""The source is stopped (its emergency stop): PROD executes nothing, nor does a canary."""
NO_INSTANCE: Final = "no_instance"
"""No instance of the products in this deployment (CN-024's code)."""
NOT_ON_NOTEBOOKS: Final = "not_on_notebooks"
"""This worker does not execute actions through PROD's Act notebooks
(``VIBESOAR_CONNECTOR_SOURCE`` is not ``notebooks``)."""
FILES_UNAVAILABLE: Final = "files_unavailable"
"""The version's notebook file could not be read (CN-024: the files of a script)."""
NOT_LOADED: Final = "not_loaded"
OTHER_VERSION_RUNNING: Final = "other_version_running"
NOT_DRY_RUN: Final = "not_dry_run"
CANNOT_RUN: Final = frozenset({STOPPED, NO_INSTANCE, NOT_ON_NOTEBOOKS, FILES_UNAVAILABLE})
"""Why a round cannot run: ``error``, nothing degraded. Every other code of the runtime
(``record_pending``, a load refusal, another version running) is the version not loading:
the round waits, then fails (NB-026)."""


class ActionExecutor(Protocol):
    """The connector an action run executes through (``DeclarativeConnector``)."""

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult: ...


@dataclass(frozen=True)
class ActTarget:
    """The Act version this worker's PROD runtime runs for an action."""

    notebook_id: str
    version: int
    compiled_sha256: str
    executor: ActionExecutor | str
    """Its connector, or the code why no broker can be built for it (a failure, as a
    broker CN-024 cannot build)."""


class ActResolver(Protocol):
    """The Act version PROD runs for ``action_id`` of ``source_id``, if it is ``version``;
    else the code why not (:data:`CANNOT_RUN`, or why the version does not run here)."""

    async def __call__(self, source_id: str, action_id: str, version: int) -> ActTarget | str: ...


RuntimeSource = Callable[[], "NotebookRuntime | str"]


def process_notebooks() -> "NotebookRuntime | str":
    """This worker's notebook runtime, the action engine's: the process's, or created as
    the action engine's loader creates it (``VIBESOAR_DEMO_CONNECTORS=http``, the dev
    secrets file, ``VIBESOAR_CONNECTOR_SOURCE=notebooks``); else the code why there is
    none."""
    from vibesoar_worker.connectors import notebooks as runtime_module
    from vibesoar_worker.connectors.loader import ConnectorLoader, ConnectorSource, LoaderSettings

    found = runtime_module.current()
    if found is not None:
        return found
    config = ConnectorCanarySettings()
    if config.demo_connectors != "http":
        return NO_INSTANCE
    settings = LoaderSettings()
    if settings.connector_source is not ConnectorSource.NOTEBOOKS:
        return NOT_ON_NOTEBOOKS
    loader = ConnectorLoader.from_settings(connector_secrets(config.dev_secrets_file), settings)
    return loader.notebooks()


class RuntimeActs:
    """:class:`ActResolver` on the notebook runtime the action engine executes through."""

    def __init__(self, runtime: RuntimeSource = process_notebooks) -> None:
        self._runtime = runtime

    async def __call__(self, source_id: str, action_id: str, version: int) -> ActTarget | str:
        """The Act version this runtime runs for the action. When nothing polls this
        runtime's catalog yet (no host), it is refreshed as an action's first call would:
        PROD's own load with every check (the audit record, the hashes, the lint)."""
        runtime = self._runtime()
        if isinstance(runtime, str):
            return runtime
        if runtime.mode != "prod":
            return NOT_ON_NOTEBOOKS
        await runtime.ensure_refreshed()
        if runtime.host is None:
            await runtime.refresh()
        if source_id in runtime.stopped:
            return STOPPED
        found = runtime.act(source_id, action_id)
        if found is None:
            return NOT_LOADED
        if isinstance(found, str):
            return found
        if found.version != version:
            return OTHER_VERSION_RUNNING
        return ActTarget(
            found.notebook_id, found.version, found.compiled_sha256, runtime.act_connector(found)
        )


async def act_canary(
    executor: ActionExecutor, action_id: str, idempotency_key: str
) -> ActionCanary:
    """CN-024's dry-run canary of one action on its canary entity, through ``executor``."""
    kind = ACTION_KINDS.get(action_id)
    params = canary_params(kind) if kind is not None else None
    if params is None:
        return ActionCanary(action_id, Outcome.NO_CANARY_ENTITY)
    try:
        with run_marks(testing=True):
            result = await executor.execute(
                action_id, params, dry_run=True, idempotency_key=idempotency_key
            )
    except ConnectorError as error:
        outcome, code = classify(error)
        return ActionCanary(action_id, outcome, code)
    if result.dry_run is not True:
        log.error("act canary answered as a real run", action=action_id)
        return ActionCanary(action_id, Outcome.FAILED, NOT_DRY_RUN)
    return ActionCanary(action_id, Outcome.WOULD_ACT)


__all__ = [
    "CANNOT_RUN",
    "ActResolver",
    "ActTarget",
    "ActionExecutor",
    "RuntimeActs",
    "act_canary",
    "process_notebooks",
]
