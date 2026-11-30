"""NB-037c, the gap NB-071 found on slot 8: a promoted Act notebook version got no canary
round. Since NB-050 an action executes through the PROD Act notebook; before NB-037c the
notebook canaries covered Bronze intake and requests notebooks only, so a promotion of
``detection/act-defender-endpoint-endpoint-isolate`` v2 was never dry-run on the canary
device. This test uses only what existed before NB-037c: the notebook canaries as the
worker builds them (no resolver given) and this worker's notebook runtime, the one the
action engine executes through. Synthetic data only."""

from collections.abc import Iterator

import pytest
from sqlalchemy import delete

from vibesoar_contracts.connector_content import ConnectorRunStatus, ConnectorVersionStatus
from vibesoar_contracts.notebooks import AUDIT_NOTEBOOK_PROMOTED_TO_PROD
from vibesoar_db import models as db
from vibesoar_mockworld.digest import world_digest
from vibesoar_worker.canary.notebooks import AUDIT_NOTEBOOK_CANARIES, NotebookCanaries
from vibesoar_worker.connectors import notebooks as runtime_module

from .act_support import (
    ISOLATE,
    ISOLATE_STORAGE,
    SHIPPED_ISOLATE,
    build_prod,
    events,
    loaded_runtime,
    status_of,
    switch_event,
    version_row,
)
from .conftest import Sessions
from .test_connector_canaries import Prod


@pytest.fixture
def prod() -> Prod:
    return build_prod()


@pytest.fixture
async def clean(owner: Sessions) -> Sessions:
    async with owner() as session, session.begin():
        await session.execute(
            delete(db.ConnectorVersion).where(db.ConnectorVersion.connector_id.contains("--"))
        )
    return owner


@pytest.fixture
def installed(prod: Prod) -> Iterator[runtime_module.NotebookRuntime]:
    """This worker's notebook runtime under ``notebooks``: PROD runs the isolate Act v2."""
    runtime = loaded_runtime(prod, [])
    runtime.acts[("defender-endpoint", "endpoint.isolate")] = SHIPPED_ISOLATE.loaded(2)
    previous = runtime_module.install(runtime)
    yield runtime
    runtime_module.install(previous)


async def test_a_promoted_act_notebook_v2_gets_its_dry_run_canary_round(
    clean: Sessions,
    sessions: Sessions,
    prod: Prod,
    installed: runtime_module.NotebookRuntime,
) -> None:
    """The canary runs on PROD's Act version as a dry run: every write carried dryRun."""
    async with clean() as session, session.begin():
        session.add(version_row(SHIPPED_ISOLATE, 2))
        session.add(switch_event(AUDIT_NOTEBOOK_PROMOTED_TO_PROD, SHIPPED_ISOLATE, 2))
    before = await world_digest(prod.world)

    rounds = await NotebookCanaries(sessions).run_due()

    assert [(r.switch.notebook_id, r.switch.version) for r in rounds] == [(ISOLATE, 2)]
    [event] = await events(clean, AUDIT_NOTEBOOK_CANARIES)
    payload = event.payload
    assert (payload["notebookId"], payload["version"], payload["switch"]) == (
        ISOLATE,
        2,
        "promotion",
    )
    assert payload["status"] == ConnectorRunStatus.PASSED.value
    assert payload["dryRunOnly"] is True
    actions = payload["actions"]
    assert isinstance(actions, list)
    [isolate] = actions
    assert isinstance(isolate, dict)
    assert isolate["actionId"] == "endpoint.isolate"
    assert isolate["outcome"] in {"entity_unknown", "would_act"}
    writes = [dry for method, _path, dry in prod.transport.requests if method != "GET"]
    assert writes
    assert all(dry is True for dry in writes)
    assert await world_digest(prod.world) == before
    assert await status_of(clean, ISOLATE_STORAGE, 2) is ConnectorVersionStatus.IN_PROD
