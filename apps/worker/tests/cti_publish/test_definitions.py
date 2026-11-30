"""AN-034: ``cti-sightings`` calls the product only through the brokers of its two content
definitions, and the broker's guardrails hold on the way:

- a kernel bridge, an Act notebook or any other connector is refused in their place, and a
  promoted Act notebook of ``taxii-cti-publish`` is never looked up for the run;
- a run on a work item marked ``testing`` never reaches the push collection (CG14);
- the publish POST counts against the write budget (CG12) and carries no
  ``Idempotency-Key``.
"""

from collections.abc import Mapping
from datetime import datetime

import pytest

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
)
from vibesoar_connector_sdk.broker import BrokerRefusal, BrokerRefusedError
from vibesoar_connector_sdk.broker.render import Inputs
from vibesoar_connector_sdk.kinds.cti import PUBLISH_OBJECTS, PublishObjectsParams
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import CtiPublishOutcome, CtiPublishResult
from vibesoar_contracts.enums import ActionRunStatus, Capability, ConnectorState
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db import models as db
from vibesoar_worker.connectors import notebooks
from vibesoar_worker.cti_publish.sighting import run_key

from .conftest import INCIDENT, Rig, attributes, sighting_of


class KernelBridge:
    """Stands for any connector that is not a definition's own: a kernel bridge, an Act
    notebook's connector, a code client. It records every call it would make."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def describe(self) -> ConnectorDescription:
        return ConnectorDescription(
            id="taxii-cti-publish", product="x", capabilities=[Capability.DETECTION]
        )

    async def health(self) -> HealthReport:
        return HealthReport(state=ConnectorState.OK)

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        return []

    async def fetch_inventory(self) -> list[InventoryItem]:
        return []

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        self.calls.append(f"query {kind}")
        return QueryResult(kind=kind)

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        self.calls.append(f"execute {action_id}")
        return ExecutionResult(dry_run=dry_run)


async def test_a_bridge_in_place_of_the_definition_is_refused(rig: Rig) -> None:
    bridge = KernelBridge()
    engine = await rig.engine(rig.publisher(provide=lambda _cid: bridge))
    run_id = await rig.queued_run()

    assert await engine.execute_run(run_id, final_attempt=False) is ActionRunStatus.FAILED

    assert bridge.calls == []
    assert rig.world.sent == []
    assert "definition_connector_required" in str((await rig.run(run_id)).result)


async def test_an_act_notebook_of_taxii_cti_publish_never_runs_in_its_place(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The engine looks up the PROD Act notebook by the executing connector's id. The step's
    id is ``cti-sightings``, so a promoted Act of ``taxii-cti-publish`` is never found for
    the run, and the definition's own POST goes out."""
    asked: list[tuple[str, str]] = []
    act = notebooks.ActAtExecution(
        source_id="taxii-cti-publish", action_id="cti.publish_objects", found="act", spec=None
    )

    async def lookup(connector_id: str, action_id: str) -> notebooks.ActAtExecution | None:
        asked.append((connector_id, action_id))
        return act if connector_id == "taxii-cti-publish" else None

    monkeypatch.setattr(notebooks, "act_at_execution", lookup)
    engine = await rig.engine()
    run_id = await rig.queued_run()

    assert await engine.execute_run(run_id, final_attempt=False) is ActionRunStatus.SUCCEEDED

    assert asked == [("cti-sightings", "cti.publish_objects")]
    assert rig.provided[:1] == ["taxii-cti-publish"]
    result = (await rig.run(run_id)).result
    assert isinstance(result, dict)
    data = result["data"]
    assert CtiPublishResult.model_validate(data).outcome is CtiPublishOutcome.PUBLISHED


async def test_a_run_of_a_testing_work_item_never_reaches_the_push_collection(
    rig: Rig,
) -> None:
    """The engine marks the run ``testing``; the definition's broker refuses every write of
    such a run (CG14, ``testing_dry_run_only``), as for every canary."""
    async with rig.sessions() as session, session.begin():
        session.add(db.TicketTag(ticket_id=INCIDENT, tag_id=TESTING_TAG))
    engine = await rig.engine()
    run_id = await rig.queued_run()

    assert await engine.execute_run(run_id, final_attempt=False) is ActionRunStatus.FAILED

    assert rig.world.posts() == []
    assert rig.world.server("standard").sightings.entries == []
    assert "testing_dry_run_only" in str((await rig.run(run_id)).result)


async def test_the_publish_post_counts_against_the_write_budget_and_has_no_key_header(
    rig: Rig,
) -> None:
    broker = rig.broker("taxii-cti-publish")
    params = PublishObjectsParams.model_validate(
        {"collectionId": attributes()["publishCollections"], "objects": rig.objects()}
    )
    key = run_key(sighting_of("standard"))
    session = broker.action_session(PUBLISH_OBJECTS, params, dry_run=False, idempotency_key=key)
    inputs = Inputs(params=params.model_dump(mode="json"), action_id=PUBLISH_OBJECTS.id)

    await session.send("publish", inputs, base_path="/taxii/api1")
    with pytest.raises(BrokerRefusedError) as refused:
        await session.send("publish", inputs, base_path="/taxii/api1")

    assert refused.value.code is BrokerRefusal.WRITE_BUDGET_EXCEEDED
    [(request, _)] = [(r, b) for r, b in rig.world.sent if r.method == "POST"]
    assert "idempotency-key" not in {name.lower() for name in request.headers}
    assert len(rig.world.posts()) == 1
