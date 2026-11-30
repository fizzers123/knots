"""NB-037: a canary run's registered items never become PROD's Silver (LR-1).

- an event item a canary run registered, naming only that run's entities, is left out of
  its batch; a batch of nothing else runs nothing and writes nothing;
- a look-alike without a registration (a ``canary-`` host, a reserved address) stays in
  the batch, real, and is flagged ``canary_impersonation``;
- the run's own event naming an entity it did not declare stays real (the safe direction);
- a batch without a look-alike reads nothing of the database.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Final, cast

from prometheus_client import REGISTRY
from sqlalchemy.exc import OperationalError

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.content_tests import CanaryStepName, CanaryTrigger
from vibesoar_db import models as db
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.silver_records.batch import JsonObject, SealedKey, SilverBatch, wire_item
from vibesoar_worker.silver_records.canaries import without_canaries
from vibesoar_worker.silver_records.catalog import StaticRecords
from vibesoar_worker.silver_records.runtime import SKIPPED, SilverRuntime
from vibesoar_worker.silver_records.settings import SilverSettings

from .conftest import FLOW_ID, SOURCE, T0, Sessions, cmdb_notebook, runs_of, silver_rows

NOW: Final = datetime.now(UTC)
REQUEST: Final = "table_sys_audit"
DECLARED: Final = ("service:canary-cmdb-01", "user:canary-cmdb")


def event(event_id: str, *entities: str) -> JsonObject:
    found = ConnectorEvent(
        id=event_id,
        kind="audit",
        occurred_at=T0,
        entity_ids=list(entities),
        payload={"sys_id": event_id},
    )
    return wire_item(uuid.uuid4(), "b" * 64, REQUEST, {"sys_id": event_id}, found)


def batch(*items: JsonObject) -> SilverBatch:
    keys = tuple(SealedKey(T0, uuid.uuid4()) for _ in items)
    return SilverBatch(SOURCE, "events", T0, tuple(items), keys)


async def register(owner: Sessions, *event_ids: str, started: datetime = NOW) -> uuid.UUID:
    run_id = uuid.uuid4()
    async with owner() as session, session.begin():
        session.add(
            db.CanaryRun(
                id=run_id,
                flow_id=FLOW_ID,
                version=1,
                trigger=CanaryTrigger.SCHEDULE,
                status="running",
                started_at=started,
                steps=[{"name": CanaryStepName.EVENT_INJECTED.value, "status": "pending"}],
                registered_signal_ids=[str(signal_id(SOURCE, e)) for e in event_ids],
                canary_entity_ids=list(DECLARED),
            )
        )
    return run_id


def counted(outcome: str) -> float:
    return (
        REGISTRY.get_sample_value(
            "knots_silver_canary_items_total", {"source": SOURCE, "outcome": outcome}
        )
        or 0.0
    )


async def test_a_registered_canary_item_is_left_out_and_a_lookalike_stays(
    sessions: Sessions, owner: Sessions
) -> None:
    """The look-alike is counted as an impersonation; the run's own other item is real."""
    await register(owner, "canary-aaaa00000001-0", "canary-aaaa00000001-1")
    canary = event("canary-aaaa00000001-0", *DECLARED)
    other_entity = event("canary-aaaa00000001-1", "service:canary-cmdb-01", "user:rkeller")
    lookalike = event("canary-bbbb00000002-0", *DECLARED)
    real = event("audit-0001", "service:aa-1107")
    flagged = counted("impersonation")
    left = counted("left_out")

    found = await without_canaries(sessions, batch(canary, other_entity, lookalike, real), NOW)

    assert [i["id"] for i in found.items] == [other_entity["id"], lookalike["id"], real["id"]]
    assert len(found.keys) == 3
    assert counted("left_out") == left + 1
    assert counted("impersonation") == flagged + 1


async def test_an_old_registration_no_longer_counts(sessions: Sessions, owner: Sessions) -> None:
    await register(owner, "canary-cccc00000003-0", started=NOW - timedelta(hours=25))
    canary = event("canary-cccc00000003-0", *DECLARED)
    found = await without_canaries(sessions, batch(canary), NOW)
    assert [i["id"] for i in found.items] == [canary["id"]]


async def test_a_batch_without_a_lookalike_reads_nothing() -> None:
    def no_database() -> object:
        raise AssertionError("no database read for a batch without a look-alike")

    real = batch(event("audit-0002", "service:aa-1107"), event("audit-0003"))
    found = await without_canaries(cast(Sessions, no_database), real, NOW)
    assert found is real


async def test_a_batch_of_canary_items_only_runs_nothing(
    sessions: Sessions, owner: Sessions
) -> None:
    await register(owner, "canary-dddd00000004-0")
    runtime = SilverRuntime(
        sessions, StaticRecords({SOURCE: cmdb_notebook()}), settings=SilverSettings(enabled=True)
    )
    before = await runs_of(sessions, FLOW_ID)
    assert await runtime.run_once(batch(event("canary-dddd00000004-0", *DECLARED))) == SKIPPED
    assert await runs_of(sessions, FLOW_ID) == before
    assert await silver_rows(sessions, "events") == []


async def test_a_registration_that_cannot_be_read_runs_nothing(sessions: Sessions) -> None:
    class Broken:
        def __call__(self) -> object:
            raise OperationalError("SELECT", {}, Exception("down"))

    runtime = SilverRuntime(
        cast(Sessions, Broken()),
        StaticRecords({SOURCE: cmdb_notebook()}),
        settings=SilverSettings(enabled=True),
    )
    outcome = await runtime.run_once(batch(event("canary-eeee00000005-0", *DECLARED)))
    assert outcome == "canary_check_failed"
    assert await silver_rows(sessions, "events") == []
