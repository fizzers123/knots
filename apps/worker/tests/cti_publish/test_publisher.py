"""AN-034: the publish step ``cti-sightings`` through the action engine, over the brokers of
the definitions ``taxii-cti-publish`` and ``taxii-cti``, against the mock's TAXII 2.1
servers in process (ADR 0030 CT6)."""

import httpx
import pytest

from vibesoar_contracts.cti import (
    TLP_1_IDS,
    TLP_2_IDS,
    CtiPublishOutcome,
    CtiPublishResult,
    Tlp,
)
from vibesoar_contracts.enums import ActionRunStatus
from vibesoar_worker.actions.errors import RetryableActionError

from .conftest import (
    INCIDENT,
    OPENCTI_C2,
    STANDARD_C2,
    Rig,
    set_indicator,
    sighting_of,
)


def _result(data: object) -> CtiPublishResult:
    assert isinstance(data, dict)
    return CtiPublishResult.model_validate(data["data"])


async def test_a_sighting_reaches_the_collection_once_and_a_retry_never_posts_again(
    rig: Rig,
) -> None:
    """The first attempt's status reads fail (the broker's own retries too); the engine
    runs the step again, which finds the recorded status id and only polls and reads back."""
    status_calls: list[str] = []
    reads_of_the_first_attempt = 3

    def fail(request: httpx.Request) -> int | None:
        if "/status/" in request.url.path:
            status_calls.append(request.url.path)
            return 503 if len(status_calls) <= reads_of_the_first_attempt else None
        return None

    rig.world.fail = fail
    engine = await rig.engine()
    run_id = await rig.queued_run()

    with pytest.raises(RetryableActionError):
        await engine.execute_run(run_id, final_attempt=False)
    assert (await rig.run(run_id)).status is ActionRunStatus.QUEUED
    assert len(rig.world.posts()) == 1
    final = await engine.execute_run(run_id, final_attempt=False)

    assert final is ActionRunStatus.SUCCEEDED
    assert len(rig.world.posts()) == 1
    sighting = sighting_of("standard")
    stored = [e for e in rig.world.server("standard").sightings.entries if e.id == sighting]
    assert len(stored) == 1
    result = _result((await rig.run(run_id)).result)
    assert result.outcome is CtiPublishOutcome.PUBLISHED
    assert (result.http_status, result.served_id, result.marking_confirmed) == (
        None,
        sighting,
        True,
    )


async def test_a_pending_status_is_retried_by_the_engine_without_a_second_post(
    rig: Rig,
) -> None:
    """The engine's retries are the pause between status reads: no sleep in the step."""
    pending_reads_of_the_first_attempt = 2
    rig.world.pending_statuses = pending_reads_of_the_first_attempt
    engine = await rig.engine()
    run_id = await rig.queued_run()

    with pytest.raises(RetryableActionError):
        await engine.execute_run(run_id, final_attempt=False)
    final = await engine.execute_run(run_id, final_attempt=False)

    assert final is ActionRunStatus.SUCCEEDED
    assert len(rig.world.posts()) == 1
    assert _result((await rig.run(run_id)).result).outcome is CtiPublishOutcome.PUBLISHED


async def test_every_sighting_names_the_bank_and_carries_no_marking_definition(
    rig: Rig,
) -> None:
    engine = await rig.engine()
    await engine.execute_run(await rig.queued_run(), final_attempt=False)

    [envelope] = rig.world.posts()
    objects = envelope["objects"]
    assert isinstance(objects, list)
    types = [o["type"] for o in objects if isinstance(o, dict)]
    assert types == ["identity", "sighting"]
    [sighting] = [o for o in objects if isinstance(o, dict) and o["type"] == "sighting"]
    bank = rig.writer_attributes()["identityId"]
    assert sighting["where_sighted_refs"] == [bank]
    assert sighting["created_by_ref"] == bank
    assert sighting["sighting_of_ref"] == STANDARD_C2
    assert sighting["object_marking_refs"] == [TLP_2_IDS[Tlp.AMBER], TLP_1_IDS[Tlp.AMBER]]
    assert "observed_data_refs" not in sighting
    assert "marking-definition" not in types


async def test_the_writer_posts_and_the_reader_reads_back(rig: Rig) -> None:
    engine = await rig.engine()
    await engine.execute_run(await rig.queued_run(), final_attempt=False)

    assert rig.world.auth_of("POST", "/objects/") == {"writer"}
    assert rig.world.auth_of("GET", "/status/") == {"writer"}
    assert rig.world.auth_of("GET", "/objects/") == {"reader"}


async def test_the_opencti_like_server_answers_200_and_the_read_back_finds_the_rewritten_id(
    rig: Rig,
) -> None:
    """The broker does not expose the code (200 here). The platform serves its own id, and
    the TLP 1.0 AMBER ref survives."""
    rig.flavor = "opencti"
    await set_indicator(rig.sessions, OPENCTI_C2)
    engine = await rig.engine()
    run_id = await rig.queued_run()

    assert await engine.execute_run(run_id, final_attempt=False) is ActionRunStatus.SUCCEEDED

    result = _result((await rig.run(run_id)).result)
    assert result.http_status is None
    assert result.outcome is CtiPublishOutcome.PUBLISHED
    assert result.served_id is not None
    assert result.served_id != sighting_of("opencti")
    assert result.marking_confirmed


async def test_a_sighting_the_server_drops_while_it_says_complete_is_not_confirmed(
    rig: Rig,
) -> None:
    rig.flavor = "opencti"
    rig.world.drop_where_sighted = True
    await set_indicator(rig.sessions, OPENCTI_C2)
    engine = await rig.engine()
    run_id = await rig.queued_run()

    await engine.execute_run(run_id, final_attempt=False)

    result = _result((await rig.run(run_id)).result)
    assert result.status.value == "complete"
    assert result.success_count == 2
    assert result.outcome is CtiPublishOutcome.NOT_CONFIRMED
    assert result.served_id is None
    [event] = await rig.events("action_run.succeeded")
    assert event.payload["outcome"] == "not_confirmed"
    assert str(event.payload["object"]).endswith(": not confirmed")


async def test_the_result_note_says_published(rig: Rig) -> None:
    engine = await rig.engine()
    await engine.execute_run(await rig.queued_run(), final_attempt=False)

    [event] = await rig.events("action_run.succeeded")
    assert event.payload["ticketId"] == INCIDENT
    assert event.payload["outcome"] == "published"
    assert str(event.payload["object"]).endswith(": published")
    assert "Example Privatbank AG" not in str(event.payload)


async def test_a_run_without_the_sightings_own_key_sends_nothing(rig: Rig) -> None:
    engine = await rig.engine()
    run_id = await rig.queued_run(key="client-key-00000001")

    assert await engine.execute_run(run_id, final_attempt=False) is ActionRunStatus.FAILED

    assert rig.world.sent == []
    assert "sighting_not_of_this_run" in str((await rig.run(run_id)).result)


@pytest.mark.parametrize(
    "value",
    [
        "LAPTOP-ZH-0412",
        "192.0.2.45",
        "laptop-zh-0412.corp.example-privatbank.example",
        "example-privatbank.example",
    ],
)
async def test_the_publish_step_refuses_an_internal_value_again(rig: Rig, value: str) -> None:
    """The API refused it already; the worker checks again before anything leaves."""
    rig.overrides = {"identityName": f"Bank {value}"}
    engine = await rig.engine()
    run_id = await rig.queued_run()

    assert await engine.execute_run(run_id, final_attempt=False) is ActionRunStatus.FAILED

    assert rig.world.sent == []
    assert "sighting_leaks_internal_value" in str((await rig.run(run_id)).result)
    assert value not in str((await rig.run(run_id)).result)


async def test_a_tampered_envelope_sends_nothing(rig: Rig) -> None:
    objects = rig.objects()
    objects[1]["observed_data_refs"] = ["observed-data--1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f"]
    engine = await rig.engine()
    run_id = await rig.queued_run(objects)

    assert await engine.execute_run(run_id, final_attempt=False) is ActionRunStatus.FAILED

    assert rig.world.sent == []


async def test_an_indicator_revoked_since_the_approval_is_not_sighted(rig: Rig) -> None:
    await set_indicator(rig.sessions, STANDARD_C2, state="revoked")
    engine = await rig.engine()
    run_id = await rig.queued_run()

    assert await engine.execute_run(run_id, final_attempt=False) is ActionRunStatus.FAILED

    assert rig.world.sent == []
    assert "indicator_not_active" in str((await rig.run(run_id)).result)


async def test_a_cti_outage_fails_only_the_sighting(rig: Rig) -> None:
    rig.world.fail = lambda request: 503
    engine = await rig.engine()
    run_id = await rig.queued_run()

    with pytest.raises(RetryableActionError):
        await engine.execute_run(run_id, final_attempt=False)
    last = await engine.execute_run(run_id, final_attempt=True)

    assert last is ActionRunStatus.FAILED
    assert rig.world.server("standard").sightings.entries == []
    [failed] = await rig.events("action_run.failed")
    assert failed.payload["ticketId"] == INCIDENT


async def test_a_stopped_instance_sends_nothing(rig: Rig) -> None:
    rig.enabled = False
    engine = await rig.engine()
    run_id = await rig.queued_run()

    assert await engine.execute_run(run_id, final_attempt=False) is ActionRunStatus.FAILED

    assert rig.world.sent == []
    assert "instance_stopped" in str((await rig.run(run_id)).result)


async def test_the_result_is_one_activity_entry_and_one_audit_record(rig: Rig) -> None:
    """Through the activity consumer and the audit writer, as their processes run them."""
    from sqlalchemy import func, select

    from vibesoar_api.activity.consumer import process_pending
    from vibesoar_audit.writer import append_all
    from vibesoar_db import models as db

    engine = await rig.engine()
    await engine.execute_run(await rig.queued_run(), final_attempt=False)
    [event] = await rig.events("action_run.succeeded")

    async with rig.sessions() as session, session.begin():
        while await process_pending(session, limit=1000):
            pass
    async with rig.sessions() as session, session.begin():
        await session.run_sync(lambda s: append_all(s))
    async with rig.sessions() as session:
        entries = list(
            await session.scalars(
                select(db.ActivityEntry.text_md).where(
                    db.ActivityEntry.event_ref == str(event.event_id)
                )
            )
        )
        records = await session.scalar(
            select(func.count())
            .select_from(db.AuditRecord)
            .where(db.AuditRecord.details["eventId"].astext == str(event.event_id))
        )
    assert len(entries) == 1
    assert records == 1
    assert ": published via" in entries[0]
