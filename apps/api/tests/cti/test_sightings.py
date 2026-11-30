"""AN-034: ``previewSighting`` and ``requestSighting`` (ADR 0030 CT6)."""

from typing import Final

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.cti.sighting import envelope_sha256, run_key, sighting_id, stix_time
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.common import Page
from vibesoar_contracts.cti import TLP_1_IDS, TLP_2_IDS, SightingPreview, Tlp

from .conftest import (
    C2_INDICATOR,
    HUNT,
    IDENTITY,
    INCIDENT,
    INSTANCE,
    OTHER_INDICATOR,
    PUBLISH,
    REVOKED_INDICATOR,
    SIGNAL_TIMES,
    STRICT_INDICATOR,
    UNKNOWN_INDICATOR,
    Caller,
    Config,
    Deferred,
    compiled,
    outbox_count,
    outbox_since,
)

PREVIEW: Final = f"/tickets/{INCIDENT}/cti-sightings/preview"
REQUEST: Final = f"/tickets/{INCIDENT}/cti-sightings"
BODY: Final = {"instanceId": INSTANCE, "indicatorId": C2_INDICATOR}


async def _preview(client: httpx.AsyncClient, **body: str) -> httpx.Response:
    return await client.post(PREVIEW, json={**BODY, **body})


async def _request(client: httpx.AsyncClient, sha256: str | None = None) -> httpx.Response:
    if sha256 is None:
        sha256 = SightingPreview.model_validate((await _preview(client)).json()).envelope_sha256
    return await client.post(
        REQUEST,
        json={
            **BODY,
            "envelopeSha256": sha256,
            "justification": "C2 contact confirmed on the isolated laptop.",
            "confirm": True,
        },
    )


async def _pending(client: httpx.AsyncClient, run_id: str) -> list[Approval]:
    page = Page[Approval].model_validate((await client.get("/approvals")).json())
    return sorted((a for a in page.items if a.subject_id == run_id), key=lambda a: a.step)


def _reason(response: httpx.Response) -> str:
    reason = response.json()["details"]["reason"]
    assert isinstance(reason, str)
    return reason


async def test_the_preview_is_the_exact_envelope_and_writes_nothing(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)

    response = await _preview(client)

    assert response.status_code == 200, response.text
    preview = SightingPreview.model_validate(response.json())
    objects = preview.envelope["objects"]
    assert isinstance(objects, list)
    assert [o["type"] for o in objects if isinstance(o, dict)] == ["identity", "sighting"]
    identity, sighting = objects
    assert isinstance(identity, dict)
    assert isinstance(sighting, dict)
    assert identity["id"] == IDENTITY
    assert sighting["id"] == sighting_id(INSTANCE, INCIDENT, C2_INDICATOR) == preview.sighting_id
    assert sighting["created_by_ref"] == IDENTITY
    assert sighting["where_sighted_refs"] == [IDENTITY]
    assert sighting["sighting_of_ref"] == C2_INDICATOR
    assert sighting["count"] == 2
    assert sighting["first_seen"] == stix_time(SIGNAL_TIMES[0])
    assert sighting["last_seen"] == stix_time(SIGNAL_TIMES[1])
    marks = [TLP_2_IDS[Tlp.AMBER], TLP_1_IDS[Tlp.AMBER]]
    assert sighting["object_marking_refs"] == identity["object_marking_refs"] == marks
    assert preview.marking_refs == marks
    assert "observed_data_refs" not in sighting
    assert not any(isinstance(o, dict) and o["type"] == "marking-definition" for o in objects)
    assert preview.envelope_sha256 == envelope_sha256([o for o in objects if isinstance(o, dict)])
    assert (preview.collection_id, preview.tlp) == (PUBLISH, Tlp.AMBER)
    assert await outbox_count(session) == before


async def test_the_preview_is_stable(client: httpx.AsyncClient) -> None:
    first = (await _preview(client)).json()
    second = (await _preview(client)).json()

    assert first == second


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        ("host name", "LAPTOP-ZH-0412"),
        ("host name fqdn", "laptop-zh-0412.corp.example-privatbank.example"),
        ("internal ip", "192.0.2.45"),
        ("login", "jmeier"),
        ("mail address", "jana.meier@example-privatbank.example"),
        ("sign-in name", "jmeier@example-privatbank.example"),
    ],
)
async def test_a_payload_with_an_internal_value_is_refused(
    client: httpx.AsyncClient, config: Config, kind: str, value: str
) -> None:
    """The identity's name is the only free text a sighting carries: set to an internal
    value of the incident's entities, the sighting is refused, per kind."""
    del kind
    config.connectors = compiled(identityName=f"Bank {value}")

    preview = await _preview(client)
    request = await _request(client, "0" * 64)

    assert preview.status_code == 409
    assert _reason(preview) == "sighting_leaks_internal_value"
    assert request.status_code == 409
    assert _reason(request) == "sighting_leaks_internal_value"
    assert value not in preview.text


@pytest.mark.parametrize(
    ("indicator", "reason"),
    [
        (UNKNOWN_INDICATOR, "indicator_not_on_incident"),
        (OTHER_INDICATOR, "indicator_not_from_instance"),
        (REVOKED_INDICATOR, "indicator_not_active"),
        (STRICT_INDICATOR, "tlp_never_leaves"),
    ],
)
async def test_indicators_that_cannot_be_sighted_are_refused(
    client: httpx.AsyncClient, indicator: str, reason: str
) -> None:
    response = await _preview(client, indicatorId=indicator)

    assert response.status_code == 409
    assert _reason(response) == reason


async def test_without_a_publish_collection_nothing_is_previewed(
    client: httpx.AsyncClient, config: Config
) -> None:
    other = await _preview(client, instanceId="cti-other")
    config.connectors = compiled(publishCollections=f"{PUBLISH},{PUBLISH[:-1]}0")
    two = await _preview(client)
    config.connectors = compiled(identityId="")
    no_identity = await _preview(client)
    config.connectors = None
    none = await _preview(client)

    for response in (other, two, no_identity, none):
        assert response.status_code == 409
        assert _reason(response) == "no_publish_collection"


async def test_only_incidents_have_sightings(client: httpx.AsyncClient) -> None:
    response = await client.post(f"/tickets/{HUNT}/cti-sightings/preview", json=BODY)

    assert response.status_code == 409
    assert _reason(response) == "not_an_incident"


async def test_a_cti_outage_degrades_only_the_sighting(
    client: httpx.AsyncClient, config: Config
) -> None:
    config.connectors = compiled(enabled=False)

    preview = await _preview(client)
    incident = await client.get(f"/tickets/{INCIDENT}")
    activity = await client.get(f"/tickets/{INCIDENT}/activity")

    assert preview.status_code == 503
    assert _reason(preview) == "cti_unavailable"
    assert incident.status_code == 200
    assert activity.status_code == 200


@pytest.mark.parametrize(("who", "status"), [("bfrei", 403), ("aweber", 403), ("tadmin", 404)])
async def test_who_may_not_request_may_not_preview(
    client: httpx.AsyncClient, caller: Caller, who: str, status: int
) -> None:
    caller.use(who)

    response = await _preview(client)

    assert response.status_code in {status, 404}


async def test_a_request_is_one_run_waiting_for_one_approval(
    client: httpx.AsyncClient, session: AsyncSession, deferred: Deferred
) -> None:
    before = await outbox_count(session)

    response = await _request(client)

    assert response.status_code == 202, response.text
    run = response.json()
    assert run["actionId"] == "cti.publish_objects"
    assert run["status"] == "waiting_for_approval"
    assert run["requestedBy"] == "rkeller"
    assert run["idempotencyKey"] == run_key(sighting_id(INSTANCE, INCIDENT, C2_INDICATOR))
    assert run["targets"] == [f"share:taxii.{PUBLISH}"]
    assert run["params"]["collectionId"] == PUBLISH
    assert len(await _pending(client, run["id"])) == 1
    assert deferred.run_ids == []
    [event] = await outbox_since(session, before)
    assert event.event_type == "action_run.requested"
    assert event.actor_id == "rkeller"
    assert event.payload["ticketId"] == INCIDENT
    assert "objects" not in event.payload
    assert "Example Privatbank AG" not in str(event.payload)


async def test_the_same_request_again_is_the_same_run(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    first = (await _request(client)).json()
    before = await outbox_count(session)

    second = await _request(client)

    assert second.status_code == 202
    assert second.json()["id"] == first["id"]
    assert await outbox_count(session) == before


async def test_a_changed_preview_is_refused(client: httpx.AsyncClient) -> None:
    response = await _request(client, "a" * 64)

    assert response.status_code == 409
    assert _reason(response) == "preview_changed"


async def test_a_request_needs_the_confirmation(client: httpx.AsyncClient) -> None:
    sha = SightingPreview.model_validate((await _preview(client)).json()).envelope_sha256
    response = await client.post(
        REQUEST,
        json={**BODY, "envelopeSha256": sha, "justification": "C2 contact.", "confirm": False},
    )

    assert response.status_code == 422


async def test_the_requester_cannot_approve_and_an_approver_queues_it_once(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    run = (await _request(client)).json()
    [approval] = await _pending(client, run["id"])

    own = await client.post(f"/approvals/{approval.id}/decision", json={"decision": "approve"})
    assert own.status_code == 403
    assert _reason(own) == "self_approval"

    caller.use("pfrei")
    inbox = (await client.get("/approvals/inbox")).json()
    assert run["id"] in {item["subjectId"] for item in inbox["items"]}
    before = await outbox_count(session)
    decided = await client.post(f"/approvals/{approval.id}/decision", json={"decision": "approve"})

    assert decided.status_code == 200, decided.text
    assert [str(r) for r in deferred.run_ids] == [run["id"]]
    status = (await client.get(f"/action-runs/{run['id']}")).json()
    assert (status["status"], status["approvedBy"]) == ("queued", "pfrei")
    [event] = await outbox_since(session, before)
    assert event.event_type == "action_run.approved"
    assert event.actor_id == "pfrei"


async def test_a_rejected_sighting_is_never_queued(
    client: httpx.AsyncClient, caller: Caller, deferred: Deferred
) -> None:
    run = (await _request(client)).json()
    [approval] = await _pending(client, run["id"])
    caller.use("pfrei")

    response = await client.post(
        f"/approvals/{approval.id}/decision", json={"decision": "reject", "note": "Not shared."}
    )

    assert response.status_code == 200
    assert (await client.get(f"/action-runs/{run['id']}")).json()["status"] == "rejected"
    assert deferred.run_ids == []


async def test_the_generic_routes_never_offer_or_accept_the_action(
    client: httpx.AsyncClient,
) -> None:
    catalog = {a["id"] for a in (await client.get("/actions")).json()}
    response = await client.post(
        f"/tickets/{INCIDENT}/action-runs",
        json={
            "actionId": "cti.publish_objects",
            "params": {"collectionId": PUBLISH, "objects": []},
            "idempotencyKey": "client-sighting-0001",
            "dryRun": False,
        },
    )

    assert "cti.publish_objects" not in catalog
    assert response.status_code == 422
    assert response.json()["details"]["field"] == "actionId"


async def test_one_activity_entry_and_one_audit_record_per_request_and_decision(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Through the activity consumer and the audit writer, as their processes run them."""
    from sqlalchemy import func, select, text

    from vibesoar_api.activity.consumer import process_pending
    from vibesoar_audit.writer import append_all
    from vibesoar_db.models import ActivityEntry, AuditRecord

    before = await outbox_count(session)
    run = (await _request(client)).json()
    [approval] = await _pending(client, run["id"])
    caller.use("pfrei")
    await client.post(f"/approvals/{approval.id}/decision", json={"decision": "approve"})
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == ["action_run.requested", "action_run.approved"]

    await session.execute(text("RESET ROLE"))
    while await process_pending(session, limit=1000):
        pass
    await session.run_sync(lambda s: append_all(s))
    for event in events:
        entries = await session.scalar(
            select(func.count())
            .select_from(ActivityEntry)
            .where(ActivityEntry.event_ref == str(event.event_id))
        )
        records = await session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        assert (event.event_type, entries, records) == (event.event_type, 1, 1)
    note = await session.scalar(
        select(ActivityEntry.text_md).where(ActivityEntry.event_ref == str(events[0].event_id))
    )
    assert note is not None
    assert "requested approval for Report a sighting to the CTI platform" in note
