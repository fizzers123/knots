"""SM-012: the SoD warning of an access request comes from its KNOTS Simple Identity
Governance assessment (``identity_sod``), and the assessment is noted on the work item
with its producer, or as not assessed (fail closed)."""

from collections.abc import Awaitable, Callable, Mapping
from datetime import timedelta

import httpx
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.authz import apply_system_row_security
from vibesoar_api.identity.assessments import note_assessments
from vibesoar_api.identity.decisions import SOD_PENDING_WINDOW
from vibesoar_audit.writer import append_all
from vibesoar_contracts.decisions import DecisionStatus, FallbackReason
from vibesoar_db.models import ActivityEntry, AuditRecord, Decision, Entity, OutboxEvent

from .conftest import NOW, Caller, as_system, assess, outbox_count, outbox_since
from .test_access_requests import FULL_CONFLICT, REQUEST
from .test_routed_approvals import APPROVE


async def note(session: AsyncSession) -> int:
    """One pass of the identity reconciler's assessment unit, in system scope."""

    async def isolated(_what: str, unit: Callable[[], Awaitable[None]]) -> None:
        async with session.begin_nested():
            await unit()

    await apply_system_row_security(session)
    try:
        return await note_assessments(session, NOW, isolated)
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def created(client: httpx.AsyncClient, body: Mapping[str, object] = REQUEST) -> str:
    response = await client.post("/portal/access-requests", json=dict(body))
    assert response.status_code == 201, response.text
    return str(response.json()["ticketId"])


async def activity(client: httpx.AsyncClient, ticket_id: str) -> list[str]:
    response = await client.get(f"/tickets/{ticket_id}/activity")
    assert response.status_code == 200, response.text
    return [str(e["textMd"]) for e in response.json()["items"]]


async def test_the_assessment_is_noted_once_with_its_producer(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Nothing is noted while the assessment is pending, and it is noted once. The event
    never carries the justification. IAM reads the work item in the full view; the
    requester view shows no assessment notes."""
    ticket_id = await created(client)
    assert await note(session) == 0
    await assess(session)
    before = await outbox_count(session)
    assert await note(session) == 1
    [event] = await outbox_since(session, before)
    assert (event.event_type, event.actor_id) == ("identity.assessment_recorded", None)
    assert event.payload["ticketId"] == ticket_id
    assert (event.payload["status"], event.payload["verdict"], event.payload["riskClass"]) == (
        "decided",
        "reject",
        "high",
    )
    assert (event.payload["flowId"], event.payload["version"]) == ("simple-sod", 1)
    assert event.payload["sodConflictsWith"] == ["gg-zh-client-advisory"]
    justification_text = "signature"
    assert justification_text not in str(event.payload)
    assert await note(session) == 0

    assert await process_pending(session, limit=1000) >= 1
    assert await session.run_sync(lambda s: append_all(s)) >= 1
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
    assert (entries, records) == (1, 1)

    iam_in_the_full_view = "lhofer"
    caller.use(iam_in_the_full_view)
    [line] = [t for t in await activity(client, ticket_id) if "segregation of duties" in t]
    assert line.startswith("KNOTS assessed the segregation of duties of this request:")
    assert "conflicts with gg-zh-client-advisory (held)" in line
    assert "Verdict reject, risk high" in line
    assert line.endswith("via KNOTS Simple Identity Governance, flow simple-sod v1")
    requester = "jmeier"
    caller.use(requester)
    assert not [t for t in await activity(client, ticket_id) if "segregation" in t]
    view = await client.get(f"/portal/requests/{ticket_id}")
    assert view.json()["sodConflicts"] == [FULL_CONFLICT]


async def test_without_a_flow_it_fails_closed_and_says_so(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Fail closed never looks clean: the catalog check's conflict stays."""
    ticket_id = await created(client)
    await assess(session, fallback=FallbackReason.NO_FLOW)
    view = await client.get(f"/portal/requests/{ticket_id}")
    assert view.json()["sodConflicts"] == [FULL_CONFLICT]
    assert await note(session) == 1
    await process_pending(session, limit=1000)
    caller.use("lhofer")
    [line] = [t for t in await activity(client, ticket_id) if "segregation of duties" in t]
    assert line.startswith(
        "KNOTS could not assess the segregation of duties of this request "
        "(no decision flow is in PROD). Fail closed: verdict unknown, risk high"
    )
    assert line.endswith("via KNOTS Simple Identity Governance")


async def test_a_clean_request_shows_no_conflict(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await created(
        client, REQUEST | {"entitlementId": "payments-viewer", "endsAt": None}
    )
    await assess(session)
    assert (await client.get(f"/portal/requests/{ticket_id}")).json()["sodConflicts"] == []
    await note(session)
    await process_pending(session, limit=1000)
    caller.use("lhofer")
    [line] = [t for t in await activity(client, ticket_id) if "segregation of duties" in t]
    assert "this request: no conflict. Verdict acceptable, risk low" in line


async def test_a_flow_cannot_name_entitlements_outside_the_catalog(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The view shows the catalog floor plus the one valid finding of the flow (the
    union)."""
    ticket_id = await created(client)
    [row] = await as_system(
        session, select(Decision).where(Decision.subject == f"ticket:{ticket_id}")
    )
    finding = {
        "kind": "sod_conflict",
        "severity": "high",
        "messageKey": "identity.sod.conflict_held",
    }
    row.status, row.flow_id, row.flow_version, row.commit_sha = (
        DecisionStatus.DECIDED,
        "simple-sod",
        2,
        "6" * 40,
    )
    row.record = {
        "subject": f"ticket:{ticket_id}",
        "verdict": "reject",
        "riskClass": "high",
        "findings": [
            finding
            | {"fields": {"entitlementId": "payments-release", "conflictsWith": "x-made-up"}},
            finding | {"fields": {"entitlementId": "gg-zh-soc", "conflictsWith": "payments-entry"}},
            finding
            | {
                "fields": {
                    "entitlementId": "payments-release",
                    "conflictsWith": "payments-entry",
                    "heldSince": "not a date",
                }
            },
        ],
    }
    row.input, row.decided_at = None, NOW
    await session.flush()
    view = await client.get(f"/portal/requests/{ticket_id}")
    assert view.json()["sodConflicts"] == [
        FULL_CONFLICT,
        {"entitlementId": "payments-release", "conflictsWith": "payments-entry", "heldSince": None},
    ]


async def test_a_superseded_or_unreadable_record_is_not_trusted(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The request record stays without its marker, and the note says it was not
    judged."""
    ticket_id = await created(client)
    [row] = await as_system(
        session, select(Decision).where(Decision.subject == f"ticket:{ticket_id}")
    )
    row.status, row.flow_id, row.flow_version, row.commit_sha = (
        DecisionStatus.DECIDED,
        "simple-sod",
        2,
        "6" * 40,
    )
    row.record = {"subject": "ticket:ACC-REQ-1", "verdict": "reject", "riskClass": "high"}
    row.input, row.decided_at = None, NOW
    await session.flush()
    assert (await client.get(f"/portal/requests/{ticket_id}")).json()["sodConflicts"] == [
        FULL_CONFLICT
    ]
    record = await session.scalar(
        select(Entity).where(Entity.id.like(f"%portal-request~{ticket_id.lower()}"))
    )
    assert record is not None
    assert record.attributes.get("assessmentNoted") is None
    assert await note(session) == 1
    [event] = await as_system(
        session,
        select(OutboxEvent).where(OutboxEvent.event_type == "identity.assessment_recorded"),
    )
    assert event.payload["verdict"] is None


async def _decided_without_conflicts(session: AsyncSession, ticket_id: str) -> None:
    """A flow that decided ``acceptable`` and found nothing (it cannot remove the floor)."""
    [row] = await as_system(
        session, select(Decision).where(Decision.subject == f"ticket:{ticket_id}")
    )
    row.status, row.flow_id, row.flow_version, row.commit_sha = (
        DecisionStatus.DECIDED,
        "simple-sod",
        3,
        "7" * 40,
    )
    row.record = {"subject": row.subject, "verdict": "acceptable", "riskClass": "low"}
    row.input, row.decided_at = None, NOW
    await session.flush()


async def test_the_catalog_floor_shows_in_every_state(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """While pending, the catalog check shows to the person and to step 1. A flow that says
    "acceptable" without findings cannot hide what the catalog finds."""
    ticket_id = await created(client)
    the_person_and_step_1 = ("jmeier", "droth")
    for who in the_person_and_step_1:
        caller.use(who)
        view = await client.get(f"/portal/requests/{ticket_id}")
        assert view.json()["sodConflicts"] == [FULL_CONFLICT], who
    inbox = await client.get("/approvals/inbox")
    [item] = inbox.json()["items"]
    assert item["sodConflicts"] == [FULL_CONFLICT]
    await _decided_without_conflicts(session, ticket_id)
    caller.use("jmeier")
    view = await client.get(f"/portal/requests/{ticket_id}")
    assert view.json()["sodConflicts"] == [FULL_CONFLICT]


async def test_an_approval_waits_for_a_pending_assessment(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Somebody who is not an approver is still forbidden first: the gate says nothing.
    After the window (the worker is slow or down) the line manager may decide, with the
    catalog's conflict in front of them."""
    ticket_id = await created(client)
    caller.use("droth")
    refused = await client.post(f"/tickets/{ticket_id}/decision", json=APPROVE)
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "sod_assessment_pending"
    not_an_approver = "tmeyer"
    caller.use(not_an_approver)
    assert (await client.post(f"/tickets/{ticket_id}/decision", json=APPROVE)).status_code in {
        403,
        404,
    }
    caller.use("droth")
    caller.now = NOW + SOD_PENDING_WINDOW + timedelta(seconds=1)
    later = await client.post(f"/tickets/{ticket_id}/decision", json=APPROVE)
    assert later.status_code == 200, later.text


async def test_an_approval_goes_ahead_once_assessed_or_fallen_back(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    fell_back = await created(client)
    await assess(session, fallback=FallbackReason.RUN_FAILED)
    caller.use("droth")
    response = await client.post(f"/tickets/{fell_back}/decision", json=APPROVE)
    assert response.status_code == 200, response.text
    view = await client.get(f"/portal/requests/{fell_back}")
    assert view.json()["sodConflicts"] == [FULL_CONFLICT]

    caller.use("jmeier")
    decided = await created(client, REQUEST | {"entitlementId": "payments-viewer", "endsAt": None})
    await assess(session)
    caller.use("droth")
    response = await client.post(f"/tickets/{decided}/decision", json=APPROVE)
    assert response.status_code == 200, response.text
