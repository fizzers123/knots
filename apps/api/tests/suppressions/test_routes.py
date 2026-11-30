"""FT-030 step 2b: the suppression routes over HTTP, against a database (ADR 0025 S4, S5).

- one refusing test per route-level refusal, each with its status and reason code;
- four-eyes: the creator is refused as approver, an incident responder is refused the peer
  step, the SOC lead step is required where the guardrails say so;
- a suppression takes effect only after its last required approval;
- the review (Q3): a flag suspends at once; only a SOC lead other than the creator resumes
  or ends it, with a note;
- the kill switch suspends every active suppression; its dry run (step 2c, NFR-16) names
  them and writes nothing;
- the incident's context (step 2c): the suppressed signals on its entities, per suppression;
- one audit record and one activity entry for every mutating route.

Database tests: the merge queue proves them (this PC refuses the test database).
"""

from datetime import datetime, timedelta

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.suppressions.service import GuardrailsInForce
from vibesoar_db.models import (
    Approval,
    Notification,
    OutboxEvent,
    Signal,
    Suppression,
    SuppressionMatch,
    SuppressionReviewRecord,
)
from vibesoar_db.rls import apply_system_scope

from .conftest import (
    CID_HOME,
    DC,
    HOME,
    NOW,
    PRINTER,
    Caller,
    as_system,
    assert_one_entry_and_record_each,
)

JsonBody = dict[str, object]
SCOPE: JsonBody = {
    "sourceId": "fortianalyzer",
    "kinds": ["alert"],
    "severities": ["medium"],
    "detection": {"category": "network-anomaly", "titlePrefix": "tcp_port_scan"},
    "entities": ["ip:198.51.100.110", PRINTER],
}
REASON = "Printer discovery of PRT-ZH-01 every hour, reported as a port scan."
NOTE = "The high alert was the patch run on the print server, not an attack."


def request(days: int = 7, **scope: object) -> JsonBody:
    return {
        "ticketId": HOME,
        "reason": REASON,
        "scope": {**SCOPE, **scope},
        "expiresAt": (NOW + timedelta(days=days)).isoformat(),
    }


async def outbox_count(session: AsyncSession) -> int:
    await apply_system_scope(session)
    return int(await session.scalar(select(func.count()).select_from(OutboxEvent)) or 0)


async def since(session: AsyncSession, count: int) -> list[OutboxEvent]:
    await apply_system_scope(session)
    rows = await session.scalars(select(OutboxEvent).order_by(OutboxEvent.id).offset(count))
    return list(rows)


async def row(session: AsyncSession, suppression_id: str) -> Suppression:
    await as_system(session)
    found = await session.scalar(
        select(Suppression)
        .where(Suppression.id == suppression_id)
        .execution_options(populate_existing=True)
    )
    assert found is not None
    return found


def reason(response: httpx.Response) -> tuple[int, str]:
    body = response.json()
    return response.status_code, str(body["details"]["reason"])


async def create(client: httpx.AsyncClient, caller: Caller, who: str, days: int = 7) -> JsonBody:
    caller.use(who)
    response = await client.post("/suppressions", json=request(days))
    assert response.status_code == 201, response.text
    body: JsonBody = response.json()
    return body


async def binding(client: httpx.AsyncClient, suppression_id: str) -> tuple[int, str, str]:
    detail = (await client.get(f"/suppressions/{suppression_id}")).json()
    waiting = detail["pendingRevision"] or detail["suppression"]["revision"]
    revision = next(r for r in detail["revisions"] if r["revision"] == waiting)
    return int(waiting), str(revision["scopeSha256"]), str(revision["previewSha256"])


async def decide(
    client: httpx.AsyncClient,
    caller: Caller,
    who: str,
    suppression_id: str,
    step: str = "peer",
    decision: str = "approve",
    **override: object,
) -> httpx.Response:
    caller.use(who)
    revision, scope_sha, preview_sha = await binding(client, suppression_id)
    body: JsonBody = {
        "revision": revision,
        "step": step,
        "decision": decision,
        "scopeSha256": scope_sha,
        "previewSha256": preview_sha,
        **override,
    }
    return await client.post(f"/suppressions/{suppression_id}/decision", json=body)


async def active(client: httpx.AsyncClient, caller: Caller) -> str:
    """The printer suppression of A. Vogel, approved by R. Keller (the demo's S9 path)."""
    created = await create(client, caller, "avogel")
    approved = await decide(client, caller, "rkeller", str(created["id"]))
    assert approved.status_code == 200, approved.text
    return str(created["id"])


async def add_match(session: AsyncSession, suppression_id: str, at: datetime) -> int:
    await as_system(session)
    match = SuppressionMatch(
        suppression_id=suppression_id,
        revision=1,
        source_id="fortianalyzer",
        external_id="fa-1",
        kind="alert",
        severity="medium",
        observed_at=at,
        matched_at=at,
        entity_ids=[PRINTER],
        classification="confidential",
        outcome="suppressed",
    )
    session.add(match)
    await session.flush()
    return match.id


async def test_the_printer_request_waits_for_its_peer_then_takes_effect(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    created = await create(client, caller, "avogel")
    assert (created["state"], created["startsAt"]) == ("requested", None)
    caller.use("avogel")
    detail = (await client.get(f"/suppressions/{created['id']}")).json()
    assert detail["revisions"][0]["approvalSteps"] == ["peer"]
    assert detail["revisions"][0]["preview"]["previewSha256"]
    await as_system(session)
    notified = await session.scalar(
        select(func.count())
        .select_from(Notification)
        .where(Notification.kind == "suppression_approval", Notification.user_id == "rkeller")
    )
    assert notified == 1, "the L2 peer of the team is told, by ids only"

    approved = await decide(client, caller, "rkeller", str(created["id"]))
    assert approved.status_code == 200, approved.text
    assert (approved.json()["state"], approved.json()["startsAt"]) == (
        "active",
        NOW.isoformat().replace("+00:00", "Z"),
    )
    found = await since(session, before)
    assert [e.event_type for e in found] == ["suppression.requested", "suppression.approved"]
    assert all(REASON not in str(e.payload) for e in found)
    await assert_one_entry_and_record_each(session, found)
    await as_system(session)
    decision = await session.scalar(select(Approval).where(Approval.subject_type == "suppression"))
    assert decision is not None
    assert (decision.subject_id, decision.step, decision.approver_id) == (
        f"{created['id']}:1",
        1,
        "rkeller",
    )


async def test_the_preview_counts_and_names_the_steps(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("rkeller")
    before = await outbox_count(session)
    response = await client.post(
        "/suppressions/preview",
        json={
            "ticketId": HOME,
            "scope": SCOPE,
            "expiresAt": (NOW + timedelta(days=30)).isoformat(),
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["approvalSteps"] == ["peer", "soc_lead"]
    assert body["refusals"] == []
    assert await outbox_count(session) == before, "a preview writes nothing"


async def test_a_refused_request_names_its_reason_and_writes_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("avogel")
    before = await outbox_count(session)
    response = await client.post("/suppressions", json=request(days=30))
    assert reason(response) == (422, "scope_too_wide_for_role")
    assert await outbox_count(session) == before


async def test_without_guardrails_nothing_is_created_or_decided(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    created = await create(client, caller, "avogel")
    caller.guardrails = GuardrailsInForce(None, None)
    caller.use("avogel")
    assert reason(await client.post("/suppressions", json=request())) == (
        422,
        "guardrails_unavailable",
    )
    assert reason(await decide(client, caller, "rkeller", str(created["id"]))) == (
        422,
        "guardrails_unavailable",
    )


async def test_four_eyes_the_creator_is_refused_as_approver(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    created = await create(client, caller, "rkeller")
    assert reason(await decide(client, caller, "rkeller", str(created["id"]))) == (
        403,
        "approver_is_creator",
    )


async def test_four_eyes_an_incident_responder_is_refused_the_peer_step(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    created = await create(client, caller, "avogel")
    assert reason(await decide(client, caller, "mbrunner", str(created["id"]))) == (
        403,
        "approver_lacks_role",
    )


async def test_an_l1_analyst_never_approves(client: httpx.AsyncClient, caller: Caller) -> None:
    created = await create(client, caller, "rkeller")
    assert reason(await decide(client, caller, "avogel", str(created["id"]))) == (
        403,
        "approver_lacks_role",
    )


async def test_a_decision_bound_to_another_preview_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    created = await create(client, caller, "avogel")
    response = await decide(client, caller, "rkeller", str(created["id"]), previewSha256="0" * 64)
    assert reason(response) == (409, "binding_mismatch")


async def test_the_soc_lead_step_is_required_where_the_guardrails_say_so(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """30 days is above ``daysAbove: 7``: a peer and a SOC lead, and nothing takes effect
    before the last of them (Q2)."""
    created = await create(client, caller, "rkeller", days=30)
    sid = str(created["id"])
    peer = await decide(client, caller, "lfischer", sid)
    assert peer.status_code == 200, peer.text
    assert (peer.json()["state"], peer.json()["startsAt"]) == ("requested", None)
    not_a_lead = await decide(client, caller, "lfischer", sid, step="soc_lead")
    assert reason(not_a_lead) == (403, "approver_already_approved")
    second_l2 = await decide(client, caller, "avogel", sid, step="soc_lead")
    assert reason(second_l2)[0] == 403
    before = await outbox_count(session)
    lead = await decide(client, caller, "kzimmermann", sid, step="soc_lead")
    assert lead.status_code == 200, lead.text
    assert lead.json()["state"] == "active"
    found = await since(session, before)
    assert [e.event_type for e in found] == ["suppression.approved"]
    await assert_one_entry_and_record_each(session, found)
    twice = await decide(client, caller, "pfrei", sid, step="soc_lead")
    assert reason(twice) == (409, "state_not_allowed")


async def test_a_rejection_ends_the_request(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    created = await create(client, caller, "avogel")
    before = await outbox_count(session)
    rejected = await decide(client, caller, "rkeller", str(created["id"]), decision="reject")
    assert rejected.json()["state"] == "rejected"
    found = await since(session, before)
    assert [e.event_type for e in found] == ["suppression.rejected"]
    await assert_one_entry_and_record_each(session, found)


async def test_only_the_creator_withdraws_a_request(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    created = await create(client, caller, "avogel")
    sid = str(created["id"])
    caller.use("rkeller")
    assert reason(await client.post(f"/suppressions/{sid}/withdrawal", json={})) == (
        403,
        "not_the_creator",
    )
    caller.use("avogel")
    before = await outbox_count(session)
    done = await client.post(f"/suppressions/{sid}/withdrawal", json={})
    assert done.json()["state"] == "withdrawn"
    found = await since(session, before)
    assert [e.event_type for e in found] == ["suppression.withdrawn"]
    await assert_one_entry_and_record_each(session, found)
    assert reason(await client.post(f"/suppressions/{sid}/withdrawal", json={})) == (
        409,
        "state_not_allowed",
    )


async def test_the_creator_or_a_soc_lead_ends_it(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    sid = await active(client, caller)
    body = {"reason": "The printer discovery was switched off today."}
    caller.use("rkeller")
    assert reason(await client.post(f"/suppressions/{sid}/end", json=body)) == (
        403,
        "end_not_allowed",
    )
    caller.use("avogel")
    before = await outbox_count(session)
    ended = await client.post(f"/suppressions/{sid}/end", json=body)
    assert ended.json()["state"] == "ended"
    found = await since(session, before)
    assert [e.event_type for e in found] == ["suppression.ended"]
    await assert_one_entry_and_record_each(session, found)
    assert reason(await client.post(f"/suppressions/{sid}/end", json=body)) == (
        409,
        "state_not_allowed",
    )


async def test_a_renewal_is_a_new_revision_approved_like_a_creation(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    created = await create(client, caller, "rkeller", days=30)
    sid = str(created["id"])
    assert (await decide(client, caller, "lfischer", sid)).status_code == 200
    assert (await decide(client, caller, "kzimmermann", sid, step="soc_lead")).status_code == 200
    caller.use("avogel")
    early = await client.post(
        f"/suppressions/{sid}/renewal",
        json={"expiresAt": (NOW + timedelta(days=37)).isoformat()},
    )
    assert reason(early) == (422, "renewal_too_early")
    caller.now = NOW + timedelta(days=25)
    before = await outbox_count(session)
    renewal = await client.post(
        f"/suppressions/{sid}/renewal",
        json={"expiresAt": (caller.now + timedelta(days=7)).isoformat()},
    )
    assert renewal.status_code == 200, renewal.text
    assert renewal.json()["pendingRevision"] == 2
    assert renewal.json()["state"] == "active", "the record stays in force meanwhile"
    again = await client.post(
        f"/suppressions/{sid}/renewal",
        json={"expiresAt": (caller.now + timedelta(days=7)).isoformat()},
    )
    assert reason(again) == (409, "renewal_pending")
    creator = await decide(client, caller, "rkeller", sid)
    assert reason(creator) == (403, "approver_is_creator"), "the creator never decides"
    renewer = await decide(client, caller, "avogel", sid)
    assert reason(renewer) == (403, "approver_is_creator"), "nor the renewal's requester"
    approved = await decide(client, caller, "lfischer", sid)
    assert approved.status_code == 200, approved.text
    body = approved.json()
    assert (body["revision"], body["renewals"], body["pendingRevision"]) == (2, 1, None)
    found = await since(session, before)
    assert [e.event_type for e in found] == [
        "suppression.renewal_requested",
        "suppression.renewed",
    ]
    await assert_one_entry_and_record_each(session, found)


async def test_a_flag_suspends_at_once_and_only_another_soc_lead_resumes_with_a_note(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    sid = await active(client, caller)
    match_id = await add_match(session, sid, NOW + timedelta(minutes=5))
    caller.use("rkeller")
    before = await outbox_count(session)
    flagged = await client.post(
        f"/suppressions/{sid}/matches/{match_id}/flag",
        json={"note": "This sweep came from a host that is not the print server."},
    )
    assert flagged.status_code == 200, flagged.text
    assert (flagged.json()["state"], flagged.json()["reviewReason"]) == (
        "suspended",
        "review_required",
    )
    found = await since(session, before)
    assert [e.event_type for e in found] == ["suppression.review_required"]
    await assert_one_entry_and_record_each(session, found)
    again = await client.post(
        f"/suppressions/{sid}/matches/{match_id}/flag",
        json={"note": "This sweep came from a host that is not the print server."},
    )
    assert reason(again) == (409, "already_flagged")

    resume = {"decision": "resume", "note": NOTE}
    caller.use("lfischer")
    assert reason(await client.post(f"/suppressions/{sid}/review", json=resume)) == (
        403,
        "reviewer_lacks_role",
    )
    caller.use("kzimmermann")
    no_note = await client.post(f"/suppressions/{sid}/review", json={"decision": "resume"})
    assert no_note.status_code == 422, "a review always has a note"
    before = await outbox_count(session)
    resumed = await client.post(f"/suppressions/{sid}/review", json=resume)
    assert resumed.status_code == 200, resumed.text
    assert (resumed.json()["state"], resumed.json()["reviewedBy"]) == ("active", "kzimmermann")
    assert resumed.json()["expiresAt"] == (NOW + timedelta(days=7)).isoformat().replace(
        "+00:00", "Z"
    ), "resuming leaves the expiry unchanged"
    found = await since(session, before)
    assert [e.event_type for e in found] == ["suppression.resumed"]
    assert NOTE not in str(found[0].payload)
    await assert_one_entry_and_record_each(session, found)
    assert reason(await client.post(f"/suppressions/{sid}/review", json=resume)) == (
        409,
        "state_not_allowed",
    )


async def test_the_creator_never_reviews_their_own_suppression(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """P. Frei works in SOC L1 as well, so she creates on its problem ticket (``work``)."""
    created = await create(client, caller, "pfrei")
    sid = str(created["id"])
    assert (await decide(client, caller, "rkeller", sid)).status_code == 200
    match_id = await add_match(session, sid, NOW + timedelta(minutes=5))
    caller.use("rkeller")
    await client.post(
        f"/suppressions/{sid}/matches/{match_id}/flag",
        json={"note": "This sweep came from a host that is not the print server."},
    )
    caller.use("pfrei")
    ended = await client.post(f"/suppressions/{sid}/review", json={"decision": "end", "note": NOTE})
    assert reason(ended) == (403, "reviewer_is_creator")
    caller.use("kzimmermann")
    before = await outbox_count(session)
    ended = await client.post(f"/suppressions/{sid}/review", json={"decision": "end", "note": NOTE})
    assert ended.json()["state"] == "ended"
    found = await since(session, before)
    assert [e.event_type for e in found] == ["suppression.ended"]
    await assert_one_entry_and_record_each(session, found)


async def test_the_kill_switch_suspends_every_active_suppression(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    first = await active(client, caller)
    second = await active(client, caller)
    body = {"reason": "Major incident: every suppression stops at once."}
    caller.use("rkeller")
    assert reason(await client.post("/suppressions/suspend-all", json=body)) == (
        403,
        "reviewer_lacks_role",
    )
    caller.use("kzimmermann")
    before = await outbox_count(session)
    result = await client.post("/suppressions/suspend-all", json=body)
    assert result.status_code == 200, result.text
    assert sorted(result.json()["suspendedIds"]) == sorted([first, second])
    for sid in (first, second):
        found = await row(session, sid)
        assert (found.state, found.review_reason) == ("suspended", "suspended_all")
    events = await since(session, before)
    assert [e.event_type for e in events] == ["suppression.suspended"] * 2
    await assert_one_entry_and_record_each(session, events)
    await as_system(session)
    reasons = await session.scalar(
        select(func.count())
        .select_from(SuppressionReviewRecord)
        .where(SuppressionReviewRecord.trigger == "suspended_all")
    )
    assert reasons == 2, "the reason is kept per suppression, never in an event"


async def test_a_preview_without_a_home_checks_as_for_a_new_problem_ticket(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Step 2c: "a new problem ticket" is created only on request, so the preview names the
    steps and refusals as for an open problem ticket of the caller's detection team."""
    body = {k: v for k, v in request().items() if k not in ("ticketId", "reason")}
    caller.use("avogel")
    before = await outbox_count(session)
    answer = await client.post("/suppressions/preview", json=body)
    assert answer.status_code == 200, answer.text
    assert (answer.json()["approvalSteps"], answer.json()["refusals"]) == (["peer"], [])
    wide = await client.post(
        "/suppressions/preview", json={**body, "expiresAt": (NOW + timedelta(days=30)).isoformat()}
    )
    assert "scope_too_wide_for_role" in wide.json()["refusals"]
    dc = await client.post(
        "/suppressions/preview", json={**body, "scope": {**SCOPE, "entities": [DC]}}
    )
    assert "tier0_scope" in dc.json()["refusals"]
    assert await since(session, before) == [], "a preview writes nothing"


async def test_the_kill_switch_dry_run_names_them_and_writes_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    first = await active(client, caller)
    body = {"reason": "Major incident: every suppression stops at once.", "dryRun": True}
    caller.use("rkeller")
    assert reason(await client.post("/suppressions/suspend-all", json=body)) == (
        403,
        "reviewer_lacks_role",
    ), "the dry run is refused to whoever may not suspend"
    caller.use("kzimmermann")
    before = await outbox_count(session)
    result = await client.post("/suppressions/suspend-all", json=body)
    assert result.status_code == 200, result.text
    assert result.json() == {"suspendedIds": [first], "dryRun": True}
    assert (await row(session, first)).state == "active"
    assert await since(session, before) == [], "a dry run writes no event, record or note"
    await as_system(session)
    kept = await session.scalar(select(func.count()).select_from(SuppressionReviewRecord))
    assert kept == 0


async def test_the_incident_context_counts_what_was_suppressed_on_its_entities(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A match older than 30 days does not count. A reader below the cid incident's
    classification gets a 404, as if it did not exist."""
    sid = await active(client, caller)
    await add_match(session, sid, NOW - timedelta(days=2))
    await add_match(session, sid, NOW - timedelta(hours=1))
    await add_match(session, sid, NOW - timedelta(days=31))
    await as_system(session)
    session.add(
        Signal(
            source_id="defender-xdr",
            external_id="dx-high-1",
            kind="alert",
            severity="high",
            title="Credential theft on the print server",
            observed_at=NOW,
            received_at=NOW,
            entity_refs=[PRINTER],
            ticket_id=CID_HOME,
            disposition="correlated",
            classification="confidential",
        )
    )
    await session.flush()
    caller.use("rkeller")
    before = await outbox_count(session)
    found = await client.get("/suppressions/context", params={"ticketId": CID_HOME})
    assert found.status_code == 200, found.text
    body = found.json()
    assert [(i["suppressionId"], i["entityId"], i["count"]) for i in body["items"]] == [
        (sid, PRINTER, 2)
    ]
    assert body["items"][0]["state"] == "active"
    assert await since(session, before) == [], "a read: no event"
    caller.use("avogel")
    hidden = await client.get("/suppressions/context", params={"ticketId": CID_HOME})
    assert hidden.status_code == 404
    caller.use("rkeller")
    nothing = await client.get("/suppressions/context", params={"ticketId": HOME})
    assert (nothing.status_code, nothing.json()["items"]) == (200, [])


async def test_reads_and_the_evidence_report(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    sid = await active(client, caller)
    await add_match(session, sid, NOW + timedelta(minutes=5))
    caller.use("avogel")
    listed = (await client.get("/suppressions", params={"ticketId": HOME})).json()
    assert [s["id"] for s in listed["items"]] == [sid]
    matches = (await client.get(f"/suppressions/{sid}/matches")).json()
    assert [m["outcome"] for m in matches["items"]] == ["suppressed"]
    window = {
        "since": (NOW - timedelta(days=1)).isoformat(),
        "until": (NOW + timedelta(days=1)).isoformat(),
    }
    refused = await client.get("/suppressions/evidence", params=window)
    assert refused.status_code == 403
    caller.use("aweber")
    before = await outbox_count(session)
    report = await client.get("/suppressions/evidence", params=window)
    assert report.status_code == 200, report.text
    (item,) = report.json()["items"]
    assert (item["id"], item["suppressed"], len(item["approvals"])) == (sid, 1, 1)
    found = await since(session, before)
    assert [(e.event_type, e.payload.get("ticketId")) for e in found] == [
        ("suppression.evidence_read", None)
    ], "one audit record per read, no activity entry"


async def test_an_unknown_or_unreadable_suppression_is_not_found(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """An auditor reads it (``suppression.read`` is global)."""
    caller.use("avogel")
    assert (await client.get("/suppressions/SUP-999")).status_code == 404
    sid = await active(client, caller)
    caller.use("aweber")
    assert (await client.get(f"/suppressions/{sid}")).status_code == 200
