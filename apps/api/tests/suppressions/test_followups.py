"""FT-092: the suppressions' follow-ups over HTTP, against a database.

- **The SOC lead step** (ADR 0025 Q1): the SOC leads own ``detection``, so a SOC lead of the
  owner team (``owner_for``: ``soc-leads``) decides the SOC lead step, though K. Zimmermann
  is in no detection or UEBA team; a SOC lead outside it, an L2 analyst and the creator are
  refused, each with its reason code. The peer step is unchanged.
- **The suppression inbox over HTTP** (``listApprovalInbox``): each person sees the step
  they may fill now, bound to the revision and its hashes, and nothing once it is filled.
- **The true-positive scan of an incident raised through the API** (S4 trigger 1): an
  analyst raises an incident to ``high`` with ``updateTicket``; no detection path saw it,
  and the next sweep suspends the suppression that hides signals on its entities.
"""

from collections.abc import Iterator
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Priority
from vibesoar_db.models import Signal, SuppressionReviewRecord, Ticket
from vibesoar_policy.config.detection.active import use_detection
from vibesoar_policy.config.detection.compiler import compile_baseline
from vibesoar_worker.suppressions.sweep import sweep

from .conftest import NOW, PRINTER, Caller, as_system, assert_one_entry_and_record_each
from .test_routes import active, create, decide, outbox_count, reason, row, since

RAISED = "SEC-INC-48993"


@pytest.fixture
def loaded() -> Iterator[None]:
    """The inbox reads the guardrails of the loaded ``detection`` version (version 1)."""
    with use_detection(compile_baseline()):
        yield


async def test_a_soc_lead_of_the_owner_team_decides_the_soc_lead_step(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """S9 step 4: a 30-day request needs the peer and the SOC lead; K. Zimmermann
    (``soc-leads`` only, capability orchestration) fills the SOC lead step."""
    an_l2_analysts_width = 30
    created = await create(client, caller, "rkeller", days=an_l2_analysts_width)
    sid = str(created["id"])
    own = await decide(client, caller, "rkeller", sid, step="soc_lead")
    assert reason(own) == (403, "approver_is_creator")
    l2 = await decide(client, caller, "lfischer", sid, step="soc_lead")
    assert reason(l2) == (403, "approver_lacks_role"), "an L2 analyst is no SOC lead"
    outside = await decide(client, caller, "lwolf", sid, step="soc_lead")
    assert reason(outside) == (403, "approver_lacks_role"), "a SOC lead outside soc-leads"
    assert (await decide(client, caller, "lfischer", sid)).status_code == 200
    before = await outbox_count(session)
    lead = await decide(client, caller, "kzimmermann", sid, step="soc_lead")
    assert lead.status_code == 200, lead.text
    assert lead.json()["state"] == "active"
    found = await since(session, before)
    assert [e.event_type for e in found] == ["suppression.approved"]
    await assert_one_entry_and_record_each(session, found)


async def test_the_owner_team_alone_never_fills_the_peer_step(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The peer is an L2 analyst or a SOC lead of a detection or UEBA team (Q2).

    L. Wolf leads in a detection team: the peer step, but not the SOC lead step."""
    created = await create(client, caller, "rkeller", days=30)
    sid = str(created["id"])
    refused = await decide(client, caller, "kzimmermann", sid)
    assert reason(refused) == (403, "approver_lacks_role")
    assert (await decide(client, caller, "lwolf", sid)).status_code == 200


async def inbox(client: httpx.AsyncClient, caller: Caller, who: str) -> list[dict[str, object]]:
    caller.use(who)
    response = await client.get("/approvals/inbox", params={"subjectType": "suppression"})
    assert response.status_code == 200, response.text
    items: list[dict[str, object]] = response.json()["items"]
    return items


def step_of(item: dict[str, object]) -> tuple[str, int, int]:
    return str(item["subjectId"]), int(str(item["step"])), int(str(item["stepsTotal"]))


async def test_the_inbox_offers_each_person_the_step_they_may_fill(
    client: httpx.AsyncClient, caller: Caller, loaded: None
) -> None:
    """The steps are decided with what the inbox showed: the peer step, then the SOC lead
    step."""
    created = await create(client, caller, "rkeller", days=30)
    sid = str(created["id"])
    subject = f"{sid}:1"
    assert await inbox(client, caller, "rkeller") == [], "never the creator"
    assert await inbox(client, caller, "avogel") == [], "an L1 analyst never approves"
    assert await inbox(client, caller, "mbrunner") == [], "an incident responder never approves"
    assert await inbox(client, caller, "aweber") == [], "internal audit reads, never decides"
    [peer] = await inbox(client, caller, "lfischer")
    assert step_of(peer) == (subject, 1, 2)
    detail = (await client.get(f"/suppressions/{sid}")).json()
    revision = detail["revisions"][0]
    shown = peer["suppression"]
    assert isinstance(shown, dict)
    assert (shown["suppressionId"], shown["revision"], shown["days"]) == (sid, 1, 30)
    assert (shown["scopeSha256"], shown["previewSha256"]) == (
        revision["scopeSha256"],
        revision["previewSha256"],
    )
    assert "reason" not in shown, "the reason text stays on the creating ticket"
    [lead] = await inbox(client, caller, "kzimmermann")
    assert step_of(lead) == (subject, 2, 2), "the owner team's SOC lead: the SOC lead step"
    [wolf] = await inbox(client, caller, "lwolf")
    assert step_of(wolf) == (subject, 1, 2), "outside the owner team: the peer step only"

    caller.use("lfischer")
    body = {
        "revision": 1,
        "step": "peer",
        "decision": "approve",
        "scopeSha256": shown["scopeSha256"],
        "previewSha256": shown["previewSha256"],
    }
    approved = await client.post(f"/suppressions/{sid}/decision", json=body)
    assert approved.status_code == 200, approved.text
    assert await inbox(client, caller, "lfischer") == [], "one person fills one step"
    assert await inbox(client, caller, "lwolf") == [], "the peer step is filled"
    [lead] = await inbox(client, caller, "kzimmermann")
    steps = lead["steps"]
    assert isinstance(steps, list)
    assert [(s["label"], s["status"], s["approverId"]) for s in steps] == [
        ("suppression_peer", "approved", "lfischer"),
        ("soc_lead", "pending", None),
    ]
    caller.use("kzimmermann")
    final = await client.post(f"/suppressions/{sid}/decision", json=body | {"step": "soc_lead"})
    assert final.status_code == 200, final.text
    assert final.json()["state"] == "active"
    for who in ("lfischer", "kzimmermann", "lwolf", "pfrei"):
        assert await inbox(client, caller, who) == [], f"{who}: nothing waits"


async def test_an_incident_raised_to_high_through_the_api_suspends_the_suppression(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A medium incident, a day old, is left alone by the scan of the last ten minutes. Raised
    to high, it suspends the suppression. The next sweep overlaps the same ten minutes: one
    review per incident, never twice."""
    sid = await active(client, caller)
    await as_system(session)
    session.add(
        Ticket(
            id=RAISED,
            type="incident",
            title="Unusual print jobs on PRT-ZH-01",
            description_md="",
            state="in_progress",
            priority=Priority.MEDIUM,
            classification="confidential",
            cid_fields=[],
            assignment_group_id="soc-l1",
            created_at=NOW - timedelta(days=1),
        )
    )
    await session.flush()
    session.add(
        Signal(
            source_id="defender-xdr",
            external_id="dx-medium-1",
            kind="alert",
            severity="medium",
            title="Unusual spooler activity",
            observed_at=NOW - timedelta(days=1),
            received_at=NOW - timedelta(days=1),
            entity_refs=[PRINTER],
            ticket_id=RAISED,
            disposition="correlated",
            classification="confidential",
        )
    )
    await session.flush()
    guardrails = compile_baseline().guardrails

    report = await sweep(session, NOW + timedelta(minutes=1), guardrails)
    assert sid not in report.reviewed
    assert (await row(session, sid)).state == "active"

    caller.use("rkeller")
    raised = await client.patch(f"/tickets/{RAISED}", json={"priority": "high"})
    assert raised.status_code == 200, raised.text
    before = await outbox_count(session)
    report = await sweep(session, NOW + timedelta(minutes=1), guardrails)
    assert report.reviewed == [sid]
    suspended = await row(session, sid)
    assert (suspended.state, suspended.review_reason) == ("suspended", "review_required")
    await as_system(session)
    [review] = list(
        await session.scalars(
            select(SuppressionReviewRecord).where(SuppressionReviewRecord.suppression_id == sid)
        )
    )
    assert (review.trigger, review.trigger_ref, review.ticket_id) == (
        "true_positive",
        f"ticket:{RAISED}",
        RAISED,
    )
    found = await since(session, before)
    assert [e.event_type for e in found] == [
        "suppression.review_required",
        "suppression.review_noted",
    ]
    await assert_one_entry_and_record_each(session, found)
    again = await sweep(session, NOW + timedelta(minutes=2), guardrails)
    assert again.reviewed == []
