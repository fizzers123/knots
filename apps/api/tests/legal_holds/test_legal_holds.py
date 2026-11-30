"""AN-024 (ADR 0029 IR7): ordering a hold over tickets with their children and links, its
external tasks, the four-eyes release, the list, and what each writes."""

import json
from dataclasses import replace
from typing import Final

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Role
from vibesoar_db.models import LegalHoldObject, OutboxEvent
from vibesoar_policy.active import use_policy
from vibesoar_policy.policy_set import ApprovalRequirement, ApprovalStep, ApproverScope

from .conftest import (
    CHILD,
    COVERED,
    DLP,
    EXCEPTION,
    GRANDCHILD,
    OTHER,
    PARENT,
    REASON,
    REFERENCE,
    Caller,
    assert_one_entry_and_record_each,
    assert_one_record_and_no_entry_each,
    demo,
    outbox_count,
    outbox_since,
    system,
    under_demo,
)

RELEASE_REASON: Final = "Settlement signed; Legal no longer needs the evidence frozen."
ORDER: Final = {"legalReference": REFERENCE, "reason": REASON, "ticketIds": [DLP]}


async def _order(client: httpx.AsyncClient, **changes: object) -> dict[str, object]:
    response = await client.post("/legal-holds", json={**ORDER, **changes})
    assert response.status_code == 201, response.text
    body = response.json()
    assert isinstance(body, dict)
    return body


def _no_free_text(events: list[OutboxEvent]) -> None:
    dumped = json.dumps([e.payload for e in events])
    for text_value in (REASON, REFERENCE, RELEASE_REASON, "Subject A's mailbox", "EXO-HOLD-42"):
        assert text_value not in dumped


async def test_baseline_version_1_gives_nobody_a_hold_right(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    for name in ("ylang", "aweber", "rkeller", "tadmin"):
        caller.use(name)
        ordered = await client.post("/legal-holds", json=ORDER)
        assert (ordered.status_code, ordered.json()["details"]) == (403, {"reason": "no_rule"})
        listed = await client.get("/legal-holds")
        assert listed.status_code == 403


async def test_only_legal_counsel_orders_a_hold(client: httpx.AsyncClient, caller: Caller) -> None:
    with under_demo():
        for name in ("aweber", "rkeller", "rhuber", "tadmin"):
            caller.use(name)
            response = await client.post("/legal-holds", json=ORDER)
            assert response.status_code == 403, name


async def test_an_order_holds_the_tickets_children_links_and_their_evidence(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    with under_demo():
        hold = await _order(client)
    held = sorted([PARENT, DLP, CHILD, GRANDCHILD])
    assert str(hold["id"]).startswith("LH-")
    assert (hold["status"], hold["orderedBy"], hold["ticketIds"]) == ("active", "ylang", held)
    assert hold["objectCounts"] == {
        "ticket": 4,
        "attachment": 1,
        "signal": 1,
        "enrichment_snapshot": 1,
    }
    events = await outbox_since(session, before)
    assert sorted((e.event_type, e.aggregate_id) for e in events) == [
        ("legal_hold.ordered", t) for t in held
    ]
    _no_free_text(events)
    assert all(e.payload["legalHoldId"] == hold["id"] for e in events)
    await assert_one_entry_and_record_each(session, events)


async def test_the_counsel_holds_tickets_above_their_own_clearance(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """``ylang`` is cleared for ``internal`` only; the confidential tickets are held anyway,
    and the answer carries ids and counts, never their content."""
    with under_demo():
        hold = await _order(client)
    rows = await system(
        session, select(LegalHoldObject.object_id).where(LegalHoldObject.hold_id == hold["id"])
    )
    assert DLP in [str(r) for r in rows]
    assert set(hold) >= {"ticketIds", "objectCounts"}
    assert "title" not in json.dumps(hold)


async def test_children_and_links_are_optional(client: httpx.AsyncClient) -> None:
    with under_demo():
        hold = await _order(client, includeChildren=False, includeLinks=False)
    assert hold["ticketIds"] == [DLP]


async def test_a_security_exception_holds_what_it_covers(client: httpx.AsyncClient) -> None:
    with under_demo():
        hold = await _order(client, ticketIds=[EXCEPTION])
    assert hold["ticketIds"] == sorted([EXCEPTION, COVERED])


async def test_an_unknown_ticket_is_refused_by_its_index(client: httpx.AsyncClient) -> None:
    with under_demo():
        response = await client.post(
            "/legal-holds", json={**ORDER, "ticketIds": [DLP, "SEC-INC-40001"]}
        )
    assert response.status_code == 422
    assert response.json()["details"] == {"field": "ticketIds", "index": 1}


async def test_an_external_hold_is_tracked_and_confirmed_once(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    with under_demo():
        hold = await _order(client)
        before = await outbox_count(session)
        added = await client.post(
            f"/legal-holds/{hold['id']}/tasks",
            json={"product": "exchange", "objectRef": "Subject A's mailbox"},
        )
        assert added.status_code == 201, added.text
        [task] = added.json()["tasks"]
        assert (task["product"], task["confirmedAt"]) == ("exchange", None)
        url = f"/legal-holds/{hold['id']}/tasks/{task['id']}/confirm"
        confirmed = await client.post(url, json={"productReference": "EXO-HOLD-42"})
        assert confirmed.status_code == 200, confirmed.text
        [done] = confirmed.json()["tasks"]
        assert (done["confirmedBy"], done["productReference"]) == ("ylang", "EXO-HOLD-42")
        again = await client.post(url, json={"productReference": "EXO-HOLD-43"})
        assert (again.status_code, again.json()["details"]) == (409, {"reason": "task_confirmed"})
        missing = await client.post(
            f"/legal-holds/{hold['id']}/tasks/00000000-0000-4000-8000-000000000000/confirm",
            json={"productReference": "EXO-HOLD-44"},
        )
        assert missing.status_code == 404
    events = await outbox_since(session, before)
    kinds = sorted({e.event_type for e in events})
    assert kinds == ["legal_hold.task_added", "legal_hold.task_confirmed"]
    ticket_ids = hold["ticketIds"]
    assert isinstance(ticket_ids, list)
    assert len(events) == 2 * len(ticket_ids)
    _no_free_text(events)
    await assert_one_entry_and_record_each(session, events)


async def _request_release(client: httpx.AsyncClient, caller: Caller, hold_id: str) -> None:
    caller.use("mkessler")
    response = await client.post(f"/legal-holds/{hold_id}/release", json={"reason": RELEASE_REASON})
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "release_requested"


async def test_a_release_needs_a_second_person_never_the_requester_or_the_orderer(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with under_demo():
        hold = await _order(client)
        hold_id = str(hold["id"])
        before = await outbox_count(session)
        await _request_release(client, caller, hold_id)
        again = await client.post(
            f"/legal-holds/{hold_id}/release", json={"reason": RELEASE_REASON}
        )
        assert (again.status_code, again.json()["details"]) == (409, {"reason": "release_pending"})
        decide = f"/legal-holds/{hold_id}/release/decision"
        for name, reason in (("mkessler", "release_requester"), ("ylang", "hold_orderer")):
            caller.use(name)
            refused = await client.post(decide, json={"decision": "approve"})
            assert (refused.status_code, refused.json()["details"]) == (403, {"reason": reason})
        for name in ("aweber", "rhuber", "rkeller", "tadmin"):
            caller.use(name)
            assert (await client.post(decide, json={"decision": "approve"})).status_code == 403
        caller.use("tbrunner")
        released = await client.post(decide, json={"decision": "approve", "note": "ok"})
        assert released.status_code == 200, released.text
        body = released.json()
        assert body["status"] == "released"
        assert body["releasedAt"] is not None
        assert (body["release"]["decision"], body["release"]["decidedBy"]) == (
            "approve",
            "tbrunner",
        )
        caller.use("ylang")
        late = await client.post(
            f"/legal-holds/{hold_id}/tasks", json={"product": "onedrive", "objectRef": "x"}
        )
        assert (late.status_code, late.json()["details"]) == (409, {"reason": "hold_released"})
    active = await session.scalar(text("SELECT legal_hold_active('ticket', :t)"), {"t": DLP})
    assert active is False
    events = await outbox_since(session, before)
    assert {e.event_type for e in events} == {
        "legal_hold.release_requested",
        "legal_hold.released",
    }
    _no_free_text(events)
    await assert_one_entry_and_record_each(session, events)


async def test_a_held_tickets_title_and_description_are_never_overwritten(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """AN-090 (ADR 0029 IR7): a hold freezes the work item's record. Its title and
    description are stored once, so under a hold ``updateTicket`` refuses to overwrite
    them (409 ``legal_hold``, nothing written); other fields and comments go on. After the
    release they change again."""
    with under_demo():
        hold = await _order(client)
        caller.use("rkeller")
        before = await outbox_count(session)
        for change in ({"descriptionMd": "Nothing happened."}, {"title": "Nothing"}):
            refused = await client.patch(f"/tickets/{DLP}", json=change)
            assert refused.status_code == 409, refused.text
            assert refused.json()["details"] == {"reason": "legal_hold"}
        assert await outbox_count(session) == before
        priority = await client.patch(f"/tickets/{DLP}", json={"priority": "high"})
        assert priority.status_code == 200, priority.text
        await _request_release(client, caller, str(hold["id"]))
        caller.use("tbrunner")
        released = await client.post(
            f"/legal-holds/{hold['id']}/release/decision",
            json={"decision": "approve", "note": "ok"},
        )
        assert released.status_code == 200, released.text
        caller.use("rkeller")
        changed = await client.patch(f"/tickets/{DLP}", json={"descriptionMd": "Updated."})
        assert changed.status_code == 200, changed.text


async def test_a_rejected_release_keeps_the_hold_and_a_new_request_may_follow(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with under_demo():
        hold = await _order(client)
        hold_id = str(hold["id"])
        await _request_release(client, caller, hold_id)
        caller.use("tbrunner")
        kept = await client.post(
            f"/legal-holds/{hold_id}/release/decision", json={"decision": "reject"}
        )
        assert kept.status_code == 200, kept.text
        assert (kept.json()["status"], kept.json()["release"]["decision"]) == ("active", "reject")
        nothing = await client.post(
            f"/legal-holds/{hold_id}/release/decision", json={"decision": "approve"}
        )
        assert (nothing.status_code, nothing.json()["details"]) == (
            409,
            {"reason": "no_open_release"},
        )
        await _request_release(client, caller, hold_id)


async def test_without_a_release_step_nobody_releases(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with under_demo():
        hold = await _order(client)
        await _request_release(client, caller, str(hold["id"]))
        caller.use("tbrunner")
        with use_policy(replace(demo().policy, legal_hold_release_requirement=None)):
            response = await client.post(
                f"/legal-holds/{hold['id']}/release/decision", json={"decision": "approve"}
            )
    assert (response.status_code, response.json()["details"]) == (
        403,
        {"reason": "insider_steps_missing"},
    )


async def test_a_release_of_two_steps_needs_two_further_people(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A bank's content may ask for more than one release step; each is a distinct person,
    neither the requester nor the orderer, and only the last releases."""
    counsel = ApprovalStep(frozenset({Role.LEGAL_COUNSEL}), ApproverScope.GROUP, "legal")
    two_steps = replace(
        demo().policy, legal_hold_release_requirement=ApprovalRequirement((counsel, counsel))
    )
    with under_demo(), use_policy(two_steps):
        hold = await _order(client)
        await _request_release(client, caller, str(hold["id"]))
        decide = f"/legal-holds/{hold['id']}/release/decision"
        before = await outbox_count(session)
        caller.use("tbrunner")
        first = await client.post(decide, json={"decision": "approve"})
        assert first.status_code == 200, first.text
        assert (first.json()["status"], first.json()["release"]["decision"]) == (
            "release_requested",
            None,
        )
        twice = await client.post(decide, json={"decision": "approve"})
        assert (twice.status_code, twice.json()["details"]) == (
            403,
            {"reason": "same_approver_twice"},
        )
        caller.use("ckaiser")
        last = await client.post(decide, json={"decision": "approve"})
        assert last.json()["status"] == "released"
        assert last.json()["release"]["decidedBy"] == "ckaiser"
    events = await outbox_since(session, before)
    assert sorted({e.event_type for e in events}) == [
        "legal_hold.release_step_approved",
        "legal_hold.released",
    ]
    steps = await session.execute(
        text(
            "SELECT step, approver_id, decision::text FROM approvals "
            "WHERE subject_type = 'legal_hold_release' ORDER BY step"
        )
    )
    assert [tuple(r) for r in steps] == [(1, "tbrunner", "approve"), (2, "ckaiser", "approve")]


async def test_the_database_refuses_the_requester_and_the_orderer_too(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with under_demo():
        hold = await _order(client)
        await _request_release(client, caller, str(hold["id"]))
    for decider, match in (("mkessler", "four_eyes"), ("ylang", "orderer")):
        savepoint = await session.begin_nested()
        with pytest.raises(DBAPIError, match=match):
            await session.execute(
                text(
                    "UPDATE legal_hold_releases SET decision = 'approve', decided_by = :d, "
                    "decided_at = now() WHERE hold_id = :h"
                ),
                {"d": decider, "h": hold["id"]},
            )
        await savepoint.rollback()


async def test_a_held_attachment_cannot_be_removed(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """There is no removal path in KNOTS; the delete guard refuses even the owner's cascade."""
    with under_demo():
        await _order(client)
    savepoint = await session.begin_nested()
    await session.execute(text("RESET ROLE"))
    with pytest.raises(DBAPIError, match="legal_hold"):
        await session.execute(text("DELETE FROM activity_entries WHERE ticket_id = :t"), {"t": DLP})
    await savepoint.rollback()
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def test_counsel_and_auditor_list_holds_and_each_read_is_audited(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with under_demo():
        first = await _order(client)
        second = await _order(client, ticketIds=[OTHER])
        for name in ("ylang", "aweber"):
            caller.use(name)
            before = await outbox_count(session)
            listed = await client.get("/legal-holds", params={"limit": 1})
            assert listed.status_code == 200, listed.text
            page = listed.json()
            assert [h["id"] for h in page["items"]] == [second["id"]]
            assert page["nextCursor"]
            rest = await client.get(
                "/legal-holds", params={"limit": 1, "cursor": page["nextCursor"]}
            )
            assert [h["id"] for h in rest.json()["items"]] == [first["id"]]
            reads = await outbox_since(session, before)
            assert [(e.event_type, e.aggregate_id) for e in reads] == [
                ("legal_hold.read", second["id"]),
                ("legal_hold.read", first["id"]),
            ]
            await assert_one_record_and_no_entry_each(session, reads)
        by_ticket = await client.get("/legal-holds", params={"ticketId": GRANDCHILD})
        assert [h["id"] for h in by_ticket.json()["items"]] == [first["id"]]
        by_status = await client.get("/legal-holds", params={"status": "released"})
        assert by_status.json()["items"] == []
        for name in ("rkeller", "rhuber", "tadmin"):
            caller.use(name)
            assert (await client.get("/legal-holds")).status_code == 403
        caller.use("ylang")
        bad = await client.get("/legal-holds", params={"cursor": "not-a-cursor"})
    assert (bad.status_code, bad.json()["details"]) == (422, {"field": "cursor"})
