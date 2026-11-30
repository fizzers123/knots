"""FT-090's security review: a suppression that a review trigger or the kill switch stopped
hides again only through a SOC lead of the detection owner team (ADR 0025 Q1, Q3).

- **FT-R1:** a renewal requested while the suppression was active, and decided after it
  was suspended, resumes it when approved. It now needs the SOC lead step, as a review
  does: the peer's approval alone leaves it suspended; a SOC lead outside the owner team
  is refused; the owner team's SOC lead activates it.
- **FT-R3:** resuming after a review takes what the SOC lead step takes: a SOC lead
  outside the owner team, or one whose own user entity the scope names (SG8), is refused.
  Ending it hides nothing, so any SOC lead who is not the creator still ends it.

Database tests: the merge queue proves them.
"""

from datetime import timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from .conftest import NOW, PRINTER, Caller, assert_one_entry_and_record_each
from .test_routes import (
    NOTE,
    active,
    add_match,
    decide,
    outbox_count,
    reason,
    request,
    row,
    since,
)

FLAG = {"note": "This sweep came from a host that is not the print server."}


async def _suspend(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, sid: str, trigger: str
) -> None:
    if trigger == "suspend_all":
        caller.use("kzimmermann")
        body = {"reason": "Major incident: every suppression stops at once."}
        response = await client.post("/suppressions/suspend-all", json=body)
    else:
        match_id = await add_match(session, sid, NOW + timedelta(minutes=5))
        caller.use("rkeller")
        response = await client.post(f"/suppressions/{sid}/matches/{match_id}/flag", json=FLAG)
    assert response.status_code == 200, response.text
    assert (await row(session, sid)).state == "suspended"


@pytest.mark.parametrize("trigger", ["suspend_all", "flag"])
async def test_a_renewal_pending_before_a_suspension_needs_the_soc_lead_to_resume(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, trigger: str
) -> None:
    """The suppression is A. Vogel's printer suppression: 7 days, the peer step only."""
    sid = await active(client, caller)
    caller.now = NOW + timedelta(days=1)
    caller.use("avogel")
    renewal = await client.post(
        f"/suppressions/{sid}/renewal",
        json={"expiresAt": (caller.now + timedelta(days=7)).isoformat()},
    )
    assert renewal.status_code == 200, renewal.text
    assert renewal.json()["pendingRevision"] == 2
    await _suspend(client, caller, session, sid, trigger)

    peer = await decide(client, caller, "lfischer", sid)
    assert peer.status_code == 200, peer.text
    assert (peer.json()["state"], peer.json()["pendingRevision"]) == ("suspended", 2), (
        "the peer alone never resumes a suspended suppression"
    )
    found = await row(session, sid)
    assert (found.state, found.revision) == ("suspended", 1)

    outside = await decide(client, caller, "lwolf", sid, step="soc_lead")
    assert reason(outside) == (403, "approver_lacks_role"), "a SOC lead outside soc-leads"
    before = await outbox_count(session)
    lead = await decide(client, caller, "kzimmermann", sid, step="soc_lead")
    assert lead.status_code == 200, lead.text
    assert (lead.json()["state"], lead.json()["revision"]) == ("active", 2)
    events = await since(session, before)
    assert [e.event_type for e in events] == ["suppression.renewed"]
    await assert_one_entry_and_record_each(session, events)


async def test_a_renewal_of_an_active_suppression_still_needs_the_peer_only(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The fix adds the step only to a suspended record: nothing else changes."""
    sid = await active(client, caller)
    caller.now = NOW + timedelta(days=1)
    caller.use("avogel")
    renewal = await client.post(
        f"/suppressions/{sid}/renewal",
        json={"expiresAt": (caller.now + timedelta(days=7)).isoformat()},
    )
    assert renewal.status_code == 200, renewal.text
    peer = await decide(client, caller, "lfischer", sid)
    assert peer.status_code == 200, peer.text
    assert (peer.json()["state"], peer.json()["revision"]) == ("active", 2)


async def test_a_soc_lead_outside_the_owner_team_never_resumes_but_may_end(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    sid = await active(client, caller)
    await _suspend(client, caller, session, sid, "flag")
    resume = {"decision": "resume", "note": NOTE}
    caller.use("lwolf")
    refused = await client.post(f"/suppressions/{sid}/review", json=resume)
    assert reason(refused) == (403, "reviewer_lacks_role")
    assert (await row(session, sid)).state == "suspended"
    before = await outbox_count(session)
    ended = await client.post(f"/suppressions/{sid}/review", json={"decision": "end", "note": NOTE})
    assert ended.status_code == 200, ended.text
    assert ended.json()["state"] == "ended"
    events = await since(session, before)
    assert [e.event_type for e in events] == ["suppression.ended"]
    await assert_one_entry_and_record_each(session, events)


async def test_a_soc_lead_the_scope_names_never_resumes_it(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """SG8: K. Zimmermann's own user entity is in the scope; P. Frei (soc-leads) resumes.

    A user entity in the scope needs the SOC lead step at the request (SG10)."""
    caller.use("avogel")
    body = request(entities=["ip:198.51.100.110", PRINTER, "user:kzimmermann"])
    created = await client.post("/suppressions", json=body)
    assert created.status_code == 201, created.text
    sid = str(created.json()["id"])
    assert (await decide(client, caller, "rkeller", sid)).status_code == 200
    lead = await decide(client, caller, "pfrei", sid, step="soc_lead")
    assert lead.status_code == 200, lead.text
    assert lead.json()["state"] == "active"
    await _suspend(client, caller, session, sid, "flag")

    resume = {"decision": "resume", "note": NOTE}
    caller.use("kzimmermann")
    assert reason(await client.post(f"/suppressions/{sid}/review", json=resume)) == (
        403,
        "self_scope",
    )
    caller.use("pfrei")
    resumed = await client.post(f"/suppressions/{sid}/review", json=resume)
    assert resumed.status_code == 200, resumed.text
    assert (resumed.json()["state"], resumed.json()["reviewedBy"]) == ("active", "pfrei")
