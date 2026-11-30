"""Recertification campaigns per business owner."""

from datetime import timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import Provenance

from .conftest import NOW, RULE_88, Caller, imported, outbox_count, outbox_since


async def _campaign(client: httpx.AsyncClient, caller: Caller, **body: object) -> dict[str, object]:
    caller.use("lmeier")
    payload: dict[str, object] = {"dueBefore": NOW.isoformat(), **body}
    response = await client.post("/firewall/recertification-campaigns", json=payload)
    assert response.status_code == 201, response.text
    result: dict[str, object] = response.json()
    return result


async def test_campaign_opens_one_ticket_per_owner_and_owner_confirms(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await imported(client, caller)
    campaign = await _campaign(client, caller)
    tickets = campaign["tickets"]
    assert isinstance(tickets, list)
    assert len(tickets) == 1
    ticket = tickets[0]
    assert isinstance(ticket, dict)
    assert ticket["businessOwnerId"] == "rhuber"
    assert ticket["ruleIds"] == [RULE_88], "orphans are recertified through the import"
    ticket_id = str(ticket["ticketId"])
    assert ticket_id.startswith("FW-RCT-")

    caller.use("lmeier")
    moved = await client.post(
        f"/tickets/{ticket_id}/transitions", json={"toState": "waiting_for_approval"}
    )
    assert moved.status_code == 200
    before_the_owner_confirmed = await client.post(f"/firewall/recertifications/{ticket_id}/apply")
    assert before_the_owner_confirmed.status_code == 409
    caller.use("pfrei")
    not_the_business_owner = await client.post(
        f"/tickets/{ticket_id}/decision", json={"decision": "approve"}
    )
    assert not_the_business_owner.status_code == 403
    caller.use("rhuber")
    approved = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "approved"

    caller.use("lmeier")
    before = await outbox_count(session)
    applied = await client.post(f"/firewall/recertifications/{ticket_id}/apply")
    assert applied.status_code == 200, applied.text
    assert applied.json()["state"] == "implemented"
    review = await session.scalar(
        select(Provenance.next_review_at).where(Provenance.object_id == RULE_88)
    )
    assert review == NOW + timedelta(days=365)
    [event] = await outbox_since(session, before)
    assert event.event_type == "firewall.recertification_applied"
    assert event.payload["ruleIds"] == [RULE_88]


async def test_open_recertification_is_not_duplicated(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await imported(client, caller)
    await _campaign(client, caller)
    again = await _campaign(client, caller)
    assert again["tickets"] == []
    assert again["skippedRuleIds"] == [RULE_88]


async def test_campaign_filters_by_owner_and_due_date(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await imported(client, caller)
    nobody = await _campaign(client, caller, ownerIds=["pfrei"])
    assert nobody["tickets"] == []
    not_due = await _campaign(client, caller, dueBefore="2023-01-01T00:00:00Z")
    assert not_due["tickets"] == []


async def test_campaign_creator_cannot_confirm(client: httpx.AsyncClient, caller: Caller) -> None:
    from vibesoar_contracts.enums import Role

    from .conftest import PRINCIPALS, make_principal

    PRINCIPALS["rhuber-ops"] = make_principal(
        "rhuber", Role.ANALYST_L1, Role.APPROVER, groups=("network-security",)
    )
    try:
        await imported(client, caller)
        owner_opening_the_campaign_themselves = "rhuber-ops"
        caller.use(owner_opening_the_campaign_themselves)
        response = await client.post(
            "/firewall/recertification-campaigns", json={"dueBefore": NOW.isoformat()}
        )
        assert response.status_code == 201
        ticket_id = response.json()["tickets"][0]["ticketId"]
        await client.post(
            f"/tickets/{ticket_id}/transitions", json={"toState": "waiting_for_approval"}
        )
        decided = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
        assert decided.status_code == 403
        assert decided.json()["details"]["reason"] == "self_approval"
    finally:
        del PRINCIPALS["rhuber-ops"]


async def test_only_the_firewall_team_runs_campaigns(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("rkeller")
    response = await client.post(
        "/firewall/recertification-campaigns", json={"dueBefore": NOW.isoformat()}
    )
    assert response.status_code == 403
