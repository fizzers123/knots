"""AN-013: one breach from the incident to the register, closed (ADR 0028 PD1 to PD4).

The CH controller's breach of ``SEC-INC-48213`` (PD9 1, fictional): opened by the SOC
analyst who works the incident, assessed by one DPO of ``dpo-ch``, signed off by another,
the FDPIC report drafted and approved four-eyes and recorded with a (fictional) reference,
a letter to the persons concerned approved and recorded as sent, then closed.
"""

from datetime import timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.breaches import BreachApprovalStatus, BreachDraft

from . import helpers as h
from .conftest import INCIDENT, Caller, outbox_count, outbox_since


async def decide_regime(
    client: httpx.AsyncClient, ticket: str, regime: str, *, applies: bool, criteria: list[str]
) -> None:
    response = await client.put(
        f"/tickets/{ticket}/reporting/{regime}/assessment",
        json={"applies": applies, "criteriaMet": criteria, "rationale": "Decided by the DPO."},
    )
    assert response.status_code == 200, response.text


async def test_a_breach_from_the_incident_to_the_register(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """AN-059: the closing is ``breach.closed`` in place of ``ticket.transitioned``."""
    ticket = await h.create(client, caller)
    assert ticket.startswith("SEC-PDB-")
    caller.use("rkeller")
    created = (await client.get(f"/tickets/{ticket}")).json()
    assert (created["type"], created["state"], created["assignmentGroupId"]) == (
        "data_breach",
        "new",
        "dpo-ch",
    )
    assert created["parentId"] == INCIDENT
    assert created["classification"] == "confidential"

    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assessed = await h.assess(client, caller, ticket)
    assert assessed.revision == 1
    assert assessed.suggested_rating is not None
    assert (await h.ask_sign_off(client, caller, assessed)).status_code == 200
    signed = await h.decide_sign_off(client, caller, ticket, assessed.sha256)
    assert signed.status_code == 200, signed.text
    caller.use("dpo-ch-1")
    assert (await client.get(f"/tickets/{ticket}")).json()["state"] == "signed_off"

    for regime, applies, criteria in (
        ("fadp-art24", True, ["controller-ch", "high-risk", "subject-information-needed"]),
        ("gdpr-art33", False, []),
        ("gdpr-art34", False, []),
    ):
        await decide_regime(client, ticket, regime, applies=applies, criteria=criteria)
    created_draft = await h.draft(client, caller, ticket)
    assert created_draft.status_code == 201, created_draft.text
    found = BreachDraft.model_validate(created_draft.json())
    approved = await h.decide_draft(client, caller, found)
    assert approved.status_code == 200, approved.text
    assert BreachDraft.model_validate(approved.json()).status is BreachApprovalStatus.APPROVED

    caller.use("dpo-ch-1")
    assert (await h.transition(client, ticket, "notifying")).status_code == 200
    submitted = await client.post(
        f"/tickets/{ticket}/reporting/fadp-art24/submissions",
        json={
            "ruleId": "report",
            "submittedAt": (caller.now - timedelta(minutes=5)).isoformat(),
            "authorityReference": "FDPIC-DEMO-0042",
        },
    )
    assert submitted.status_code == 201, submitted.text

    letter = await h.notice(client, caller, ticket)
    assert (await h.decide_notice(client, caller, letter)).status_code == 200
    recorded = await h.sent(client, caller, letter, caller.now)
    assert recorded.status_code == 200, recorded.text

    caller.use("dpo-ch-1")
    before = await outbox_count(session)
    closed = await h.transition(client, ticket, "closed")
    assert closed.status_code == 200, closed.text
    (event,) = await outbox_since(session, before)
    assert event.event_type == "breach.closed"
    assert (event.payload["fromState"], event.payload["toState"]) == ("notifying", "closed")

    register = await client.get("/breaches/register")
    assert register.status_code == 200, register.text
    (entry,) = register.json()["items"]
    assert entry["ticketId"] == ticket
    assert entry["documentationComplete"] is True
    assert entry["signedOffBy"] == "dpo-ch-2"
    assert entry["state"] == "closed"
    assert entry["notices"][0]["recipientCount"] == 350
