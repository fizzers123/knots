"""CF-021 (ADR 0017, CF-T13): a request waiting for approval keeps the stricter requirement.

A request records the RBAC version in force when it enters ``waiting_for_approval``
(``tickets.policy_version``). Its decisions use the stricter of that version's
requirement and the one in force now: a promotion can add steps, never remove them.
The one-step candidate is built directly here; the compiler refuses it anyway (G4).
"""

from dataclasses import replace

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import TicketType
from vibesoar_db.models import Ticket
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy import BASELINE, use_policy
from vibesoar_policy.policy_set import ApprovalRequirement

from .conftest import FW_REQ, Caller

ONE_STEP = replace(
    BASELINE,
    request_requirements={
        **BASELINE.request_requirements,
        TicketType.FIREWALL_REQUEST: ApprovalRequirement(
            steps=BASELINE.request_requirements[TicketType.FIREWALL_REQUEST].steps[:1]
        ),
    },
)
"""A promoted version with only the data owner's step for firewall requests."""


TWO_STEP_CODE_VERSION = "code"
"""The submission version of the rules in code, with two steps for firewall requests."""


async def _submitted_under(session: AsyncSession, version: str | None) -> None:
    await apply_system_scope(session)
    row = await session.scalar(select(Ticket).where(Ticket.id == FW_REQ))
    assert row is not None
    assert row.state == "waiting_for_approval"
    row.policy_version = version
    await session.flush()


async def _approve(client: httpx.AsyncClient, caller: Caller, who: str) -> str:
    caller.use(who)
    response = await client.post(f"/tickets/{FW_REQ}/decision", json={"decision": "approve"})
    assert response.status_code == 200, response.text
    return str(response.json()["state"])


async def test_a_waiting_firewall_request_keeps_its_two_steps_after_a_one_step_promotion(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _submitted_under(session, TWO_STEP_CODE_VERSION)
    with use_policy(ONE_STEP):
        assert await _approve(client, caller, "rhuber") == "waiting_for_approval"
        assert await _approve(client, caller, "msteiner") == "approved"


async def test_without_a_submission_version_the_current_rules_decide(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The contrast: an item submitted before CF-021 has no version, the rules now apply."""
    await _submitted_under(session, None)
    with use_policy(ONE_STEP):
        assert await _approve(client, caller, "rhuber") == "approved"


async def test_submitting_records_the_version_in_force(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("jmeier")
    created = await client.post(
        "/tickets",
        json={
            "type": "service_request",
            "title": "Shared mailbox for Treasury",
            "priority": "medium",
            "assignmentGroupId": "service-desk",
        },
    )
    ticket_id = str(created.json()["id"])
    moved = await client.post(
        f"/tickets/{ticket_id}/transitions", json={"toState": "waiting_for_approval"}
    )
    assert moved.status_code == 200
    await apply_system_scope(session)
    stored = await session.scalar(select(Ticket.policy_version).where(Ticket.id == ticket_id))
    assert stored == "code", "no versioned rules are loaded in this app"
