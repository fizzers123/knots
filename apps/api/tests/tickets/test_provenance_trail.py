"""Bug 3: an analyst may follow incident -> group -> the access request behind it.

Decision (``Scope.PROVENANCE``): an analyst may *read* an internal request ticket when it
is the provenance request of an entity that a ticket in their work scope references in
its activity. Nothing else changes: no comment, no update, and confidential or CID
requests stay hidden.

GP-009 changed the subject of these tests. They used ``FW-REQ-31402`` behind rule #88;
since GP-009 the SOC reads every firewall ticket with scope ``global``
(``test_soc_firewall_read.py``), so the trail is shown on an identity request
(``ACC-REQ-47410`` behind a group membership), which keeps the need-to-know trail
because it holds personal and HR data. The assertions are the same as before.
"""

from datetime import UTC, datetime

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import ActivityKind, Classification, EntityKind, Priority, TicketType
from vibesoar_db.models import ActivityEntry, Entity, EntityAlias, Provenance, Ticket
from vibesoar_db.rls import apply_system_scope

from .conftest import INCIDENT, Caller

ACC_REQ = "ACC-REQ-47410"
GROUP = "group:finance-payment-release"


async def _access_request(session: AsyncSession) -> None:
    """An internal access request of the CISO office that created a group membership,
    written in system scope as the identity module would."""
    await apply_system_scope(session)
    session.add_all(
        [
            Ticket(
                id=ACC_REQ,
                type=TicketType.ACCESS_REQUEST,
                title="Payment release for the Finance team lead",
                state="closed",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="ciso-office",
                requester_id="rhuber",
                created_by="rhuber",
                created_at=datetime(2026, 6, 1, 7, tzinfo=UTC),
            ),
            Entity(id=GROUP, kind=EntityKind.GROUP, display_name="Finance payment release"),
        ]
    )
    await session.flush()
    session.add(
        Provenance(
            object_id=GROUP,
            request_ticket_id=ACC_REQ,
            business_owner_id="rhuber",
            technical_owner_group_id="ciso-office",
            reason="Payment release for the Finance team lead.",
        )
    )
    await session.flush()


async def _reference_group_from_incident(session: AsyncSession, entity_ref: str = GROUP) -> None:
    """A comment of the incident naming the group, written in system scope as the activity
    writer would."""
    await apply_system_scope(session)
    session.add(
        ActivityEntry(
            ticket_id=INCIDENT,
            kind=ActivityKind.COMMENT,
            actor_id="rkeller",
            text_md="The stolen account is in the payment release group.",
            entity_ref=entity_ref,
        )
    )
    await session.flush()


async def test_request_behind_an_entity_of_my_incident_is_readable(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The trail opens the request for reading only."""
    await _access_request(session)
    assert (await client.get(f"/tickets/{ACC_REQ}")).status_code == 404
    await _reference_group_from_incident(session)

    response = await client.get(f"/tickets/{ACC_REQ}")
    assert response.status_code == 200
    assert response.json()["id"] == ACC_REQ
    feed = await client.get(f"/tickets/{ACC_REQ}/activity")
    assert feed.status_code == 200
    comment = await client.post(f"/tickets/{ACC_REQ}/comments", json={"textMd": "x"})
    assert comment.status_code == 403


async def test_trail_needs_work_on_the_referencing_ticket(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """The service desk works no ticket that references the group."""
    await _access_request(session)
    await _reference_group_from_incident(session)
    caller.use("newcomer")
    assert (await client.get(f"/tickets/{ACC_REQ}")).status_code == 404


async def test_trail_is_for_internal_requests_only(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """rkeller is cleared for confidential, but the trail only opens internal requests. The
    fixture's system scope still holds for the reclassification."""
    await _access_request(session)
    await _reference_group_from_incident(session)
    row = await session.get(Ticket, ACC_REQ)
    assert row is not None
    row.classification = Classification.CONFIDENTIAL
    await session.flush()
    assert (await client.get(f"/tickets/{ACC_REQ}")).status_code == 404


async def test_trail_follows_entity_aliases(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await _access_request(session)
    session.add(EntityAlias(alias="group:payment-release", entity_id=GROUP, source="ad"))
    await session.flush()
    await _reference_group_from_incident(session, entity_ref="group:payment-release")
    assert (await client.get(f"/tickets/{ACC_REQ}")).status_code == 200
