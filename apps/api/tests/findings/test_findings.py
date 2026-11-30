"""getFindingDetails and updateFindingDetails."""

from datetime import UTC, datetime

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.ticket_details import FindingDetails

from .conftest import (
    FINDING,
    INCIDENT,
    Caller,
    assert_one_entry_and_record_each,
    outbox_count,
    outbox_since,
    system_ticket,
)


async def test_get_details(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("agrc")
    response = await client.get(f"/findings/{FINDING}")
    assert response.status_code == 200, response.text
    details = FindingDetails.model_validate(response.json())
    assert (details.source.value, details.reference) == ("internal_audit", "IA-2026-14")


async def test_auditor_reads_and_outsiders_get_404(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("aweber")
    assert (await client.get(f"/findings/{FINDING}")).status_code == 200
    caller.use("jmeier")
    assert (await client.get(f"/findings/{FINDING}")).status_code == 404
    caller.use("tadmin")
    assert (await client.get(f"/findings/{FINDING}")).status_code == 404


async def test_update_sets_the_due_date_on_the_ticket_and_emits_one_event(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("agrc")
    before = await outbox_count(session)
    response = await client.patch(
        f"/findings/{FINDING}",
        json={
            "dueAt": "2027-01-31T00:00:00Z",
            "remediationOwnerId": "rkeller",
            "evidenceRefs": [{"label": "Review log", "ref": "SEC-FND-48500"}],
        },
    )
    assert response.status_code == 200, response.text
    details = FindingDetails.model_validate(response.json())
    assert details.remediation_owner_id == "rkeller"
    assert len(details.evidence_refs) == 1
    ticket = await system_ticket(session, FINDING)
    assert ticket.due_at == datetime(2027, 1, 31, tzinfo=UTC)
    [event] = await outbox_since(session, before)
    assert event.event_type == "finding.updated"
    assert event.payload["fields"] == ["remediationOwnerId", "dueAt", "evidenceRefs"]
    await assert_one_entry_and_record_each(session, [event])

    same = await client.patch(f"/findings/{FINDING}", json={"remediationOwnerId": "rkeller"})
    assert same.status_code == 200
    assert await outbox_count(session) == before + 1


async def test_update_validates(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("agrc")
    assert (await client.patch(f"/findings/{FINDING}", json={})).status_code == 422
    inactive = await client.patch(f"/findings/{FINDING}", json={"remediationOwnerId": "former"})
    assert inactive.status_code == 422
    extra = await client.patch(f"/findings/{FINDING}", json={"source": "regulator"})
    assert extra.status_code == 422


async def test_update_needs_the_team_and_an_open_finding(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("aweber")
    read_only = await client.patch(f"/findings/{FINDING}", json={"reference": "IA-2026-15"})
    assert read_only.status_code == 403
    caller.use("agrc")
    for state in ("remediation", "verified"):
        moved = await client.post(f"/tickets/{FINDING}/transitions", json={"toState": state})
        assert moved.status_code == 200, moved.text
    closed = await client.patch(f"/findings/{FINDING}", json={"reference": "IA-2026-15"})
    assert closed.status_code == 409


async def test_not_a_finding_is_404(client: httpx.AsyncClient) -> None:
    assert (await client.get(f"/findings/{INCIDENT}")).status_code == 404


async def _new_finding(client: httpx.AsyncClient) -> str:
    """A new finding work item, which has no details yet."""
    created = await client.post(
        "/tickets",
        json={
            "type": "finding",
            "title": "Pentest: weak TLS on the extranet",
            "priority": "medium",
            "assignmentGroupId": "grc",
        },
    )
    assert created.status_code == 201, created.text
    ticket_id = str(created.json()["id"])
    assert (await client.get(f"/findings/{ticket_id}")).status_code == 404
    return ticket_id


async def test_create_records_the_details_once_and_emits_one_event(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The finding's reference stays out of the outbox."""
    caller.use("agrc")
    ticket_id = await _new_finding(client)
    before = await outbox_count(session)
    body = {
        "source": "pentest",
        "reference": "PT-2026-03",
        "remediationOwnerId": "rkeller",
        "dueAt": "2027-02-28T17:00:00Z",
        "evidenceRefs": [{"label": "Pentest report", "ref": "SEC-FND-48500"}],
    }
    response = await client.post(f"/findings/{ticket_id}", json=body)
    assert response.status_code == 201, response.text
    details = FindingDetails.model_validate(response.json())
    assert (details.ticket_id, details.source.value, details.authority) == (
        ticket_id,
        "pentest",
        None,
    )
    ticket = await system_ticket(session, ticket_id)
    assert ticket.due_at == datetime(2027, 2, 28, 17, tzinfo=UTC)
    [event] = await outbox_since(session, before)
    assert event.event_type == "finding.recorded"
    assert event.payload["source"] == "pentest"
    assert "PT-2026-03" not in str(event.payload)
    await assert_one_entry_and_record_each(session, [event])

    assert (await client.get(f"/findings/{ticket_id}")).status_code == 200
    again = await client.post(f"/findings/{ticket_id}", json=body)
    assert again.status_code == 409
    assert again.json()["details"]["reason"] == "details_exist"
    assert await outbox_count(session) == before + 1


async def test_create_validates_and_needs_the_team(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("agrc")
    ticket_id = await _new_finding(client)
    base = {
        "source": "regulator",
        "authority": "FINMA",
        "reference": "FINMA-2026-AUD-09",
        "remediationOwnerId": "rkeller",
        "dueAt": "2027-02-28T17:00:00Z",
    }
    no_authority = {k: v for k, v in base.items() if k != "authority"}
    assert (await client.post(f"/findings/{ticket_id}", json=no_authority)).status_code == 422
    inactive = {**base, "remediationOwnerId": "former"}
    assert (await client.post(f"/findings/{ticket_id}", json=inactive)).status_code == 422
    caller.use("aweber")
    assert (await client.post(f"/findings/{ticket_id}", json=base)).status_code == 403
    caller.use("agrc")
    assert (await client.post(f"/findings/{INCIDENT}", json=base)).status_code == 404
    assert (await client.post(f"/findings/{ticket_id}", json=base)).status_code == 201
