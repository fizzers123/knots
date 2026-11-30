"""createFirewallRequest: inventory objects, port catalog, environment, expiry."""

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.portal.records import firewall_record_id
from vibesoar_db.models import Entity, OutboxEvent, Provenance, Ticket

from .conftest import as_system, outbox_count, outbox_since

REQUEST = {
    "sourceId": "zone:vendor-maintenance",
    "destinationId": "service_instance:at-1402",
    "service": "ssh",
    "environment": "TEST",
    "temporaryUntil": "2026-11-06T18:00:00Z",
    "justification": "Vendor maintenance window for the Vendor portal TEST upgrade.",
}


async def test_a_firewall_request_is_routed_to_network_security(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The destination's service owner is the data owner who approves first."""
    response = await client.post("/portal/firewall-requests", json=REQUEST)
    assert response.status_code == 201, response.text
    body = response.json()
    ticket_id = body["ticketId"]
    assert ticket_id.startswith("FW-REQ-")
    assert (body["type"], body["state"]) == ("firewall_request", "open")
    assert body["title"] == "SSH from Vendor-Maintenance to Vendor portal TEST (TEST)"
    [row] = await as_system(session, select(Ticket).where(Ticket.id == ticket_id))
    assert (row.assignment_group_id, row.classification.value, row.priority.value) == (
        "network-security",
        "internal",
        "low",
    )
    assert "Service: ssh (tcp/22)" in row.description_md
    assert "temporary, expires 2026-11-06 18:00 UTC" in row.description_md
    record = await session.scalar(select(Entity).where(Entity.id == firewall_record_id(ticket_id)))
    assert record is not None
    assert record.attributes["port"] == 22
    assert record.attributes["temporaryUntil"] == "2026-11-06T18:00:00Z"
    provenance = await session.scalar(select(Provenance).where(Provenance.object_id == record.id))
    assert provenance is not None
    assert (provenance.request_ticket_id, provenance.business_owner_id) == (ticket_id, "rhuber")


async def test_a_permanent_rule_to_a_cmdb_host(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    response = await client.post(
        "/portal/firewall-requests",
        json=REQUEST
        | {
            "sourceId": "zone:office-clients",
            "destinationId": "device:vp-test-01",
            "service": "https",
            "temporaryUntil": None,
        },
    )
    assert response.status_code == 201, response.text
    ticket_id = response.json()["ticketId"]
    [row] = await as_system(session, select(Ticket).where(Ticket.id == ticket_id))
    assert "Duration: permanent" in row.description_md
    owner = await session.scalar(
        select(Provenance.business_owner_id).where(
            Provenance.object_id == firewall_record_id(ticket_id)
        )
    )
    assert owner == "rhuber"


@pytest.mark.parametrize(
    ("change", "fields"),
    [
        ({"sourceId": "zone:nowhere"}, ["sourceId"]),
        pytest.param({"sourceId": "zone:restricted-vault"}, ["sourceId"], id="above_internal"),
        pytest.param(
            {"destinationId": "device:laptop-zh-0412"}, ["destinationId"], id="not_a_cmdb_host"
        ),
        ({"destinationId": "service_instance:at-9999"}, ["destinationId"]),
        ({"destinationId": "service_instance:at-1302"}, ["destinationId"]),
        (
            {"destinationId": "device:fs-zh01", "environment": "PROD"},
            ["destinationId"],
        ),
        pytest.param({"environment": "PROD"}, ["destinationId"], id="same_answer_as_unknown"),
        (
            {"sourceId": "zone:nowhere", "destinationId": "service_instance:at-9999"},
            ["sourceId", "destinationId"],
        ),
    ],
)
async def test_objects_come_from_the_inventory_and_refusals_are_audited(
    client: httpx.AsyncClient,
    session: AsyncSession,
    change: dict[str, object],
    fields: list[str],
) -> None:
    """The Payments Hub holds client data, the Finance files confidential data: both are
    above internal."""
    before = await outbox_count(session)
    response = await client.post("/portal/firewall-requests", json=REQUEST | change)
    assert response.status_code == 422, response.text
    assert response.json()["details"] == {
        "field": fields[0],
        "fields": fields,
        "reason": "not_in_inventory",
    }
    assert "PROD" not in response.text
    assert "TEST" not in response.text
    [event] = await outbox_since(session, before)
    assert isinstance(event, OutboxEvent)
    assert event.event_type == "portal.request_refused"
    assert event.payload["reason"] == "not_in_inventory"
    assert event.payload["fields"] == fields
    assert "zone:nowhere" not in str(event.payload)


@pytest.mark.parametrize(
    ("change", "field", "reason"),
    [
        ({"temporaryUntil": "2026-10-29T18:00:00Z"}, "temporaryUntil", "in_past"),
        ({"temporaryUntil": "2028-01-01T00:00:00Z"}, "temporaryUntil", "too_long"),
    ],
)
async def test_the_expiry_is_bounded(
    client: httpx.AsyncClient, change: dict[str, object], field: str, reason: str
) -> None:
    response = await client.post("/portal/firewall-requests", json=REQUEST | change)
    assert response.status_code == 422, response.text
    assert response.json()["details"] == {"field": field, "reason": reason}


@pytest.mark.parametrize(
    "change",
    [
        {"service": "tcp/8080"},
        {"service": "SSH"},
        {"environment": "staging"},
        {"sourceId": "ip:192.0.2.10"},
        {"sourceId": "10.0.0.0/8"},
        pytest.param({"destinationId": "zone:vendor-maintenance"}, id="same_as_the_source"),
        {"port": 8080},
        {"protocol": "udp"},
        {"priority": "high"},
        {"assignmentGroupId": "soc-l1"},
        {"assigneeId": "msteiner"},
        {"classification": "confidential"},
        {"justification": "x" * 2001},
    ],
)
async def test_free_text_outside_the_justification_is_refused(
    client: httpx.AsyncClient, change: dict[str, object]
) -> None:
    response = await client.post("/portal/firewall-requests", json=REQUEST | change)
    assert response.status_code == 422
