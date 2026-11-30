"""createTicket, getTicket, listTickets: IDs, creator, requester, SLA, RLS, masking."""

from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import Classification, Priority, Role
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_contracts.tickets import Ticket
from vibesoar_db.models import Service as ServiceRow
from vibesoar_db.models import ServiceInstance as ServiceInstanceRow
from vibesoar_db.models import SlaPolicy as SlaPolicyRow
from vibesoar_db.models import TicketService, User
from vibesoar_policy import CID_MASK

from .conftest import (
    CID_INCIDENT,
    FW_REQ,
    INCIDENT,
    Caller,
    make_principal,
    outbox_count,
    outbox_since,
)

NEW_INCIDENT = {
    "type": "incident",
    "title": "Suspicious login from 198.51.100.7",
    "priority": "high",
    "classification": "confidential",
    "assignmentGroupId": "soc-l2",
}


async def test_create_assigns_id_creator_requester_and_initial_state(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    response = await client.post("/tickets", json=NEW_INCIDENT)
    assert response.status_code == 201
    ticket = Ticket.model_validate(response.json())
    prefix, number = ticket.id.rsplit("-", 1)
    assert prefix == "SEC-INC"
    assert int(number) >= 50000
    assert ticket.state == "new"
    assert ticket.created_by == "rkeller"
    assert ticket.requester_id == "rkeller"
    assert ticket.sla_policy_id == "incident-high"

    [event] = await outbox_since(session, before)
    assert (event.event_type, event.aggregate_type, event.aggregate_id) == (
        "ticket.created",
        "ticket",
        ticket.id,
    )
    assert event.actor_id == "rkeller"
    assert event.payload["ticketId"] == ticket.id
    assert "title" not in event.payload


async def test_create_records_due_date_and_affected_services(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    session.add(
        ServiceRow(
            id="AA-1107",
            name="Finance File Services",
            criticality=ServiceCriticality.TIER1,
            data_classification=Classification.CONFIDENTIAL,
            owner_id="rkeller",
            business_unit="Finance",
        )
    )
    await session.flush()
    before = await outbox_count(session)
    body = {
        "type": "problem",
        "title": "Recurring SMB timeouts on the finance shares",
        "priority": "medium",
        "assignmentGroupId": "soc-l2",
        "dueAt": "2026-12-15T17:00:00Z",
        "serviceIds": ["AA-1107"],
    }
    response = await client.post("/tickets", json=body)
    assert response.status_code == 201, response.text
    ticket = Ticket.model_validate(response.json())
    assert ticket.due_at == datetime(2026, 12, 15, 17, tzinfo=UTC)
    assert ticket.service_ids == ["AA-1107"]
    linked = await session.scalars(
        select(TicketService.service_id).where(TicketService.ticket_id == ticket.id)
    )
    assert list(linked) == ["AA-1107"]
    [event] = await outbox_since(session, before)
    assert (event.payload["dueAt"], event.payload["serviceIds"]) == (
        "2026-12-15T17:00:00+00:00",
        ["AA-1107"],
    )
    unknown = await client.post("/tickets", json={**body, "serviceIds": ["AA-9999"]})
    assert unknown.status_code == 422
    assert unknown.json()["details"]["field"] == "serviceIds"


async def test_a_vulnerability_gets_the_sla_of_its_strictest_service_instance(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """PROD tier 1 gives 14 days (``vibesoar_policy.sla``); DEV would allow 90. An explicit
    due date wins; other types get none from the SLA."""
    session.add(
        ServiceRow(
            id="AA-1107",
            name="Finance File Services",
            criticality=ServiceCriticality.TIER1,
            data_classification=Classification.CONFIDENTIAL,
            owner_id="rkeller",
            business_unit="Finance",
        )
    )
    await session.flush()
    session.add_all(
        [
            ServiceInstanceRow(
                id="AT-1108", service_id="AA-1107", environment=Environment.PROD, name="PROD"
            ),
            ServiceInstanceRow(
                id="AT-1109", service_id="AA-1107", environment=Environment.DEV, name="DEV"
            ),
        ]
    )
    await session.flush()
    body = {
        "type": "vulnerability",
        "title": "SMBv1 enabled on the finance file servers",
        "priority": "high",
        "assignmentGroupId": "soc-l2",
        "serviceIds": ["AA-1107"],
    }
    response = await client.post("/tickets", json=body)
    assert response.status_code == 201, response.text
    ticket = Ticket.model_validate(response.json())
    assert ticket.due_at == ticket.created_at + timedelta(days=14)
    explicit = await client.post("/tickets", json={**body, "dueAt": "2027-01-15T17:00:00Z"})
    assert Ticket.model_validate(explicit.json()).due_at == datetime(2027, 1, 15, 17, tzinfo=UTC)
    problem = await client.post("/tickets", json={**body, "type": "problem"})
    assert Ticket.model_validate(problem.json()).due_at is None


async def test_ids_follow_the_sequence_and_type_prefix(client: httpx.AsyncClient) -> None:
    first = (await client.post("/tickets", json=NEW_INCIDENT)).json()["id"]
    request = {
        "type": "service_request",
        "title": "New VPN token",
        "priority": "low",
        "assignmentGroupId": "soc-l2",
    }
    second = (await client.post("/tickets", json=request)).json()["id"]
    assert second.startswith("SVC-REQ-")
    assert int(second.rsplit("-", 1)[1]) == int(first.rsplit("-", 1)[1]) + 1


async def test_sla_due_timestamps_skip_the_weekend(client: httpx.AsyncClient) -> None:
    """Created on Friday 2026-10-30 09:00 UTC: the resolution, 3 working days later, is
    due on Wednesday."""
    ticket = Ticket.model_validate((await client.post("/tickets", json=NEW_INCIDENT)).json())
    due = {c.name: c.due_at for c in ticket.sla}
    assert due["containment"] == datetime(2026, 10, 30, 10, 0, tzinfo=UTC)
    assert due["analyst-review"] == datetime(2026, 10, 30, 13, 0, tzinfo=UTC)
    assert due["resolution"] == datetime(2026, 11, 4, 9, 0, tzinfo=UTC)
    assert [c.name for c in ticket.sla] == ["containment", "analyst-review", "resolution"]
    assert not any(c.breached for c in ticket.sla)


async def test_explicit_sla_policy_and_no_policy(client: httpx.AsyncClient) -> None:
    """The only low policy is malformed, so a low ticket without an explicit one gets none."""
    body = {**NEW_INCIDENT, "priority": "low", "slaPolicyId": "incident-critical"}
    ticket = Ticket.model_validate((await client.post("/tickets", json=body)).json())
    assert ticket.sla_policy_id == "incident-critical"
    assert {c.name for c in ticket.sla} == {"containment", "resolution"}

    plain = Ticket.model_validate(
        (await client.post("/tickets", json={**NEW_INCIDENT, "priority": "low"})).json()
    )
    assert plain.sla_policy_id is None
    assert plain.sla == []


async def test_unknown_sla_policy_is_rejected(client: httpx.AsyncClient) -> None:
    response = await client.post("/tickets", json={**NEW_INCIDENT, "slaPolicyId": "nope"})
    assert response.status_code == 422
    assert response.json()["details"]["field"] == "slaPolicyId"


async def test_breached_clock_is_reported(client: httpx.AsyncClient, caller: Caller) -> None:
    ticket_id = (await client.post("/tickets", json=NEW_INCIDENT)).json()["id"]
    caller.now = datetime(2026, 10, 30, 11, 0, tzinfo=UTC)
    ticket = Ticket.model_validate((await client.get(f"/tickets/{ticket_id}")).json())
    breached = {c.name: c.breached for c in ticket.sla}
    assert breached == {"containment": True, "analyst-review": False, "resolution": False}


async def test_foreign_requester_is_rejected(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    response = await client.post("/tickets", json={**NEW_INCIDENT, "requesterId": "jmeier"})
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "requester_must_be_caller"
    assert await outbox_count(session) == before


async def test_own_requester_is_accepted(client: httpx.AsyncClient) -> None:
    response = await client.post("/tickets", json={**NEW_INCIDENT, "requesterId": "rkeller"})
    assert response.status_code == 201


async def test_unknown_group_and_bad_assignee_are_rejected(client: httpx.AsyncClient) -> None:
    unknown = await client.post("/tickets", json={**NEW_INCIDENT, "assignmentGroupId": "ghosts"})
    assert unknown.status_code == 422
    assert unknown.json()["details"]["field"] == "assignmentGroupId"
    other_group_inactive_and_unknown = ("lmeier", "former", "nobody")
    for assignee in other_group_inactive_and_unknown:
        response = await client.post("/tickets", json={**NEW_INCIDENT, "assigneeId": assignee})
        assert response.status_code == 422, assignee
        assert response.json()["details"]["field"] == "assigneeId"
    ok = await client.post("/tickets", json={**NEW_INCIDENT, "assigneeId": "skaufmann"})
    assert ok.json()["assigneeId"] == "skaufmann"


async def test_classification_above_clearance_is_forbidden(client: httpx.AsyncClient) -> None:
    response = await client.post("/tickets", json={**NEW_INCIDENT, "classification": "cid"})
    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"


async def test_auditor_and_platform_admin_cannot_create(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    for name in ("aweber", "tadmin"):
        caller.use(name)
        response = await client.post("/tickets", json=NEW_INCIDENT)
        assert response.status_code == 403, name


async def test_invalid_body_is_rejected(client: httpx.AsyncClient) -> None:
    response = await client.post("/tickets", json={**NEW_INCIDENT, "state": "resolved"})
    assert response.status_code == 422
    assert response.json()["code"] == "validation_failed"


async def test_unknown_parent_is_rejected(client: httpx.AsyncClient) -> None:
    response = await client.post("/tickets", json={**NEW_INCIDENT, "parentId": "SEC-INC-99999"})
    assert response.status_code == 422
    assert response.json()["details"]["field"] == "parentId"


async def test_new_caller_is_added_to_the_directory(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("newcomer")
    body = {**NEW_INCIDENT, "assignmentGroupId": "service-desk", "classification": "internal"}
    response = await client.post("/tickets", json=body)
    assert response.status_code == 201
    assert response.json()["createdBy"] == "newcomer"
    assert await session.scalar(select(User.id).where(User.id == "newcomer")) == "newcomer"


async def test_get_ticket_and_unknown_ticket(client: httpx.AsyncClient) -> None:
    response = await client.get(f"/tickets/{INCIDENT}")
    assert response.status_code == 200
    assert response.json()["title"] == "Credential stealer on LAPTOP-ZH-0412"
    missing = await client.get("/tickets/SEC-INC-99999")
    assert missing.status_code == 404
    assert missing.json()["code"] == "not_found"
    malformed = await client.get("/tickets/not-a-ticket")
    assert malformed.status_code == 422


async def test_cid_ticket_is_hidden_without_clearance(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Outside the ticket's group (and the platform admin): hidden, as before."""
    for name in ("tadmin", "lmeier"):
        caller.use(name)
        assert (await client.get(f"/tickets/{CID_INCIDENT}")).status_code == 404, name
        ids = {t["id"] for t in (await client.get("/tickets")).json()["items"]}
        assert CID_INCIDENT not in ids, name


async def test_cid_ticket_is_read_masked_by_its_group(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Bug 5: rkeller (SOC L2, confidential clearance) reads SOC L2's CID ticket masked."""
    caller.use("rkeller")
    response = await client.get(f"/tickets/{CID_INCIDENT}")
    assert response.status_code == 200
    body = response.json()
    assert (body["title"], body["descriptionMd"]) == (CID_MASK, CID_MASK)
    assert "Client Example" not in response.text
    listed = [t for t in (await client.get("/tickets")).json()["items"] if t["id"] == CID_INCIDENT]
    assert [t["title"] for t in listed] == [CID_MASK]
    assert "Client Example" not in str(listed)


async def test_cid_is_unmasked_only_with_need_to_know(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """skaufmann is cleared and works the queue: the unmasked read is audited only, never
    an activity entry. aweber, the auditor, reads every queue but never sees CID."""
    caller.use("skaufmann")
    before = await outbox_count(session)
    worker = (await client.get(f"/tickets/{CID_INCIDENT}")).json()
    assert worker["descriptionMd"].startswith("Client Example")
    [read] = await outbox_since(session, before)
    assert (read.event_type, read.aggregate_id) == ("ticket.read", CID_INCIDENT)
    assert read.activity_processed_at is not None

    caller.use("aweber")
    auditor = (await client.get(f"/tickets/{CID_INCIDENT}")).json()
    assert auditor["title"] == CID_MASK
    assert auditor["descriptionMd"] == CID_MASK


async def test_platform_admin_with_reveal_grant_reads_one_ticket(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.principal = make_principal(
        "tadmin",
        Role.PLATFORM_ADMIN,
        clearance=Classification.CID,
        grants=frozenset({f"reveal:ticket:{CID_INCIDENT}"}),
    )
    assert (await client.get(f"/tickets/{CID_INCIDENT}")).status_code == 200
    assert (await client.get(f"/tickets/{INCIDENT}")).status_code == 404


async def test_list_shows_only_readable_tickets(client: httpx.AsyncClient, caller: Caller) -> None:
    """The default caller is in soc-l2 with confidential clearance: the soc-l2 CID ticket is
    read masked (bug 5), and every SOC role reads every firewall ticket (GP-009, a decided
    rule change)."""
    page = Page[Ticket].model_validate((await client.get("/tickets")).json())
    assert {t.id for t in page.items} == {INCIDENT, CID_INCIDENT, FW_REQ}
    assert {t.title for t in page.items if t.id == CID_INCIDENT} == {CID_MASK}

    caller.use("lmeier")
    page = Page[Ticket].model_validate((await client.get("/tickets")).json())
    assert {t.id for t in page.items} == {FW_REQ}

    caller.use("aweber")
    page = Page[Ticket].model_validate((await client.get("/tickets")).json())
    assert {t.id for t in page.items} == {INCIDENT, CID_INCIDENT, FW_REQ}

    caller.use("tadmin")
    assert (await client.get("/tickets")).json()["items"] == []


async def test_list_filters_and_paginates(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("aweber")
    page = (await client.get("/tickets", params={"type": "firewall_request"})).json()
    assert [t["id"] for t in page["items"]] == [FW_REQ]
    page = (await client.get("/tickets", params={"assignmentGroupId": "soc-l2"})).json()
    newest_first = [INCIDENT, CID_INCIDENT]
    assert [t["id"] for t in page["items"]] == newest_first

    seen: list[str] = []
    cursor: str | None = None
    while True:
        params: dict[str, str | int] = {"limit": 1}
        if cursor is not None:
            params["cursor"] = cursor
        body = (await client.get("/tickets", params=params)).json()
        seen += [t["id"] for t in body["items"]]
        cursor = body["nextCursor"]
        if cursor is None:
            break
    assert seen == [INCIDENT, FW_REQ, CID_INCIDENT]


async def test_list_audits_cid_reads(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("aweber")
    before = await outbox_count(session)
    await client.get("/tickets")
    events = await outbox_since(session, before)
    assert [(e.event_type, e.aggregate_id) for e in events] == [("ticket.read", CID_INCIDENT)]


async def test_bad_cursor_and_unknown_query_parameter(client: httpx.AsyncClient) -> None:
    bad = await client.get("/tickets", params={"cursor": "garbage"})
    assert bad.status_code == 422
    assert bad.json()["details"]["field"] == "cursor"
    unknown = await client.get("/tickets", params={"colour": "red"})
    assert unknown.status_code == 422


async def test_unauthenticated_request_is_rejected(anonymous: httpx.AsyncClient) -> None:
    response = await anonymous.get("/tickets")
    assert response.status_code == 401


async def _add_policies(session: AsyncSession) -> None:
    """A request and a general policy for priority high: an SLA policy follows the ticket
    type, and request tickets never get incident clocks."""
    session.add_all(
        [
            SlaPolicyRow(
                id="request-high",
                name="Requests and tasks high",
                priority=Priority.HIGH,
                targets={"targets": [{"name": "resolution", "minutes": 2880}]},
            ),
            SlaPolicyRow(
                id="general-high",
                name="General high",
                priority=Priority.HIGH,
                targets={"targets": [{"name": "resolution", "minutes": 4320}]},
            ),
        ]
    )
    await session.flush()


CALLERS_OWN_GROUP = "soc-l2"
"""A group the caller works in, so the caller may update its tickets."""

REQUEST = {
    "type": "service_request",
    "title": "New laptop for the Finance team",
    "priority": "high",
    "assignmentGroupId": "service-desk",
}


async def test_requests_and_tasks_get_request_policies(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await _add_policies(session)
    request = Ticket.model_validate((await client.post("/tickets", json=REQUEST)).json())
    incident = Ticket.model_validate((await client.post("/tickets", json=NEW_INCIDENT)).json())

    assert request.sla_policy_id == "request-high"
    assert [c.name for c in request.sla] == ["resolution"]
    assert incident.sla_policy_id == "incident-high"


async def test_a_request_never_gets_incident_clocks(client: httpx.AsyncClient) -> None:
    """Only incident-high exists for priority high: the request gets no policy at all."""
    request = Ticket.model_validate((await client.post("/tickets", json=REQUEST)).json())
    assert request.sla_policy_id is None
    assert request.sla == []

    explicit = await client.post("/tickets", json={**REQUEST, "slaPolicyId": "incident-high"})
    assert explicit.status_code == 422
    assert explicit.json()["details"]["field"] == "slaPolicyId"


async def test_a_policy_of_no_family_is_the_fallback(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    session.add(
        SlaPolicyRow(
            id="general-high",
            name="General high",
            priority=Priority.HIGH,
            targets={"targets": [{"name": "resolution", "minutes": 4320}]},
        )
    )
    await session.flush()
    request = Ticket.model_validate((await client.post("/tickets", json=REQUEST)).json())
    assert request.sla_policy_id == "general-high"


async def test_changing_priority_keeps_the_family(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await _add_policies(session)
    session.add(
        SlaPolicyRow(
            id="request-critical",
            name="Requests critical",
            priority=Priority.CRITICAL,
            targets={"targets": [{"name": "resolution", "minutes": 1440}]},
        )
    )
    await session.flush()
    body = {**REQUEST, "assignmentGroupId": CALLERS_OWN_GROUP}
    created = Ticket.model_validate((await client.post("/tickets", json=body)).json())
    assert created.sla_policy_id == "request-high"

    updated = await client.patch(f"/tickets/{created.id}", json={"priority": "critical"})

    assert updated.status_code == 200, updated.text
    assert updated.json()["slaPolicyId"] == "request-critical"
