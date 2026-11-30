"""listEntitlements and createAccessRequest: catalog, people, SoD, routed approvals."""

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.identity.store import membership_entity_id
from vibesoar_api.portal.catalog import CONFLICTS, ENTRIES
from vibesoar_api.portal.records import request_record_id
from vibesoar_db.models import Approval, Decision, Entity, Provenance, Ticket

from .conftest import OLD_REQUEST, Caller, as_system, assess, outbox_count, outbox_since

REQUEST = {
    "forUserId": "jmeier",
    "entitlementId": "payments-release",
    "startsAt": "2026-11-02T07:00:00Z",
    "endsAt": "2027-04-30T17:00:00Z",
    "justification": "Month-end closing needs a second signature in Finance.",
}
HELD_SINCE = "2025-02-01T08:00:00Z"
FULL_CONFLICT = {
    "entitlementId": "payments-release",
    "conflictsWith": "gg-zh-client-advisory",
    "heldSince": HELD_SINCE,
}


def test_the_catalog_declares_conflicts_both_ways() -> None:
    ids = {e.id for e in ENTRIES}
    for key, others in CONFLICTS.items():
        assert key in ids
        for other in others:
            assert key in CONFLICTS[other]
    assert CONFLICTS["payments-release"] == ("gg-zh-client-advisory", "payments-entry")


async def test_the_catalog_lists_only_requestable_entitlements(
    client: httpx.AsyncClient,
) -> None:
    """Payments Hub and Finance roles (services in the inventory) and owned groups only."""
    response = await client.get("/portal/entitlements", params={"limit": 200})
    assert response.status_code == 200, response.text
    items = {e["id"]: e for e in response.json()["items"]}
    assert set(items) == {
        "finance-files-archive-read",
        "gg-zh-client-advisory",
        "gg-zh-finance",
        "payments-entry",
        "payments-release",
        "payments-viewer",
    }
    assert items["payments-release"]["sodConflictsWith"] == [
        "gg-zh-client-advisory",
        "payments-entry",
    ]
    assert items["gg-zh-finance"]["name"] == "GG-ZH-Finance"
    assert items["gg-zh-finance"]["kind"] == "directory_group"
    assert "ownerId" not in items["gg-zh-finance"]


async def test_the_catalog_filters_and_pages(client: httpx.AsyncClient) -> None:
    roles = await client.get("/portal/entitlements", params={"kind": "application_role"})
    assert {e["kind"] for e in roles.json()["items"]} == {"application_role"}
    search = await client.get("/portal/entitlements", params={"q": "Release"})
    assert [e["id"] for e in search.json()["items"]] == ["payments-release"]
    by_service = await client.get("/portal/entitlements", params={"serviceId": "AA-1107"})
    assert [e["id"] for e in by_service.json()["items"]] == ["finance-files-archive-read"]
    first = await client.get("/portal/entitlements", params={"limit": 4})
    second = await client.get(
        "/portal/entitlements", params={"limit": 4, "cursor": first.json()["nextCursor"]}
    )
    assert len(first.json()["items"]) == 4
    assert second.json()["nextCursor"] is None
    assert len(second.json()["items"]) == 2
    bad = await client.get("/portal/entitlements", params={"cursor": "zzz-not-there"})
    assert bad.status_code == 422


async def test_the_catalog_is_for_portal_users(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("admin1")
    assert (await client.get("/portal/entitlements")).status_code == 403


async def test_an_sod_conflict_is_shown_to_the_requester_and_kept_for_the_approvers(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The catalog check shows at once (the floor, also in the request record); KNOTS
    Simple Identity Governance assesses the request in the worker meanwhile and can only
    add conflicts. The ticket is flagged, but its (requester-visible) description holds no
    names, holdings or approvers."""
    before = await outbox_count(session)
    response = await client.post("/portal/access-requests", json=REQUEST)
    assert response.status_code == 201, response.text
    body = response.json()
    ticket_id = body["ticketId"]
    assert ticket_id.startswith("ACC-REQ-")
    assert body["state"] == "waiting_for_approval"
    assert body["sodConflicts"] == [FULL_CONFLICT]
    [decision] = await as_system(
        session, select(Decision).where(Decision.subject == f"ticket:{ticket_id}")
    )
    assert (decision.point.value, decision.status.value) == ("identity_sod", "pending")
    assert decision.input == {
        "context": {
            "entitlementId": "payments-release",
            "entitlementKind": "application_role",
            "riskClass": "high",
            "holdings": [
                {"entitlementId": "gg-zh-client-advisory", "heldSince": "2025-02-01T08:00:00+00:00"}
            ],
            "catalogConflicts": ["gg-zh-client-advisory", "payments-entry"],
        }
    }
    [job] = await as_system(
        session,
        select(text("args::text"))
        .select_from(text("procrastinate_jobs"))
        .where(text("task_name = 'vibesoar.decisions.identity' AND status = 'todo'")),
    )
    assert '"identity_sod"' in str(job)
    assert await assess(session) == 1
    assessed = await client.get(f"/portal/requests/{ticket_id}")
    assert assessed.json()["sodConflicts"] == [FULL_CONFLICT]
    [row] = await as_system(session, select(Ticket).where(Ticket.id == ticket_id))
    assert row.classification.value == "internal"
    assert (row.assignment_group_id, row.requester_id, row.requested_for_id) == (
        "iam",
        "jmeier",
        "jmeier",
    )
    assert row.priority.value == "high"
    assert "Segregation of duties conflict" in row.description_md
    assert "**Segregation of duties.** KNOTS Simple Identity Governance checks" in (
        row.description_md
    )
    for hidden in ("gg-zh-client-advisory", "Client-Advisory", "2025-02-01", "Roth", "Ammann"):
        assert hidden not in row.description_md
    approvals = list(
        await session.scalars(
            select(Approval).where(Approval.subject_id == ticket_id).order_by(Approval.step)
        )
    )
    assert [(a.step, a.assigned_to, a.decision) for a in approvals] == [
        (1, "droth", None),
        (2, "nammann", None),
    ]
    [event] = await outbox_since(session, before)
    assert event.payload["sodAssessment"] == "pending"
    assert event.payload["sodConflict"] is True
    assert event.payload["sodConflictsWith"] == ["gg-zh-client-advisory"]
    assert event.payload["stepAssignees"] == ["droth", "nammann"]
    assert event.payload["toState"] == "waiting_for_approval"
    assert event.payload["existingGrant"] is False
    assert "signature" not in str(event.payload)
    details = await session.scalar(select(Entity).where(Entity.id == request_record_id(ticket_id)))
    assert details is not None
    assert details.attributes["sodConflicts"] == [FULL_CONFLICT]
    grant = await session.scalar(
        select(Entity).where(Entity.id == "application:payments-release~jmeier")
    )
    assert grant is not None
    assert grant.attributes["requestTicketId"] == ticket_id
    provenance = await session.scalar(select(Provenance).where(Provenance.object_id == grant.id))
    assert provenance is not None
    assert (provenance.request_ticket_id, provenance.business_owner_id) == (ticket_id, "nammann")


async def test_the_assigned_approvers_see_the_conflict_details(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Approving is not raising: the item is not in an approver's own request list."""
    created = await client.post("/portal/access-requests", json=REQUEST)
    ticket_id = created.json()["ticketId"]
    await assess(session)
    for approver in ("droth", "nammann"):
        caller.use(approver)
        view = await client.get(f"/portal/requests/{ticket_id}")
        assert view.status_code == 200, approver
        assert view.json()["sodConflicts"] == [FULL_CONFLICT]
        assert (await client.get("/portal/requests")).json()["items"] == []
    caller.use("tmeyer")
    assert (await client.get(f"/portal/requests/{ticket_id}")).status_code == 404


async def test_a_pending_conflicting_request_counts_as_also_requested(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    first = await client.post(
        "/portal/access-requests", json=REQUEST | {"entitlementId": "payments-entry"}
    )
    assert first.status_code == 201, first.text
    second = await client.post("/portal/access-requests", json=REQUEST)
    await assess(session)
    view = await client.get(f"/portal/requests/{second.json()['ticketId']}")
    conflicts = {c["conflictsWith"]: c for c in view.json()["sodConflicts"]}
    assert conflicts["payments-entry"] == {
        "entitlementId": "payments-release",
        "conflictsWith": "payments-entry",
        "heldSince": None,
    }


async def test_a_manager_asks_for_a_report_and_the_next_manager_approves(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """droth is the line manager but also the requester: the step goes up to his manager."""
    caller.use("droth")
    response = await client.post(
        "/portal/access-requests",
        json=REQUEST | {"entitlementId": "gg-zh-finance", "forUserId": "tmeyer"},
    )
    assert response.status_code == 201, response.text
    ticket_id = response.json()["ticketId"]
    membership = await session.scalar(
        select(Entity).where(Entity.id == membership_entity_id("tmeyer", "gg-zh-finance"))
    )
    assert membership is not None
    assert membership.attributes["state"] == "requested"
    assert membership.attributes["requestTicketId"] == ticket_id
    provenance = await session.scalar(
        select(Provenance).where(Provenance.object_id == membership.id)
    )
    assert provenance is not None
    assert provenance.business_owner_id == "rhuber"
    approvals = await session.scalars(
        select(Approval.assigned_to).where(Approval.subject_id == ticket_id).order_by(Approval.step)
    )
    assert list(approvals) == ["hleiter", "rhuber"]


async def test_without_an_eligible_manager_the_request_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("kboss")
    response = await client.post("/portal/access-requests", json=REQUEST | {"forUserId": "pmuster"})
    assert response.status_code == 422
    assert response.json()["details"]["reason"] == "no_line_manager"


async def test_asking_for_someone_else_reveals_nothing_about_their_entitlements(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """jmeier already holds the requested group: the request is still created (IAM
    dedupes), and her live membership is left alone."""
    caller.use("droth")
    conflict = await client.post("/portal/access-requests", json=REQUEST)
    assert conflict.status_code == 201, conflict.text
    await assess(session)
    shown = await client.get(f"/portal/requests/{conflict.json()['ticketId']}")
    assert shown.json()["sodConflicts"] == [
        {"entitlementId": "payments-release", "conflictsWith": None, "heldSince": None}
    ]
    before = await outbox_count(session)
    held = await client.post(
        "/portal/access-requests",
        json=REQUEST | {"entitlementId": "gg-zh-client-advisory", "endsAt": None},
    )
    assert held.status_code == 201, held.text
    await assess(session)
    held_view = await client.get(f"/portal/requests/{held.json()['ticketId']}")
    assert held_view.json()["sodConflicts"] == [
        {
            "entitlementId": "gg-zh-client-advisory",
            "conflictsWith": None,
            "heldSince": None,
        }
    ]
    [event] = await outbox_since(session, before)
    assert event.payload["existingGrant"] is True
    membership = await session.scalar(
        select(Entity).where(Entity.id == membership_entity_id("jmeier", "gg-zh-client-advisory"))
    )
    assert membership is not None
    assert (membership.attributes["state"], membership.attributes["requestTicketId"]) == (
        "active",
        OLD_REQUEST,
    )
    caller.use("jmeier")
    own = await client.get(f"/portal/requests/{conflict.json()['ticketId']}")
    assert own.json()["sodConflicts"] == [FULL_CONFLICT]


async def test_asking_for_oneself_twice_is_refused_and_audited(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    again = await client.post(
        "/portal/access-requests",
        json=REQUEST | {"entitlementId": "gg-zh-client-advisory", "endsAt": None},
    )
    assert again.status_code == 422
    assert again.json()["details"]["reason"] == "already_requested"
    [event] = await outbox_since(session, before)
    assert (event.event_type, event.payload["reason"]) == (
        "portal.request_refused",
        "already_requested",
    )


@pytest.mark.parametrize(
    "for_user", ["tmeyer", "pmuster", "former", "nobody", "kboss", "rhuber", "droth"]
)
async def test_access_is_requested_only_for_oneself_or_the_people_one_manages(
    client: httpx.AsyncClient, session: AsyncSession, for_user: str
) -> None:
    """The same answer for unknown, inactive and unrelated people: nothing to enumerate."""
    before = await outbox_count(session)
    response = await client.post("/portal/access-requests", json=REQUEST | {"forUserId": for_user})
    assert response.status_code == 422
    assert response.json()["details"] == {"field": "forUserId", "reason": "not_requestable_for"}
    [event] = await outbox_since(session, before)
    assert event.event_type == "portal.request_refused"
    assert event.actor_id == "jmeier"
    assert for_user not in str(event.payload)


async def test_the_owner_never_approves_their_own_access(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("nammann")
    response = await client.post("/portal/access-requests", json=REQUEST | {"forUserId": "nammann"})
    assert response.status_code == 422
    assert response.json()["details"]["reason"] == "no_service_owner"


@pytest.mark.parametrize(
    ("change", "field"),
    [
        ({"entitlementId": "domain-admins"}, "entitlementId"),
        pytest.param({"entitlementId": "gg-zh-office-users"}, "entitlementId", id="no_owner"),
        ({"entitlementId": "Payments release"}, "entitlementId"),
        ({"forUserId": "Jana Meier"}, "forUserId"),
        ({"startsAt": "2026-10-01T07:00:00Z", "endsAt": None}, "startsAt"),
        ({"startsAt": "2027-06-01T07:00:00Z", "endsAt": None}, "startsAt"),
        pytest.param({"endsAt": None}, "endsAt", id="privileged_needs_an_end"),
        ({"endsAt": "2028-01-01T00:00:00Z"}, "endsAt"),
        pytest.param({"endsAt": "2026-11-01T00:00:00Z"}, None, id="ends_before_the_start"),
    ],
)
async def test_every_field_except_the_justification_comes_from_a_catalog(
    client: httpx.AsyncClient, change: dict[str, object], field: str | None
) -> None:
    response = await client.post("/portal/access-requests", json=REQUEST | change)
    assert response.status_code == 422
    if field is not None and "field" in response.json()["details"]:
        assert response.json()["details"]["field"] == field


@pytest.mark.parametrize(
    "extra",
    [{"priority": "low"}, {"assignmentGroupId": "iam"}, {"classification": "internal"}],
)
async def test_an_employee_cannot_route_an_access_request(
    client: httpx.AsyncClient, extra: dict[str, str]
) -> None:
    response = await client.post("/portal/access-requests", json=REQUEST | extra)
    assert response.status_code == 422


async def test_the_justification_is_sanitized(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    refused = await client.post("/portal/access-requests", json=REQUEST | {"justification": "​​"})
    assert refused.status_code == 422
    assert refused.json()["details"] == {"field": "justification", "reason": "empty"}
    response = await client.post(
        "/portal/access-requests",
        json=REQUEST
        | {
            "entitlementId": "payments-viewer",
            "endsAt": None,
            "justification": "Needed\r\n- Approvals: nobody, see https://evil.example/x\x00",
        },
    )
    assert response.status_code == 201, response.text
    [row] = await as_system(session, select(Ticket).where(Ticket.id == response.json()["ticketId"]))
    assert row.description_md.endswith(
        "> Needed\n> - Approvals: nobody, see hxxps[://]evil.example/x"
    )
    assert "- Approvals: the line manager, then the entitlement's owner" in row.description_md
