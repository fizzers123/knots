"""listQueues, listQueueTickets and the reference routes."""

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Capability, Role, Topic
from vibesoar_contracts.org import AssignmentGroup
from vibesoar_contracts.platform import Queue
from vibesoar_contracts.tickets import SlaPolicy
from vibesoar_contracts.workflows import WORKFLOWS, WorkflowDefinition
from vibesoar_db.models import AssignmentGroup as GroupRow

from .conftest import (
    CID_INCIDENT,
    FW_REQ,
    INCIDENT,
    Caller,
    make_principal,
    outbox_count,
    outbox_since,
)


async def _queues(client: httpx.AsyncClient) -> dict[str, Queue]:
    response = await client.get("/queues")
    assert response.status_code == 200
    return {q["id"]: Queue.model_validate(q) for q in response.json()}


async def test_analyst_sees_own_group_and_mine(client: httpx.AsyncClient) -> None:
    """rkeller's own queue holds INCIDENT, assigned to him; the group's queue also counts the
    CID incident, read masked by its group (bug 5)."""
    queues = await _queues(client)
    assert set(queues) == {"mine", "involved", "requested_by_me", "watching", "soc-l2"}
    assert queues["mine"].kind.value == "assigned_to_me"
    assert queues["mine"].count == 1
    group = queues["soc-l2"]
    assert (group.kind.value, group.group_id, group.capability) == ("group", "soc-l2", "detection")
    assert group.count == 2


async def test_counts_follow_clearance_and_work(client: httpx.AsyncClient, caller: Caller) -> None:
    """A resolved ticket is no longer open, so it no longer counts."""
    caller.use("skaufmann")
    assert (await _queues(client))["soc-l2"].count == 2
    await client.post(f"/tickets/{CID_INCIDENT}/transitions", json={"toState": "resolved"})
    assert (await _queues(client))["soc-l2"].count == 1


async def test_auditor_sees_every_group_queue(client: httpx.AsyncClient, caller: Caller) -> None:
    """Auditors read, they never watch or approve."""
    caller.use("aweber")
    queues = await _queues(client)
    assert set(queues) == {
        "mine",
        "involved",
        "requested_by_me",
        "soc-l2",
        "network-security",
        "service-desk",
        "ciso-office",
        "finance",
    }
    assert "approvals" not in queues
    assert "watching" not in queues


async def test_team_queues_carry_their_topic_personal_queues_none(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """RD-001 (ADR 0020 U4): ``topic`` on every team queue, ``null`` on personal ones. A
    topic that is set explicitly wins over the default of the capability. aweber reads every
    team queue."""
    session.add(
        GroupRow(
            id="vulnerability-management",
            name="Vulnerability Management",
            capability=Capability.TICKETING,
            topic=Topic.EXPOSURE,
        )
    )
    await session.flush()
    caller.use("aweber")
    response = await client.get("/queues")
    assert response.status_code == 200
    raw = {q["id"]: q for q in response.json()}
    assert {i: q["topic"] for i, q in raw.items() if q["kind"] == "group"} == {
        "soc-l2": "detection_response",
        "network-security": "network_firewall",
        "service-desk": "identity",
        "ciso-office": "identity",
        "finance": "identity",
        "vulnerability-management": "exposure",
    }
    personal = {i: q["topic"] for i, q in raw.items() if q["kind"] != "group"}
    assert personal == {"mine": None, "involved": None, "requested_by_me": None}
    assert all(Queue.model_validate(q) for q in raw.values())


async def test_approver_queue_respects_four_eyes(client: httpx.AsyncClient, caller: Caller) -> None:
    """rhuber, the data owner of FW_REQ, may decide step 1; msteiner's step 2 is not yet due.
    A decided step never shows twice."""
    caller.use("rhuber")
    queues = await _queues(client)
    assert queues["approvals"].count == 1
    page = (await client.get("/queues/approvals/tickets")).json()
    assert [t["id"] for t in page["items"]] == [FW_REQ]

    caller.use("msteiner")
    assert (await _queues(client))["approvals"].count == 0

    caller.use("rhuber")
    await client.post(f"/tickets/{FW_REQ}/decision", json={"decision": "approve"})
    assert (await _queues(client))["approvals"].count == 0
    caller.use("msteiner")
    assert (await _queues(client))["approvals"].count == 1


async def test_platform_admin_has_no_queues(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("tadmin")
    assert await _queues(client) == {}
    assert (await client.get("/queues/soc-l2/tickets")).status_code == 404


async def test_queue_tickets_and_pagination(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("skaufmann")
    first = (await client.get("/queues/soc-l2/tickets", params={"limit": 1})).json()
    assert [t["id"] for t in first["items"]] == [INCIDENT]
    assert first["nextCursor"] is not None
    params = {"limit": 1, "cursor": first["nextCursor"]}
    second = (await client.get("/queues/soc-l2/tickets", params=params)).json()
    assert [t["id"] for t in second["items"]] == [CID_INCIDENT]
    assert second["nextCursor"] is None

    mine = (await client.get("/queues/mine/tickets")).json()
    assert mine["items"] == []


async def test_queue_of_other_group_is_not_found(client: httpx.AsyncClient) -> None:
    assert (await client.get("/queues/network-security/tickets")).status_code == 404
    assert (await client.get("/queues/nope/tickets")).status_code == 404
    assert (await client.get("/queues/Not_A_Slug/tickets")).status_code == 422


async def test_queue_reads_of_cid_tickets_are_audited(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("skaufmann")
    before = await outbox_count(session)
    await client.get("/queues/soc-l2/tickets")
    assert [e.event_type for e in await outbox_since(session, before)] == ["ticket.read"]


async def test_reserved_group_id_gets_no_group_queue(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    session.add(GroupRow(id="mine", name="Mine", capability=Capability.TICKETING))
    await session.flush()
    caller.principal = make_principal("jmeier", Role.ANALYST_L1, groups=("mine",))
    queues = (await client.get("/queues")).json()
    assert [(q["id"], q["kind"]) for q in queues] == [
        ("mine", "assigned_to_me"),
        ("involved", "involved"),
        ("requested_by_me", "requested_by_me"),
        ("watching", "watching"),
    ]


async def test_workflows_come_from_the_contract(client: httpx.AsyncClient) -> None:
    response = await client.get("/workflows")
    assert [WorkflowDefinition.model_validate(w) for w in response.json()] == list(WORKFLOWS)


async def test_assignment_groups_with_members(client: httpx.AsyncClient) -> None:
    groups = {
        g.id: g
        for g in (
            AssignmentGroup.model_validate(raw)
            for raw in (await client.get("/assignment-groups")).json()
        )
    }
    assert groups["soc-l2"].members == ["former", "rkeller", "skaufmann"]
    assert groups["network-security"].capability.value == "firewall_policy"


async def test_every_assignment_group_carries_its_topic(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """RD-001: ``topic`` on every group. The conftest's groups name none, so they show the
    default of their capability (migration 0025); an explicit topic is kept."""
    session.add(
        GroupRow(
            id="vulnerability-management",
            name="Vulnerability Management",
            capability=Capability.TICKETING,
            topic=Topic.EXPOSURE,
        )
    )
    await session.flush()
    response = await client.get("/assignment-groups")
    assert response.status_code == 200
    topics = {g["id"]: g["topic"] for g in response.json()}
    assert topics == {
        "ciso-office": "identity",
        "finance": "identity",
        "knots-canary": "detection_response",
        "network-security": "network_firewall",
        "service-desk": "identity",
        "soc-l2": "detection_response",
        "vulnerability-management": "exposure",
    }


async def test_sla_policies_skip_malformed_rows(client: httpx.AsyncClient) -> None:
    policies = {
        p.id: p
        for p in (
            SlaPolicy.model_validate(raw) for raw in (await client.get("/sla-policies")).json()
        )
    }
    assert set(policies) == {"incident-critical", "incident-high", "request-medium"}
    resolution = policies["request-medium"].targets[0]
    assert (resolution.name, resolution.minutes, resolution.business_hours) == (
        "resolution",
        2880,
        True,
    )


async def test_reference_needs_authentication(anonymous: httpx.AsyncClient) -> None:
    for path in ("/workflows", "/assignment-groups", "/sla-policies", "/queues"):
        assert (await anonymous.get(path)).status_code == 401, path
