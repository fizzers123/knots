"""GP-009: the SOC reads every firewall ticket, read only (decision of the user).

``avogel`` (SOC L1) and ``rkeller`` (SOC L2) work no ticket that references rule #88 and
are not involved in any firewall ticket here. They list, search and open FW-REQ-31402
and an unrelated FW-CHG and FW-RCT, see the rule's provenance with its approvals, may
watch them, and get 403 on comment, transition, assignment and decision. Identity
requests outside their trail stay 404, and the firewall team's queue is not theirs.
The classification cap and the audit of CID reads are unchanged.
"""

from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalSubjectType,
    Classification,
    Priority,
    Role,
    TicketType,
)
from vibesoar_db.models import Approval, Ticket
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy import CID_MASK

from .conftest import FW_REQ, RULE_88, Caller, make_principal, outbox_count, outbox_since

FW_CHG = "FW-CHG-48245"
FW_RCT = "FW-RCT-48110"
ACC_REQ = "ACC-REQ-48258"

SOC = {
    "avogel": make_principal("avogel", Role.ANALYST_L1, groups=("soc-l1",)),
    "rkeller": make_principal(
        "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
    ),
}


def _ticket(
    ticket_id: str,
    ticket_type: TicketType,
    title: str,
    *,
    group: str = "network-security",
    requester: str = "lmeier",
    classification: Classification = Classification.INTERNAL,
) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=ticket_type,
        title=title,
        state="open",
        priority=Priority.MEDIUM,
        classification=classification,
        assignment_group_id=group,
        requester_id=requester,
        created_by=requester,
        created_at=datetime(2026, 10, 25, 8, tzinfo=UTC),
    )


@pytest.fixture
async def firewall_world(session: AsyncSession) -> None:
    """FW-REQ-31402 with its owner's approval, plus an unrelated change, recertification
    and identity request. Written in system scope, as the modules would."""
    await apply_system_scope(session)
    session.add_all(
        [
            _ticket(FW_CHG, TicketType.FIREWALL_CHANGE, "Allow scrubbing ranges to EBK web"),
            _ticket(FW_RCT, TicketType.RULE_RECERTIFICATION, "H2 2026 recertification fw-zh-01"),
            _ticket(
                ACC_REQ,
                TicketType.ACCESS_REQUEST,
                "Payroll admin rights",
                group="ciso-office",
                requester="rhuber",
            ),
            Approval(
                subject_type=ApprovalSubjectType.TICKET,
                subject_id=FW_REQ,
                step=1,
                requested_by="jmeier",
                approver_id="rhuber",
                decision=ApprovalDecision.APPROVE,
                note="Finance only.",
                decided_at=datetime(2026, 10, 2, 9, tzinfo=UTC),
            ),
        ]
    )
    await session.flush()


async def _ids(client: httpx.AsyncClient, **params: str) -> set[str]:
    response = await client.get("/tickets", params={"limit": "200", **params})
    assert response.status_code == 200, response.text
    return {t["id"] for t in response.json()["items"]}


@pytest.mark.usefixtures("firewall_world")
@pytest.mark.parametrize("name", sorted(SOC))
async def test_soc_lists_searches_and_opens_every_firewall_ticket(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    """The lists ("all" views) and the search agree with the single read."""
    caller.principal = SOC[name]
    for ticket_id in (FW_REQ, FW_CHG, FW_RCT):
        response = await client.get(f"/tickets/{ticket_id}")
        assert response.status_code == 200, (ticket_id, response.text)
        assert (await client.get(f"/tickets/{ticket_id}/activity")).status_code == 200

    assert {FW_REQ, FW_CHG, FW_RCT} <= await _ids(client, status="all")
    assert await _ids(client, q="FW-REQ") == {FW_REQ}
    assert await _ids(client, type="firewall_change") == {FW_CHG}
    search = await client.get("/search", params={"q": "FW-REQ"})
    assert search.status_code == 200
    assert FW_REQ in {hit["id"] for hit in search.json()}


@pytest.mark.usefixtures("firewall_world")
@pytest.mark.parametrize("name", sorted(SOC))
async def test_soc_sees_the_provenance_with_its_approvals(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    caller.principal = SOC[name]
    response = await client.get(f"/entities/{RULE_88}/provenance")
    assert response.status_code == 200
    body = response.json()
    assert body["requestTicketId"] == FW_REQ
    assert [(a["step"], a["approverId"], a["decision"]) for a in body["approvals"]] == [
        (1, "rhuber", "approve")
    ]


@pytest.mark.usefixtures("firewall_world")
@pytest.mark.parametrize("name", sorted(SOC))
async def test_soc_never_writes_a_firewall_ticket(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, name: str
) -> None:
    """Every write is refused: nothing is written, nothing announced."""
    caller.principal = SOC[name]
    before = await outbox_count(session)
    for ticket_id in (FW_REQ, FW_CHG, FW_RCT):
        refused = [
            await client.post(f"/tickets/{ticket_id}/comments", json={"textMd": "Why?"}),
            await client.post(
                f"/tickets/{ticket_id}/transitions", json={"toState": "waiting_for_approval"}
            ),
            await client.post(
                f"/tickets/{ticket_id}/assignment",
                json={"assignmentGroupId": "network-security"},
            ),
            await client.patch(f"/tickets/{ticket_id}", json={"title": "Changed"}),
        ]
        for response in refused:
            assert response.status_code == 403, (ticket_id, response.request.url, response.text)
    decision = await client.post(f"/tickets/{FW_REQ}/decision", json={"decision": "approve"})
    assert decision.status_code == 403, decision.text
    assert await outbox_count(session) == before


@pytest.mark.usefixtures("firewall_world")
async def test_soc_may_watch_a_firewall_ticket(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.principal = SOC["avogel"]
    response = await client.put(f"/tickets/{FW_CHG}/watch")
    assert response.status_code == 200, response.text
    assert response.json()["watching"] is True


@pytest.mark.usefixtures("firewall_world")
@pytest.mark.parametrize("name", sorted(SOC))
async def test_identity_requests_and_the_firewall_queue_stay_closed(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    """Their work queues stay their teams': Network Security's queue is not theirs."""
    caller.principal = SOC[name]
    assert (await client.get(f"/tickets/{ACC_REQ}")).status_code == 404
    comment = await client.post(f"/tickets/{ACC_REQ}/comments", json={"textMd": "x"})
    assert comment.status_code == 404
    assert ACC_REQ not in await _ids(client, status="all")
    search = await client.get("/search", params={"q": ACC_REQ})
    assert ACC_REQ not in {hit["id"] for hit in search.json()}
    queues = {q["id"] for q in (await client.get("/queues")).json()}
    assert "network-security" not in queues
    listed = await client.get("/queues/network-security/tickets")
    assert listed.status_code == 404


@pytest.mark.usefixtures("firewall_world")
async def test_the_classification_cap_and_the_cid_read_audit_still_apply(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """avogel has internal clearance, rkeller confidential and no CID. skaufmann, an incident
    responder with CID clearance outside Network Security, reads the CID change masked:
    reading is not need-to-know. The fixture's system scope still holds for the first
    reclassification."""
    row = await session.get(Ticket, FW_CHG)
    assert row is not None
    row.classification = Classification.CONFIDENTIAL
    await session.flush()
    caller.principal = SOC["avogel"]
    assert (await client.get(f"/tickets/{FW_CHG}")).status_code == 404
    assert FW_CHG not in await _ids(client, status="all")
    caller.principal = SOC["rkeller"]
    assert (await client.get(f"/tickets/{FW_CHG}")).status_code == 200

    await apply_system_scope(session)
    row = await session.get(Ticket, FW_CHG)
    assert row is not None
    row.classification = Classification.CID
    await session.flush()
    assert (await client.get(f"/tickets/{FW_CHG}")).status_code == 404
    caller.use("skaufmann")
    before = await outbox_count(session)
    response = await client.get(f"/tickets/{FW_CHG}")
    assert response.status_code == 200
    assert response.json()["title"] == CID_MASK
    [read] = await outbox_since(session, before)
    assert (read.event_type, read.aggregate_id) == ("ticket.read", FW_CHG)


@pytest.mark.usefixtures("firewall_world")
async def test_platform_admin_and_auditor_are_unchanged(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("tadmin")
    assert (await client.get(f"/tickets/{FW_REQ}")).status_code == 404
    assert await _ids(client, status="all") == set()
    caller.use("aweber")
    assert (await client.get(f"/tickets/{FW_CHG}")).status_code == 200
    assert (await client.get(f"/tickets/{ACC_REQ}")).status_code == 200
    assert (await client.put(f"/tickets/{FW_CHG}/watch")).status_code in {403, 404}
