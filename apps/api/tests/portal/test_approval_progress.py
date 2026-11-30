"""UX-0: the requester's approval progress (``MyRequest.approvalSteps``): steps in role
terms and their status, never who decided or who is assigned."""

import json

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from .conftest import Caller
from .test_routed_approvals import APPROVE, _create
from .test_security_reports import REPORT

PEOPLE = ("droth", "nammann", "Daniel Roth", "Nadia Ammann")


def _steps(body: dict[str, object]) -> list[tuple[int, str, str, bool]]:
    steps = body["approvalSteps"]
    assert isinstance(steps, list)
    return [(s["step"], s["label"], s["status"], s.get("decidedAt") is not None) for s in steps]


def _no_identities(body: dict[str, object]) -> None:
    text = json.dumps(body["approvalSteps"])
    for person in PEOPLE:
        assert person not in text, person
    steps = body["approvalSteps"]
    assert isinstance(steps, list)
    for step in steps:
        assert isinstance(step, dict)
        assert set(step) <= {"step", "label", "status", "decidedAt"}


async def _mine(client: httpx.AsyncClient, ticket_id: str) -> dict[str, object]:
    response = await client.get(f"/portal/requests/{ticket_id}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert isinstance(body, dict)
    return body


async def test_progress_moves_step_by_step_without_names(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _create(client, caller, session)
    body = await _mine(client, ticket_id)
    assert _steps(body) == [
        (1, "line_manager", "pending", False),
        (2, "service_owner", "pending", False),
    ]
    _no_identities(body)

    caller.use("droth")
    assert (await client.post(f"/tickets/{ticket_id}/decision", json=APPROVE)).status_code == 200
    caller.use("jmeier")
    body = await _mine(client, ticket_id)
    assert _steps(body) == [
        (1, "line_manager", "approved", True),
        (2, "service_owner", "pending", False),
    ]
    _no_identities(body)
    listed = await client.get("/portal/requests")
    assert listed.status_code == 200
    [item] = [i for i in listed.json()["items"] if i["ticketId"] == ticket_id]
    assert _steps(item) == _steps(body)
    _no_identities(item)

    caller.use("nammann")
    assert (await client.post(f"/tickets/{ticket_id}/decision", json=APPROVE)).status_code == 200
    caller.use("jmeier")
    body = await _mine(client, ticket_id)
    assert [s[2] for s in _steps(body)] == ["approved", "approved"]
    _no_identities(body)


async def test_a_rejection_skips_the_later_steps(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _create(client, caller, session)
    caller.use("droth")
    rejected = await client.post(
        f"/tickets/{ticket_id}/decision", json={"decision": "reject", "noteMd": "Not needed."}
    )
    assert rejected.status_code == 200, rejected.text
    caller.use("jmeier")
    body = await _mine(client, ticket_id)
    assert _steps(body) == [
        (1, "line_manager", "rejected", True),
        (2, "service_owner", "skipped", False),
    ]
    _no_identities(body)


async def test_items_without_approval_have_no_steps(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("jmeier")
    created = await client.post("/portal/security-reports", json=REPORT)
    assert created.status_code == 201, created.text
    assert created.json()["approvalSteps"] == []
