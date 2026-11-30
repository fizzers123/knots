"""UX-0: the approvals inbox for action runs, and human labels of run targets."""

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.actions import ActionRun
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import EdgeKind, EntityKind
from vibesoar_contracts.inbox import ApprovalInboxItem
from vibesoar_db.models import Edge, Entity

from .conftest import INCIDENT, Caller
from .test_routes import DEVICES, _run

LAPTOP = "device:laptop-zh-0412"
HIDDEN = "device:fs-zh-0099"
UNKNOWN = "device:laptop-zh-0777"


async def _inbox(client: httpx.AsyncClient, **params: str) -> list[ApprovalInboxItem]:
    response = await client.get("/approvals/inbox", params=params)
    assert response.status_code == 200, response.text
    return Page[ApprovalInboxItem].model_validate(response.json()).items


async def test_inbox_lists_the_step_the_caller_may_decide(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The requester never decides, and one person fills one step. skaufmann works the
    ticket and sees its title; pfrei, an approver of another team, decides the second step
    without reading the ticket."""
    run = (await _run(client, "fake.wipe_device", "ui-inbox-0001", DEVICES)).json()
    assert run["status"] == "waiting_for_approval"
    assert await _inbox(client) == []

    caller.use("skaufmann")
    [item] = await _inbox(client)
    assert (item.subject_type.value, item.subject_id, item.ticket_id) == (
        "action_run",
        run["id"],
        INCIDENT,
    )
    assert item.approval_id is not None
    assert (item.step, item.steps_total) == (1, 2)
    assert [s.label.value for s in item.steps] == ["responder_or_approver", "approver"]
    assert [s.status.value for s in item.steps] == ["pending", "pending"]
    assert item.rule.value == "action_two_approvals"
    assert item.risk_class is not None
    assert item.risk_class.value == "critical"
    assert item.action is not None
    assert (item.action.action_id, item.action.target_count) == ("fake.wipe_device", 1)
    assert item.title == "Credential stealer"
    assert (item.requested_by, item.requester_name) == ("avogel", "Avogel")
    assert await _inbox(client, subjectType="ticket") == []

    decided = await client.post(
        f"/approvals/{item.approval_id}/decision", json={"decision": "approve"}
    )
    assert decided.status_code == 200, decided.text
    assert await _inbox(client) == []

    caller.use("pfrei")
    [second] = await _inbox(client)
    assert second.step == 2
    assert second.title is None
    first = second.steps[0]
    assert (first.status.value, first.approver_id, first.approver_name) == (
        "approved",
        "skaufmann",
        "Skaufmann",
    )
    assert first.decided_at is not None


@pytest.mark.parametrize("who", ["lmeier", "aweber", "tadmin"])
async def test_no_inbox_items_without_decide_rights(
    client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    await _run(client, "fake.disable_account", f"ui-inbox-{who}")
    caller.use(who)
    assert await _inbox(client) == []


async def test_inbox_is_read_only(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("skaufmann")
    assert (await client.post("/approvals/inbox", json={})).status_code == 405


@pytest.fixture
async def graph(session: AsyncSession) -> None:
    await session.execute(text("SET LOCAL ROLE NONE"))
    session.add_all(
        [
            Entity(id=LAPTOP, kind=EntityKind.DEVICE, display_name="LAPTOP-ZH-0412"),
            Entity(id="user:jmeier", kind=EntityKind.USER, display_name="Jana Meier"),
            Entity(
                id=HIDDEN,
                kind=EntityKind.DEVICE,
                display_name="Client vault host",
                attributes={"classification": "cid"},
            ),
        ]
    )
    await session.flush()
    session.add(Edge(from_id="user:jmeier", to_id=LAPTOP, kind=EdgeKind.OWNS))
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))


def _details(body: JsonValue) -> list[tuple[str, str | None, str | None]]:
    run = ActionRun.model_validate(body)
    assert [t.entity_id for t in run.target_details] == run.targets
    return [(t.entity_id, t.label, t.owner_name) for t in run.target_details]


ABOVE_CLEARANCE_NO_LABEL_NO_CONFIRMATION = (HIDDEN, None, None)
EXPECTED = [
    (LAPTOP, "LAPTOP-ZH-0412", "Jana Meier"),
    ABOVE_CLEARANCE_NO_LABEL_NO_CONFIRMATION,
    (UNKNOWN, None, None),
]


@pytest.mark.usefixtures("graph")
async def test_dry_run_targets_carry_labels_within_visibility(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    params: dict[str, JsonValue] = {"deviceIds": [LAPTOP, HIDDEN, UNKNOWN]}
    created = await _run(client, "fake.isolate_device", "ui-label-0001", params, dry_run=True)
    assert created.status_code == 202, created.text
    assert _details(created.json()) == EXPECTED
    run_id = created.json()["id"]
    assert _details((await client.get(f"/action-runs/{run_id}")).json()) == EXPECTED
    listed = (await client.get(f"/tickets/{INCIDENT}/action-runs")).json()
    assert isinstance(listed, list)
    [mine] = [r for r in listed if isinstance(r, dict) and r["id"] == run_id]
    assert _details(mine) == EXPECTED


@pytest.mark.usefixtures("graph")
async def test_a_reader_with_clearance_sees_the_hidden_label(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    params: dict[str, JsonValue] = {"deviceIds": [HIDDEN]}
    created = await _run(client, "fake.isolate_device", "ui-label-0002", params, dry_run=True)
    auditor_with_cid_clearance = "aweber"
    caller.use(auditor_with_cid_clearance)
    response = await client.get(f"/action-runs/{created.json()['id']}")
    assert response.status_code == 200, response.text
    assert _details(response.json()) == [(HIDDEN, "Client vault host", None)]
