"""Actions, action runs, approvals and connector health over HTTP."""

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.actions import ActionDefinition, ActionRun
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.common import Page
from vibesoar_contracts.platform import ConnectorStatus
from vibesoar_db.models import ActionRun as RunRow

from .conftest import (
    CID_INCIDENT,
    INCIDENT,
    OTHER_QUEUE,
    Caller,
    Deferred,
    outbox_count,
    outbox_since,
)

DEVICES: dict[str, JsonValue] = {"deviceIds": ["device:laptop-zh-0412"]}


def _body(
    action: str, key: str, params: dict[str, JsonValue] | None = None, *, dry_run: bool = False
) -> dict[str, JsonValue]:
    return {"actionId": action, "params": params or {}, "dryRun": dry_run, "idempotencyKey": key}


async def _run(
    client: httpx.AsyncClient,
    action: str,
    key: str,
    params: dict[str, JsonValue] | None = None,
    *,
    dry_run: bool = False,
) -> httpx.Response:
    body = _body(action, key, params, dry_run=dry_run)
    return await client.post(f"/tickets/{INCIDENT}/action-runs", json=body)


async def _pending(client: httpx.AsyncClient, run_id: str) -> list[Approval]:
    page = Page[Approval].model_validate((await client.get("/approvals")).json())
    return sorted((a for a in page.items if a.subject_id == run_id), key=lambda a: a.step)


async def test_catalog_lists_the_registered_actions(client: httpx.AsyncClient) -> None:
    response = await client.get("/actions")

    assert response.status_code == 200
    actions = [ActionDefinition.model_validate(a) for a in response.json()]
    assert [a.id for a in actions] == [
        "fake.collect_logs",
        "fake.disable_account",
        "fake.isolate_device",
        "fake.wipe_device",
    ]
    assert {a.connector_id for a in actions} == {"fake-edr"}


async def test_connectors_show_health_without_configuration(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    for name in ("avogel", "tadmin", "aweber"):
        caller.use(name)
        response = await client.get("/connectors")
        assert response.status_code == 200
        [status] = [ConnectorStatus.model_validate(s) for s in response.json()]
        assert status.id == "fake-edr"
        assert "token" not in response.text.lower()


async def test_a_caller_without_role_gets_no_catalog(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("nobody")
    assert (await client.get("/actions")).status_code == 403
    assert (await client.get("/connectors")).status_code == 403


async def test_low_risk_run_is_queued_and_deferred_once(
    client: httpx.AsyncClient, session: AsyncSession, deferred: Deferred
) -> None:
    before = await outbox_count(session)

    response = await _run(client, "fake.collect_logs", "ui-collect-0001")

    assert response.status_code == 202
    run = ActionRun.model_validate(response.json())
    assert (run.status.value, run.requested_by, run.ticket_id) == ("queued", "avogel", INCIDENT)
    assert [str(r) for r in deferred.run_ids] == [run.id]
    [event] = await outbox_since(session, before)
    assert event.event_type == "action_run.requested"
    assert (event.payload["verb"], event.payload["object"], event.payload["via"]) == (
        "started",
        "Collect logs",
        "vibesoar",
    )
    assert await _pending(client, run.id) == []


async def test_same_idempotency_key_returns_the_same_run(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    first = (await _run(client, "fake.collect_logs", "ui-collect-0002")).json()
    before = await outbox_count(session)

    again = await _run(client, "fake.collect_logs", "ui-collect-0002")

    assert again.status_code == 202
    assert again.json()["id"] == first["id"]
    assert await outbox_count(session) == before
    rows = (
        await session.scalars(select(RunRow).where(RunRow.idempotency_key == "ui-collect-0002"))
    ).all()
    assert len(rows) == 1


async def test_reused_key_for_another_request_is_a_conflict(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await _run(client, "fake.collect_logs", "ui-collect-0003")

    other_action = await _run(client, "fake.isolate_device", "ui-collect-0003", DEVICES)
    caller.use("skaufmann")
    other_user = await _run(client, "fake.collect_logs", "ui-collect-0003")

    assert other_action.status_code == 409
    assert other_user.status_code == 409


@pytest.mark.parametrize(
    "key", ["identity:6f1c2b0e-1d2a-4c3b-9e8f", "SEC-INC-48213:push:1", "short", "x y z zz"]
)
async def test_reserved_or_malformed_keys_are_rejected(client: httpx.AsyncClient, key: str) -> None:
    response = await _run(client, "fake.collect_logs", key)
    assert response.status_code == 422


async def test_unknown_action_bad_params_and_unsupported_dry_run_are_rejected(
    client: httpx.AsyncClient, session: AsyncSession, deferred: Deferred
) -> None:
    unknown = await _run(client, "fake.launch_rocket", "ui-bad-00001")
    bad = await _run(client, "fake.isolate_device", "ui-bad-00002", {"deviceIds": "all"})
    dry = await _run(client, "fake.collect_logs", "ui-bad-00003", dry_run=True)

    assert [r.status_code for r in (unknown, bad, dry)] == [422, 422, 422]
    assert bad.json()["details"]["field"] == "params"
    assert "all" not in bad.text
    assert deferred.run_ids == []
    assert (await session.scalars(select(RunRow))).all() == []


async def test_dry_run_needs_no_approval(client: httpx.AsyncClient, deferred: Deferred) -> None:
    response = await _run(client, "fake.wipe_device", "ui-dry-00001", DEVICES, dry_run=True)

    assert response.status_code == 202
    assert response.json()["status"] == "queued"
    assert len(deferred.run_ids) == 1


async def test_risk_above_the_role_ceiling_is_forbidden(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    analyst_l1_up_to_medium = "lmeier"
    caller.use(analyst_l1_up_to_medium)

    response = await _run(client, "fake.disable_account", "ui-risk-00001")

    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "risk_too_high"


@pytest.mark.parametrize("who", ["bfrei", "pfrei", "aweber", "tadmin"])
async def test_only_the_ticket_team_may_request(
    client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    caller.use(who)

    response = await _run(client, "fake.collect_logs", f"ui-scope-{who}")

    assert response.status_code in {403, 404}


async def test_hidden_ticket_answers_404(client: httpx.AsyncClient) -> None:
    response = await client.post(
        f"/tickets/{CID_INCIDENT}/action-runs", json=_body("fake.collect_logs", "ui-cid-00001")
    )
    assert response.status_code == 404
    assert (await client.get(f"/tickets/{CID_INCIDENT}/action-runs")).status_code == 404


async def test_runs_are_listed_and_read_per_ticket(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    run = (await _run(client, "fake.collect_logs", "ui-read-00001")).json()

    listed = await client.get(f"/tickets/{INCIDENT}/action-runs")
    single = await client.get(f"/action-runs/{run['id']}")

    assert [r["id"] for r in listed.json()] == [run["id"]]
    assert single.json() == run
    cleared_for_internal_only = "tadmin"
    caller.use(cleared_for_internal_only)
    assert (await client.get(f"/action-runs/{run['id']}")).status_code == 404
    unknown = "6f1c2b0e-1d2a-4c3b-9e8f-0a1b2c3d4e5f"
    caller.use("avogel")
    assert (await client.get(f"/action-runs/{unknown}")).status_code == 404


async def test_critical_run_needs_two_different_approvers(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    run = ActionRun.model_validate(
        (await _run(client, "fake.wipe_device", "ui-wipe-00001", DEVICES)).json()
    )
    assert run.status.value == "waiting_for_approval"
    assert deferred.run_ids == []

    caller.use("skaufmann")
    first, second = await _pending(client, run.id)
    early = await client.post(f"/approvals/{second.id}/decision", json={"decision": "approve"})
    assert early.status_code == 409
    step1 = await client.post(f"/approvals/{first.id}/decision", json={"decision": "approve"})
    assert step1.status_code == 200, step1.text
    assert step1.json()["approverId"] == "skaufmann"
    twice = await client.post(f"/approvals/{second.id}/decision", json={"decision": "approve"})
    assert twice.status_code in {403, 409}

    caller.use("pfrei")
    before = await outbox_count(session)
    step2 = await client.post(f"/approvals/{second.id}/decision", json={"decision": "approve"})
    assert step2.status_code == 200, step2.text
    assert [str(r) for r in deferred.run_ids] == [run.id]
    status = (await client.get(f"/action-runs/{run.id}")).json()
    assert (status["status"], status["approvedBy"]) == ("queued", "pfrei")
    [event] = await outbox_since(session, before)
    assert event.event_type == "action_run.approved"
    assert event.payload["verb"] == "approved"


async def test_requester_cannot_approve_their_own_run(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("rkeller")
    run = (await _run(client, "fake.disable_account", "ui-self-00001")).json()
    [approval] = await _pending(client, run["id"])

    response = await client.post(f"/approvals/{approval.id}/decision", json={"decision": "approve"})

    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "self_approval"


@pytest.mark.parametrize("who", ["lmeier", "aweber"])
async def test_roles_without_decide_rights_cannot_approve(
    client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    run = (await _run(client, "fake.disable_account", f"ui-role-{who}")).json()
    [approval] = await _pending(client, run["id"])
    caller.use(who)

    response = await client.post(f"/approvals/{approval.id}/decision", json={"decision": "approve"})

    assert response.status_code in {403, 404}


async def test_rejection_ends_the_run(
    client: httpx.AsyncClient, caller: Caller, deferred: Deferred
) -> None:
    run = (await _run(client, "fake.disable_account", "ui-rej-00001")).json()
    [approval] = await _pending(client, run["id"])
    caller.use("pfrei")

    response = await client.post(
        f"/approvals/{approval.id}/decision", json={"decision": "reject", "note": "Not needed."}
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "reject"
    assert (await client.get(f"/action-runs/{run['id']}")).json()["status"] == "rejected"
    assert deferred.run_ids == []
    again = await client.post(f"/approvals/{approval.id}/decision", json={"decision": "approve"})
    assert again.status_code == 409


async def test_blast_radius_adds_an_approval(client: httpx.AsyncClient) -> None:
    many: dict[str, JsonValue] = {"deviceIds": [f"device:laptop-zh-{n:04d}" for n in range(6)]}

    run = (await _run(client, "fake.isolate_device", "ui-blast-0001", many)).json()

    assert run["status"] == "waiting_for_approval"
    medium_risk_and_blast_radius = 2
    assert len(await _pending(client, run["id"])) == medium_risk_and_blast_radius


async def test_approvals_of_hidden_tickets_are_not_listed(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    run = (await _run(client, "fake.disable_account", "ui-hide-00001")).json()
    caller.use("tadmin")

    page = (await client.get("/approvals")).json()

    assert all(a["subjectId"] != run["id"] for a in page["items"])
    approval_id = "6f1c2b0e-1d2a-4c3b-9e8f-0a1b2c3d4e5f"
    assert (
        await client.post(f"/approvals/{approval_id}/decision", json={"decision": "approve"})
    ).status_code == 404


async def test_other_queue_runs_are_requested_by_that_team(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("bfrei")
    response = await client.post(
        f"/tickets/{OTHER_QUEUE}/action-runs", json=_body("fake.collect_logs", "ui-other-0001")
    )
    assert response.status_code == 202


async def test_a_run_and_a_decision_are_committed_before_the_answer(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NB-026: the request's session commits after the response is sent, so a requester
    who reads the approvals list right after the 202 could miss the run (02-negative on a
    loaded stack). Both writes commit inside the route, before the answer."""
    commits: list[str] = []
    original = session.commit

    async def counted() -> None:
        commits.append("commit")
        await original()

    monkeypatch.setattr(session, "commit", counted)
    caller.use("rkeller")
    created = await _run(client, "fake.disable_account", "ui-commit-0001")
    assert created.status_code == 202
    assert commits == ["commit"]
    [approval] = await _pending(client, created.json()["id"])
    caller.use("skaufmann")
    decided = await client.post(f"/approvals/{approval.id}/decision", json={"decision": "approve"})
    assert decided.status_code == 200, decided.text
    assert commits == ["commit", "commit"]
