"""CF-012: who sees and decides an action run follows the active ``PolicySet``.

``pfrei`` (approver, CISO office) does not work SEC-INC-48213. Under ``BASELINE`` the
decide rule lets them read the run and see its step in the approvals inbox; under a
policy without ``action_run.decide`` for approvers, the run answers 404, and the inbox
and the pending approvals are empty (``inbox._may`` and ``service.may_see``). The
requester's own view is unchanged.
"""

from dataclasses import replace

import httpx
import pytest

from vibesoar_api.actions_api import inbox
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import Role
from vibesoar_contracts.inbox import ApprovalInboxItem
from vibesoar_policy import BASELINE, Action, PolicySet, use_policy

from .conftest import PRINCIPALS, Caller
from .test_routes import DEVICES, _run


def _without(role: Role, action: Action) -> PolicySet:
    rules = {r: dict(row) for r, row in BASELINE.rules.items()}
    del rules[role][action]
    return replace(BASELINE, rules=rules)


def _without_run_decide() -> PolicySet:
    return _without(Role.APPROVER, Action.ACTION_RUN_DECIDE)


@pytest.mark.parametrize(
    "action", [Action.ACTION_RUN_DECIDE, Action.ACCESS_SESSION_DECIDE, Action.TICKET_DECIDE]
)
def test_the_inbox_gates_follow_the_active_rules(action: Action) -> None:
    """The inbox asks the active policy whether to look for each kind of step at all."""
    approver = PRINCIPALS["pfrei"]
    assert inbox._may(approver, action)
    with use_policy(_without(Role.APPROVER, action)):
        assert not inbox._may(approver, action)
    assert inbox._may(approver, action)


async def _inbox(client: httpx.AsyncClient) -> list[ApprovalInboxItem]:
    response = await client.get("/approvals/inbox")
    assert response.status_code == 200, response.text
    return Page[ApprovalInboxItem].model_validate(response.json()).items


async def _approvals(client: httpx.AsyncClient) -> list[str]:
    """The subject ids of the pending approvals the caller sees."""
    response = await client.get("/approvals")
    assert response.status_code == 200, response.text
    return [a.subject_id for a in Page[Approval].model_validate(response.json()).items]


async def test_a_decider_without_the_decide_rule_sees_no_run(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The requester still reads the run with the ticket, whatever the decide rule."""
    run = (await _run(client, "fake.wipe_device", "cf012-run-0001", DEVICES)).json()
    assert run["status"] == "waiting_for_approval"

    caller.use("pfrei")
    assert (await client.get(f"/action-runs/{run['id']}")).status_code == 200
    assert [item.subject_id for item in await _inbox(client)] == [run["id"]]
    assert set(await _approvals(client)) == {run["id"]}

    with use_policy(_without_run_decide()):
        assert (await client.get(f"/action-runs/{run['id']}")).status_code == 404
        assert await _inbox(client) == []
        assert await _approvals(client) == []

    assert (await client.get(f"/action-runs/{run['id']}")).status_code == 200
    assert [item.subject_id for item in await _inbox(client)] == [run["id"]]

    caller.use("avogel")
    with use_policy(_without_run_decide()):
        assert (await client.get(f"/action-runs/{run['id']}")).status_code == 200
