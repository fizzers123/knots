"""The promotion gate through the API (CN-020 acceptance criteria): four-eyes, owner
approval of action changes, the justification, the hashes, the scenarios, the purity
proof, the shadow and the cross-domain dependencies."""

from datetime import timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.connector_content import ConnectorScenarioCheck
from vibesoar_contracts.enums import RiskClass
from vibesoar_db import models as db

from .conftest import JUSTIFICATION, NOW, Caller, Repo
from .helpers import (
    BLOCK_AFTER,
    BLOCK_BEFORE,
    ISOLATE,
    MDE,
    MDO,
    PURGE_AFTER,
    PURGE_BEFORE,
    READ_AFTER,
    READ_BEFORE,
    XDR,
    approve_owner,
    complete_shadow,
    deploy,
    pass_scenarios,
    pass_tests,
    promote,
    promote_body,
    row,
    sync,
    to_prod,
    to_test,
    version,
)

GATE_CHECKS = 12
"""The checks of ADR 0018 section 8, and the lint (AN-071)."""


def _check(response: httpx.Response, name: str) -> dict[str, object]:
    gate = response.json()["details"]["gate"]
    found: dict[str, object] = next(c for c in gate["checks"] if c["name"] == name)
    return found


async def test_a_read_only_change_is_promoted_by_a_second_admin_without_the_owner(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    number = await to_prod(client, session, caller, repo, XDR)
    assert number == 2
    assert (await row(session, XDR, 2)).status.value == "in_prod"
    assert (await row(session, XDR, 1)).status.value == "retired"
    [activation] = list(
        await session.scalars(
            select(db.ConnectorActivation).where(
                db.ConnectorActivation.connector_id == XDR,
                db.ConnectorActivation.kind == "promote",
            )
        )
    )
    assert activation.activated_by == "admin2"
    found = (await client.get("/connectors/definitions")).json()
    [xdr] = [d for d in found if d["connectorId"] == XDR]
    assert xdr["prod"]["version"] == 2
    assert xdr["test"] is None


async def test_the_author_a_contributor_and_the_deployer_cannot_promote(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    repo.commit("xdr: first step", email="admin3@privatbank.example")
    repo.edit(XDR, "limits: { pageSize: 500", "limits: { pageSize: 400")
    number = await to_test(client, session, caller, repo, XDR, author="admin1", deployer="admin2")
    current = await version(client, XDR, number)
    assert current["contributorIds"] == ["admin1", "admin3"]
    shadow = await complete_shadow(session, XDR, number, caller.now)
    for who, reason in (
        ("admin1", "own_commit"),
        ("admin3", "own_contribution"),
        ("admin2", "own_deployment"),
    ):
        caller.use(who)
        response = await promote(client, XDR, number, shadow)
        assert response.status_code == 403, (who, response.text)
        assert response.json()["details"]["reason"] == reason
    for who in ("pfrei", "sbrunner", "aweber"):
        caller.use(who)
        response = await client.post(
            f"/connectors/{XDR}/versions/{number}/promote-prod",
            json=promote_body(current, shadow),
        )
        assert response.status_code == 403, who
        assert response.json()["details"]["reason"] == "no_rule"


async def test_an_action_change_needs_the_owner_team(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """Only an approver of the owner team approves, and only for the hashes of this
    version."""
    repo.edit(MDE, BLOCK_BEFORE, BLOCK_AFTER)
    number = await to_test(client, session, caller, repo, MDE)
    current = await version(client, MDE, number)
    assert current["actionsChanged"] is True
    assert current["ownerApprovalRequired"] is True
    shadow = await complete_shadow(session, MDE, number, caller.now)
    caller.use("admin2")
    refused = await promote(client, MDE, number, shadow)
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "owner_approval_missing"

    caller.use("approver2")
    assert (await approve_owner(client, MDE, number, current)).status_code == 403
    caller.use("admin2")
    assert (await approve_owner(client, MDE, number, current)).status_code == 403
    caller.use("sbrunner")
    stale = await client.post(
        f"/connectors/{MDE}/versions/{number}/approve-owner",
        json={
            "contentSha256": current["contentSha256"],
            "compiledSha256": "0" * 64,
            "note": "approve",
        },
    )
    assert stale.status_code == 409
    assert stale.json()["details"]["reason"] == "hash_mismatch"
    approved = await approve_owner(client, MDE, number)
    assert approved.status_code == 200, approved.text
    assert approved.json()["subjectType"] == "connector_version"
    again = await approve_owner(client, MDE, number)
    assert again.status_code == 409

    caller.use("admin2")
    promoted = await promote(client, MDE, number, shadow)
    assert promoted.status_code == 200, promoted.text


async def test_a_read_only_change_needs_no_owner_approval(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    number = await to_test(client, session, caller, repo, XDR)
    current = await version(client, XDR, number)
    caller.use("sbrunner")
    response = await approve_owner(client, XDR, number, current)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "owner_approval_not_required"
    caller.use("admin2")
    gate = (await client.get(f"/connectors/{XDR}/versions/{number}/promotion-gate")).json()
    [owner] = [c for c in gate["checks"] if c["name"] == "owner_approval"]
    assert owner["passed"]
    assert owner["waived"]


async def test_the_owner_reads_exactly_the_version_under_approval(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """An approver outside the owner team reads nothing."""
    repo.edit(MDE, BLOCK_BEFORE, BLOCK_AFTER)
    number = await to_test(client, session, caller, repo, MDE)
    caller.use("sbrunner")
    base = f"/connectors/{MDE}/versions/{number}"
    for path in ("", "/diff", "/test-runs", "/scenario-runs", "/shadow-runs"):
        response = await client.get(base + path)
        assert response.status_code == 200, (path, response.text)
    diff = (await client.get(base + "/diff")).json()
    assert diff["actionsChanged"] is True
    assert any(line["actionId"] == "endpoint.block_ioc" for line in diff["lines"])
    for path in (
        f"/connectors/{MDE}/versions/1",
        f"/connectors/{XDR}/versions/1",
        f"/connectors/{MDE}/versions/{number}/evidence",
    ):
        assert (await client.get(path)).status_code in {403, 404}, path
    for path in (
        "/connectors/definitions",
        f"/connectors/{MDE}/versions",
        base + "/promotion-gate",
    ):
        assert (await client.get(path)).status_code == 403, path
    caller.use("approver2")
    assert (await client.get(base)).status_code == 403


async def test_deploy_and_promotion_need_a_justification(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    repo.commit("xdr: read change")
    [registered] = await sync(client)
    number = registered["version"]
    assert isinstance(number, int)
    for refused in (None, "Too short.", "Two lines of reasons:\nthe second one.", "x" * 2001):
        response = await deploy(client, XDR, number, refused)
        assert response.status_code == 422, refused
    await pass_tests(session, XDR, number, caller.now)
    assert (await deploy(client, XDR, number)).status_code == 200
    await pass_scenarios(session, XDR, number, caller.now)
    shadow = await complete_shadow(session, XDR, number, caller.now)
    caller.use("admin2")
    response = await promote(client, XDR, number, shadow, justification="Too short.")
    assert response.status_code == 422
    change_work_item_before_bd001 = {"changeTicketId": "SVC-REQ-60001"}
    response = await promote(client, XDR, number, shadow, **change_work_item_before_bd001)
    assert response.status_code == 422, "the change work item is gone from the body"
    gate = await client.get(f"/connectors/{XDR}/versions/{number}/promotion-gate")
    [check] = [c for c in gate.json()["checks"] if c["name"] == "justification"]
    assert (check["passed"], check["justification"]) == (True, JUSTIFICATION)
    assert (await promote(client, XDR, number, shadow)).status_code == 200


async def test_a_hash_mismatch_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    number = await to_test(client, session, caller, repo, XDR)
    shadow = await complete_shadow(session, XDR, number, caller.now)
    caller.use("admin2")
    response = await promote(client, XDR, number, shadow, compiledSha256="1" * 64)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "hash_mismatch"


async def test_a_failed_scenario_and_a_missing_purity_proof_are_refused(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """The scenarios still run: there is no purity proof yet for the POST reads and the
    native dry runs."""
    repo.edit(MDE, BLOCK_BEFORE, BLOCK_AFTER)
    repo.commit("mde: block at critical")
    [registered] = await sync(client)
    number = registered["version"]
    assert isinstance(number, int)
    await pass_tests(session, MDE, number, caller.now)
    assert (await deploy(client, MDE, number)).status_code == 200
    caller.use("sbrunner")
    assert (await approve_owner(client, MDE, number)).status_code == 200
    shadow = await complete_shadow(session, MDE, number, caller.now)

    caller.use("admin2")
    missing = await promote(client, MDE, number, shadow)
    assert missing.status_code == 409
    assert missing.json()["details"]["reason"] == "purity_missing"
    [purity] = [
        c for c in missing.json()["details"]["gate"]["checks"] if c["name"] == "read_purity"
    ]
    assert set(purity["requestNames"]) >= {"action", "query"}

    await pass_scenarios(
        session, MDE, number, caller.now, failing=ConnectorScenarioCheck.TARGET_CONFINEMENT
    )
    failed = await promote(client, MDE, number, shadow)
    assert failed.status_code == 409
    assert failed.json()["details"]["reason"] == "scenarios_failed"
    assert _check(failed, "scenarios")["scenarioIdsFailed"] == ["target_confinement"]


async def test_a_read_shadow_below_k7_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    number = await to_test(client, session, caller, repo, XDR)
    shadow = await complete_shadow(session, XDR, number, caller.now, polls=2)
    caller.use("admin2")
    response = await promote(client, XDR, number, shadow)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "shadow_insufficient"
    check = _check(response, "shadow")
    assert (check["shadowPolls"], check["shadowPollsRequired"]) == (2, 3)


async def test_a_failed_replay_run_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    repo.commit("xdr: read change")
    [registered] = await sync(client)
    number = registered["version"]
    assert isinstance(number, int)
    await pass_tests(session, XDR, number, caller.now, passed=False)
    assert (await deploy(client, XDR, number)).status_code == 200
    await pass_scenarios(session, XDR, number, caller.now)
    shadow = await complete_shadow(session, XDR, number, caller.now)
    caller.use("admin2")
    response = await promote(client, XDR, number, shadow)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "replay_failed"
    assert _check(response, "replay")["failedTestIds"] == ["replay:alerts_v2"]


async def test_removing_an_action_a_prod_playbook_uses_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """``credential-stealer-response`` isolates the device (CG20, K14)."""
    repo.edit(MDE, ISOLATE, "")
    number = await to_test(client, session, caller, repo, MDE)
    caller.use("sbrunner")
    assert (await approve_owner(client, MDE, number)).status_code == 200
    shadow = await complete_shadow(session, MDE, number, caller.now)
    caller.use("admin2")
    response = await promote(client, MDE, number, shadow)
    assert response.status_code == 409, response.text
    assert response.json()["details"]["reason"] == "action_in_use"
    [check] = [
        c for c in response.json()["details"]["gate"]["checks"] if c["name"] == "dependencies"
    ]
    deps = check["dependencies"]
    assert {"kind": "action_in_use", "actionId": "endpoint.isolate"}.items() <= next(
        d for d in deps if d["playbookId"] == "credential-stealer-response"
    ).items()


async def test_raising_a_risk_above_an_enabled_rule_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """An enabled rule runs ``phishing-purge`` approved up to ``high``; ``mail.purge`` at
    ``critical`` needs the rule approved again first."""
    session.add(
        db.AutomationRule(
            id="phishing-purge-reported",
            name="Purge reported phishing",
            trigger={"kind": "signal"},
            conditions=[],
            playbook_id="phishing-purge",
            enabled=True,
            requires_approval=True,
            max_risk_class=RiskClass.HIGH,
            enable_requested_by="pfrei",
            enable_requested_at=NOW - timedelta(days=3),
            enabled_by="pkeller",
            enabled_at=NOW - timedelta(days=2),
            input_bindings={},
        )
    )
    await session.flush()
    repo.edit(MDO, PURGE_BEFORE, PURGE_AFTER)
    number = await to_test(client, session, caller, repo, MDO)
    caller.use("sbrunner")
    assert (await approve_owner(client, MDO, number)).status_code == 200
    shadow = await complete_shadow(session, MDO, number, caller.now)
    caller.use("admin2")
    response = await promote(client, MDO, number, shadow)
    assert response.status_code == 409, response.text
    assert response.json()["details"]["reason"] == "automation_risk_raised"
    [check] = [
        c for c in response.json()["details"]["gate"]["checks"] if c["name"] == "dependencies"
    ]
    [dependency] = check["dependencies"]
    assert dependency["automationRuleId"] == "phishing-purge-reported"
    assert dependency["actionId"] == "mail.purge"


async def test_the_gate_preview_lists_every_check(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    number = await to_test(client, session, caller, repo, XDR)
    await complete_shadow(session, XDR, number, caller.now)
    for who, allowed in (("admin2", True), ("admin1", False), ("pfrei", False), ("aweber", False)):
        caller.use(who)
        response = await client.get(f"/connectors/{XDR}/versions/{number}/promotion-gate")
        assert response.status_code == 200, (who, response.text)
        gate = response.json()
        assert len(gate["checks"]) == GATE_CHECKS
        assert gate["allowed"] is allowed, (who, gate)
