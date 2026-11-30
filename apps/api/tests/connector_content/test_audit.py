"""Every mutating route writes exactly one audit record and no activity entry (no work
item, BD-001); from deploy-test on the record carries the justification. The evidence read
is audited; the action page and the as-of answer for internal audit."""

import uuid
from datetime import timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import OutboxEvent

from .conftest import (
    JUSTIFICATION,
    NOW,
    PROMOTION,
    Caller,
    Repo,
    outbox_count,
    outbox_since,
    records_and_notes,
)
from .helpers import (
    BLOCK_AFTER,
    BLOCK_BEFORE,
    MDE,
    approve_owner,
    complete_shadow,
    deploy,
    pass_scenarios,
    pass_tests,
    promote,
    sync,
    version,
)


async def _one(
    session: AsyncSession, before: int, event_type: str, *, justification: str | None
) -> dict[str, object]:
    """One event, one audit record, no activity entry; the justification it carries."""
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == [event_type]
    [(kind, entries, records)] = await records_and_notes(session, events)
    assert (kind, entries, records) == (event_type, 0, 1)
    payload: dict[str, object] = events[0].payload
    assert "ticketId" not in payload
    assert payload.get("justification") == justification
    return payload


async def _record_the_promotions_canary_round(session: AsyncSession, number: int) -> str:
    """The canary round of the promotion, as the worker's watcher records it (CN-024): the
    evidence names its flow canary runs (CN-040). Returns the canary run's id."""
    canary_run = str(uuid.uuid4())
    session.add(
        OutboxEvent(
            event_type="connector.canaries_run",
            aggregate_type="connector_version",
            aggregate_id=f"{MDE}:{number}",
            actor_id=None,
            payload={"connectorId": MDE, "version": number, "flowRunIds": [canary_run]},
        )
    )
    await session.flush()
    await records_and_notes(session, [])
    return canary_run


async def test_one_audit_record_per_step_and_the_justification_from_deploy_on(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """CN-024: the shipped definition carries author scenarios, one run each. The stop
    names PROD's justification; nothing is noted anywhere. The evidence bundle is for
    auditors and platform admins; the read itself is audited."""
    repo.edit(MDE, BLOCK_BEFORE, BLOCK_AFTER)
    repo.commit("mde: block at critical")
    before = await outbox_count(session)
    [registered] = await sync(client)
    number = registered["version"]
    assert isinstance(number, int)
    await _one(session, before, "connector.versions_synced", justification=None)
    current = await version(client, MDE, number)

    before = await outbox_count(session)
    while_the_syncs_run_still_runs = await client.post(
        f"/connectors/{MDE}/versions/{number}/test-runs",
        json={"compiledSha256": current["compiledSha256"]},
    )
    assert while_the_syncs_run_still_runs.status_code == 409
    assert await outbox_count(session) == before
    await pass_tests(session, MDE, number, caller.now)
    response = await client.post(
        f"/connectors/{MDE}/versions/{number}/test-runs",
        json={"compiledSha256": current["compiledSha256"]},
    )
    assert response.status_code == 202, response.text
    await _one(session, before, "connector.tests_run", justification=None)
    await pass_tests(session, MDE, number, caller.now)

    before = await outbox_count(session)
    assert (await deploy(client, MDE, number)).status_code == 200
    payload = await _one(session, before, "connector.deployed_to_test", justification=JUSTIFICATION)
    assert (payload["againstVersion"], payload["readsChanged"]) == (1, False)
    assert payload["ownerApprovalRequired"] is True

    await pass_scenarios(session, MDE, number, caller.now)
    before = await outbox_count(session)
    response = await client.post(
        f"/connectors/{MDE}/versions/{number}/scenario-runs",
        json={"commitSha": current["commitSha"]},
    )
    assert response.status_code == 202, response.text
    checks = {r["check"] for r in response.json()}
    assert checks == {
        "read_purity",
        "error_mapping",
        "target_confinement",
        "idempotency",
        "author_scenario",
    }
    await _one(session, before, "connector.scenarios_run", justification=JUSTIFICATION)
    await pass_scenarios(session, MDE, number, caller.now)

    caller.use("sbrunner")
    before = await outbox_count(session)
    assert (await approve_owner(client, MDE, number)).status_code == 200
    await _one(session, before, "connector.owner_approved", justification=JUSTIFICATION)

    shadow = await complete_shadow(session, MDE, number, caller.now)
    caller.use("admin2")
    before = await outbox_count(session)
    assert (await promote(client, MDE, number, shadow)).status_code == 200
    payload = await _one(session, before, "connector.promoted_to_prod", justification=PROMOTION)
    gate = payload["gate"]
    assert isinstance(gate, dict)
    assert gate["allowed"] is True
    [check] = [c for c in gate["checks"] if c["name"] == "justification"]
    assert check["justification"] == JUSTIFICATION

    caller.use("pfrei")
    before = await outbox_count(session)
    stopped = await client.post(f"/connectors/{MDE}/emergency-stop", json={"reason": "check"})
    assert stopped.status_code == 200
    await _one(session, before, "connector.emergency_stopped", justification=JUSTIFICATION)
    caller.use("admin1")
    before = await outbox_count(session)
    body = {"stopActivationId": stopped.json()["stopped"]["activationId"], "reason": "ok"}
    assert (await client.post(f"/connectors/{MDE}/resume", json=body)).status_code == 200
    await _one(session, before, "connector.resumed", justification=JUSTIFICATION)

    caller.use("admin2")
    before = await outbox_count(session)
    response = await client.post(
        f"/connectors/{MDE}/versions/{number}/mark-degraded", json={"reason": "canary failed"}
    )
    assert response.status_code == 200
    await _one(session, before, "connector.degraded", justification=JUSTIFICATION)

    before = await outbox_count(session)
    response = await client.post(
        f"/connectors/{MDE}/rollback",
        json={"fromVersion": number, "toVersion": 1, "reason": "isolations fail"},
    )
    assert response.status_code == 200, response.text
    await _one(session, before, "connector.rolled_back", justification=JUSTIFICATION)

    canary_run = await _record_the_promotions_canary_round(session, number)

    caller.use("aweber")
    before = await outbox_count(session)
    evidence = await client.get(f"/connectors/{MDE}/versions/{number}/evidence")
    assert evidence.status_code == 200, evidence.text
    bundle = evidence.json()
    assert bundle["justification"] == JUSTIFICATION
    assert sorted(a["kind"] for a in bundle["activations"]) == ["promote", "resume", "stop"]
    assert [a["approverId"] for a in bundle["approvals"]] == ["sbrunner"]
    assert bundle["diff"]["againstVersion"] == 1
    assert bundle["diff"]["ownerApprovalRequired"] is True
    assert bundle["canaryRunIds"] == [canary_run]
    await _one(session, before, "connector.evidence_read", justification=None)
    for who in ("pfrei", "sbrunner", "lmeier"):
        caller.use(who)
        assert (
            await client.get(f"/connectors/{MDE}/versions/{number}/evidence")
        ).status_code == 403


async def test_refusals_write_nothing(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    caller.use("lmeier")
    before = await outbox_count(session)
    assert (await client.post("/connectors/definitions/sync")).status_code == 403
    caller.use("admin1")
    response = await client.post(
        f"/connectors/{MDE}/versions/1/mark-degraded", json={"reason": "x"}
    )
    assert response.status_code == 200
    response = await client.post(
        f"/connectors/{MDE}/versions/1/mark-degraded", json={"reason": "x"}
    )
    assert response.status_code == 409
    assert len(await outbox_since(session, before)) == 1


async def test_the_action_page_and_the_version_in_force(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """A tier 0 action stays code (K3, CG19): no implementation and no version."""
    response = await client.get(f"/connectors/{MDE}/actions/endpoint.isolate")
    assert response.status_code == 200, response.text
    detail = response.json()
    assert detail["version"] == 1
    assert detail["implementation"] == "declarative"
    assert detail["requestNames"] == ["action"]
    assert detail["kind"]["riskFloor"] == detail["effectiveRiskClass"]
    assert "credential-stealer-response" in detail["playbookIds"]
    assert detail["dryRunMode"] == "native"
    assert (await client.get(f"/connectors/{MDE}/actions/mail.purge")).status_code == 404
    tier0 = await client.get("/connectors/cyberark/actions/pam.checkout_account")
    assert tier0.status_code == 200, tier0.text
    assert (tier0.json()["implementation"], tier0.json()["version"]) == (None, None)
    assert tier0.json()["kind"]["tier0"] is True
    assert (await client.get("/connectors/cyberark/actions/pim.activate_role")).status_code == 404
    caller.use("lmeier")
    assert (await client.get(f"/connectors/{MDE}/actions/endpoint.isolate")).status_code == 403

    caller.use("aweber")
    before = await client.get(
        f"/connectors/{MDE}/as-of", params={"at": (NOW - timedelta(days=60)).isoformat()}
    )
    assert before.json() == {
        "connectorId": MDE,
        "at": before.json()["at"],
        "version": None,
        "compiledSha256": None,
        "activation": None,
        "stopped": False,
    }
    now = await client.get(f"/connectors/{MDE}/as-of", params={"at": NOW.isoformat()})
    assert now.json()["version"] == 1
    assert now.json()["activation"]["kind"] == "baseline"
    caller.use("pfrei")
    assert (
        await client.get(f"/connectors/{MDE}/as-of", params={"at": NOW.isoformat()})
    ).status_code == 403
