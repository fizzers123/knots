"""Change requests: propose from SEC-INC-48213, four-eyes, push and verify (VS-023).

The acceptance: FW-CHG-48231 is linked to the incident and to FW-REQ-31402; the requester
of a change cannot approve it (NFR-05); push and verify; one activity entry and one audit
record per mutation.
"""

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all, verify_database
from vibesoar_connectors_mock import FailureMode
from vibesoar_connectors_mock.fortigate import FortiGateMock
from vibesoar_contracts.base import JsonValue
from vibesoar_db.models import ActionRun, ActivityEntry, AuditRecord, Provenance, Ticket

from .conftest import (
    FINANCE_CLIENTS,
    FW_REQ,
    INCIDENT,
    RULE_88,
    Caller,
    imported,
    narrow_88,
    outbox_count,
    outbox_since,
    policies,
    set_next_ticket_number,
)
from .deciding import CHANGE_RISK, change_assessment, decide_with_flow

CHANGE = "FW-CHG-48231"


async def _propose(client: httpx.AsyncClient, caller: Caller, session: AsyncSession) -> str:
    await imported(client, caller)
    await set_next_ticket_number(session, 48231)
    caller.use("rkeller")
    response = await client.post("/firewall/changes", json=narrow_88())
    assert response.status_code == 201, response.text
    return str(response.json()["ticketId"])


async def _submit(client: httpx.AsyncClient, caller: Caller, ticket_id: str) -> None:
    caller.use("msteiner")
    response = await client.post(
        f"/tickets/{ticket_id}/transitions", json={"toState": "waiting_for_approval"}
    )
    assert response.status_code == 200, response.text


async def _approve(client: httpx.AsyncClient, caller: Caller, ticket_id: str) -> None:
    for approver in ("rhuber", "pfrei"):
        caller.use(approver)
        response = await client.post(
            f"/tickets/{ticket_id}/decision", json={"decision": "approve", "noteMd": "Scope ok."}
        )
        assert response.status_code == 200, response.text
    assert response.json()["state"] == "approved"


def _revert_rule_88_on_the_firewall(fortigate: FortiGateMock) -> None:
    """Someone reverts the rule on the firewall before verification."""
    fortigate.policies[RULE_88] = {
        **fortigate.policies[RULE_88],
        "srcaddr": [{"name": "Office-Clients-Net"}],
    }


async def test_narrowing_rule_88_creates_fw_chg_48231_linked_to_incident_and_request(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await imported(client, caller)
    await set_next_ticket_number(session, 48231)
    caller.use("rkeller")
    before = await outbox_count(session)

    response = await client.post("/firewall/changes", json=narrow_88())

    assert response.status_code == 201, response.text
    change = response.json()
    assert change["ticketId"] == CHANGE
    assert change["state"] == "open"
    assert change["sourceTicketId"] == INCIDENT
    assert change["requestTicketId"] == FW_REQ
    assert change["linkedTicketIds"] == [INCIDENT, FW_REQ]
    assert change["ruleId"] == RULE_88
    assert change["requestedBy"] == "rkeller"
    assert change["businessOwnerId"] == "rhuber"
    assert [a["name"] for a in change["current"]["sourceAddresses"]] == ["Office-Clients-Net"]
    assert change["proposed"]["sourceAddresses"] == [FINANCE_CLIENTS]

    ticket = await client.get(f"/tickets/{CHANGE}")
    body = ticket.json()
    assert body["type"] == "firewall_change"
    assert body["parentId"] == INCIDENT, "a child of the incident"
    assert body["requesterId"] == body["createdBy"] == "rkeller"
    assert body["assignmentGroupId"] == "network-security"
    assert body["classification"] == "confidential", "never below the incident"
    assert FW_REQ in body["descriptionMd"]
    assert INCIDENT in body["descriptionMd"]
    children = await client.get(f"/tickets/{INCIDENT}/children")
    assert [c["id"] for c in children.json()] == [CHANGE]

    rule = await client.get(f"/firewall/rules/{RULE_88}")
    assert rule.json()["openTicketIds"] == [CHANGE], "the rule shows the open change"
    assert rule.json()["provenance"]["requestTicketId"] == FW_REQ
    change_data_owner = await session.scalar(
        select(Provenance.business_owner_id).where(Provenance.request_ticket_id == CHANGE)
    )
    assert change_data_owner == "rhuber", "the change's data owner is the rule's owner"
    exactly_the_tickets_creation = ["ticket.created"]
    assert [e.event_type for e in await outbox_since(session, before)] == (
        exactly_the_tickets_creation
    )


async def test_risk_check_reports_usage_over_90_days(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Two flows in the window (the third is 200 days old); the laptop's would be denied."""
    ticket_id = await _propose(client, caller, session)
    await decide_with_flow(session, CHANGE_RISK, caller.now)
    risk = (await client.get(f"/firewall/changes/{ticket_id}")).json()["risk"]
    usage = risk["usage"]
    assert (usage["windowDays"], usage["hits"], usage["complete"]) == (90, 2, True)
    assert usage["affectedFlows"] == 1
    assert usage["affectedSources"] == ["192.0.2.45"]
    assert [f["kind"] for f in risk["findings"]] == ["blocks_traffic"]
    assert risk["findings"][0]["message"] == (
        "1 flow(s) from 1 source(s) in the last 90 days would be denied."
    )
    assert risk["riskClass"] == "medium"


async def test_traffic_log_outage_fails_closed(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    fortigate: FortiGateMock,
) -> None:
    await imported(client, caller)
    fortigate.inject_failure(FailureMode.SERVER_ERROR, operations=frozenset({"query"}))
    caller.use("rkeller")
    response = await client.post("/firewall/changes", json=narrow_88())
    assert response.status_code == 201, "an outage never blocks the proposal (NFR-12)"
    risk = response.json()["risk"]
    assert risk["usage"]["complete"] is False
    assert risk["usage"]["hits"] is None
    assert risk["riskClass"] == "high", "pending counts as high"
    await decide_with_flow(session, CHANGE_RISK, caller.now)
    ticket_id = response.json()["ticketId"]
    risk = (await client.get(f"/firewall/changes/{ticket_id}")).json()["risk"]
    assert [f["kind"] for f in risk["findings"]] == ["usage_unknown"]
    assert risk["riskClass"] == "high"
    assessment = await change_assessment(session, ticket_id)
    assert assessment.status.value == "decided"
    assert assessment.assessment is not None
    assert assessment.assessment.verdict.value == "unknown"


@pytest.mark.parametrize(
    ("overrides", "field", "reason"),
    [
        (
            {"sourceAddresses": [{"name": "Any", "network": "0.0.0.0/0"}]},
            "sourceAddresses",
            "not_narrowing",
        ),
        (
            {"sourceAddresses": [{"name": "Office-Clients-Net", "network": "192.0.2.0/24"}]},
            "kind",
            "no_change",
        ),
        ({"sourceAddresses": [], "services": ["HTTPS"]}, "services", "not_narrowing"),
        pytest.param(
            {"sourceAddresses": [{"name": "Office-Clients-Net", "network": "192.0.2.128/28"}]},
            "sourceAddresses",
            "address_object_renamed",
            id="ft-090-push-would-keep-the-old-network-under-the-known-name",
        ),
    ],
)
async def test_a_proposal_must_narrow(
    client: httpx.AsyncClient,
    caller: Caller,
    overrides: dict[str, JsonValue],
    field: str,
    reason: str,
) -> None:
    await imported(client, caller)
    caller.use("rkeller")
    response = await client.post("/firewall/changes", json=narrow_88(**overrides))
    assert response.status_code == 422
    assert response.json()["details"] == {"field": field, "reason": reason}


async def test_requester_cannot_approve_own_change(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """rkeller also holds the approver role and sits in Network Security: still no. Not
    even after the owner's approval, for the second step, and the requester cannot reject
    it either."""
    ticket_id = await _propose(client, caller, session)
    await _submit(client, caller, ticket_id)
    caller.use("rkeller-approver")
    before = await outbox_count(session)
    response = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "self_approval"
    caller.use("rhuber")
    assert (
        await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    ).status_code == 200
    caller.use("rkeller-approver")
    second_step = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert second_step.status_code == 403
    assert second_step.json()["details"]["reason"] == "self_approval"
    reject = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "reject"})
    assert reject.status_code == 403
    assert [e.event_type for e in await outbox_since(session, before)] == ["ticket.decided"]
    caller.use("rkeller")
    assert (await client.get(f"/tickets/{ticket_id}")).json()["state"] == "waiting_for_approval"


async def test_requester_cannot_push_around_the_approval(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _propose(client, caller, session)
    await _submit(client, caller, ticket_id)
    caller.use("rkeller-approver")
    response = await client.post(f"/firewall/changes/{ticket_id}/push", json={"confirm": True})
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "not_approved"


async def test_only_the_rule_owner_fills_the_first_step(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _propose(client, caller, session)
    await _submit(client, caller, ticket_id)
    group_approver_not_data_owner = "pfrei"
    caller.use(group_approver_not_data_owner)
    response = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "not_eligible_approver"


async def test_full_flow_push_and_verify_against_the_firewall(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    fortigate: FortiGateMock,
) -> None:
    """After the verification, the graph shows the narrowed rule; path analysis follows it."""
    ticket_id = await _propose(client, caller, session)
    await _submit(client, caller, ticket_id)
    await _approve(client, caller, ticket_id)

    caller.use("msteiner")
    unchanged = policies(fortigate)
    before = await outbox_count(session)
    preview = await client.post(f"/firewall/changes/{ticket_id}/push", json={"dryRun": True})
    assert preview.status_code == 200, preview.text
    assert preview.json()["dryRun"] is True
    assert [s["actionId"] for s in preview.json()["steps"]] == [
        "firewall.push_object",
        "firewall.update_policy",
    ]
    assert policies(fortigate) == unchanged, "a dry run changes nothing (NFR-16)"
    assert await outbox_count(session) == before

    pushed = await client.post(f"/firewall/changes/{ticket_id}/push", json={"confirm": True})
    assert pushed.status_code == 200, pushed.text
    change = pushed.json()["change"]
    assert change["state"] == "implemented"
    assert change["push"]["status"] == "succeeded"
    assert change["push"]["pushedBy"] == "msteiner"
    srcaddr = fortigate.policies[RULE_88]["srcaddr"]
    assert srcaddr == [{"name": "Finance-Clients-Net"}]
    assert fortigate.addresses["Finance-Clients-Net"]["subnet"] == "192.0.2.128/28"
    [run] = await session.scalars(select(ActionRun).where(ActionRun.ticket_id == ticket_id))
    assert (run.requested_by, run.approved_by, run.status.value) == (
        "msteiner",
        "pfrei",
        "succeeded",
    )
    assert run.targets == [RULE_88]
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == ["firewall.change_pushed"]
    assert events[0].payload["toState"] == "implemented"

    before = await outbox_count(session)
    verified = await client.post(f"/firewall/changes/{ticket_id}/verify")
    assert verified.status_code == 200, verified.text
    body = verified.json()
    assert body["state"] == "closed"
    assert body["verification"]["status"] == "passed"
    names = [c["name"] for c in body["verification"]["checks"]]
    assert names == ["rule_matches_proposal", "previous_source_denied", "intended_source_allowed"]
    assert [e.event_type for e in await outbox_since(session, before)] == [
        "firewall.change_verified"
    ]
    rule = (await client.get(f"/firewall/rules/{RULE_88}")).json()
    assert [a["name"] for a in rule["rule"]["sourceAddresses"]] == ["Finance-Clients-Net"]
    assert rule["openTicketIds"] == []
    laptop = await client.get(
        "/firewall/paths",
        params={
            "sourceZoneId": "zone:office-clients",
            "destinationZoneId": "zone:srv-finance",
            "port": 445,
            "sourceIp": "192.0.2.45",
        },
    )
    assert laptop.json()["reachable"] is False
    assert laptop.json()["ruleId"] is None


async def test_push_is_idempotent_on_retry(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    fortigate: FortiGateMock,
) -> None:
    ticket_id = await _propose(client, caller, session)
    await _submit(client, caller, ticket_id)
    await _approve(client, caller, ticket_id)
    caller.use("msteiner")
    fortigate.inject_failure(FailureMode.SERVER_ERROR, operations=frozenset({"execute"}), times=1)
    before = await outbox_count(session)
    failed = await client.post(f"/firewall/changes/{ticket_id}/push", json={"confirm": True})
    assert failed.status_code == 200
    change = failed.json()["change"]
    assert change["state"] == "approved"
    assert change["push"]["status"] == "failed"
    assert [e.event_type for e in await outbox_since(session, before)] == [
        "firewall.change_push_failed"
    ]
    retried = await client.post(f"/firewall/changes/{ticket_id}/push", json={"confirm": True})
    assert retried.json()["change"]["state"] == "implemented"
    assert fortigate.policy_updates == 1
    runs = list(await session.scalars(select(ActionRun).where(ActionRun.ticket_id == ticket_id)))
    assert sorted(r.status.value for r in runs) == ["failed", "succeeded"]


async def test_verification_failure_keeps_the_change_open(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    fortigate: FortiGateMock,
) -> None:
    ticket_id = await _propose(client, caller, session)
    await _submit(client, caller, ticket_id)
    await _approve(client, caller, ticket_id)
    caller.use("msteiner")
    await client.post(f"/firewall/changes/{ticket_id}/push", json={"confirm": True})
    _revert_rule_88_on_the_firewall(fortigate)
    before = await outbox_count(session)
    response = await client.post(f"/firewall/changes/{ticket_id}/verify")
    body = response.json()
    assert body["state"] == "implemented"
    assert body["verification"]["status"] == "failed"
    failed = [c["name"] for c in body["verification"]["checks"] if not c["passed"]]
    assert failed == ["rule_matches_proposal", "previous_source_denied"]
    [event] = await outbox_since(session, before)
    assert event.event_type == "firewall.change_verification_failed"


@pytest.mark.parametrize(
    ("who", "body", "status", "reason"),
    [
        pytest.param(
            "pfrei", {"confirm": True}, 403, "no_rule", id="an-approver-may-not-implement"
        ),
        pytest.param("lmeier", {"confirm": True}, 403, "risk_too_high", id="l1-up-to-medium-only"),
        pytest.param(
            "rkeller", {"confirm": True}, 403, "out_of_scope", id="not-in-the-owner-group"
        ),
        ("msteiner", {"confirm": False}, 422, "confirmation_required"),
    ],
)
async def test_push_needs_the_right_person_and_a_confirmation(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    who: str,
    body: dict[str, JsonValue],
    status: int,
    reason: str,
) -> None:
    ticket_id = await _propose(client, caller, session)
    await _submit(client, caller, ticket_id)
    await _approve(client, caller, ticket_id)
    caller.use(who)
    response = await client.post(f"/firewall/changes/{ticket_id}/push", json=body)
    assert response.status_code == status, response.text
    assert response.json()["details"]["reason"] == reason


async def test_an_approver_in_the_owner_group_may_not_push(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    from vibesoar_contracts.enums import Role

    from .conftest import PRINCIPALS, make_principal

    PRINCIPALS["pfrei-engineer"] = make_principal(
        "pfrei", Role.APPROVER, Role.ANALYST_L2, groups=("network-security",), stepped_up=True
    )
    try:
        ticket_id = await _propose(client, caller, session)
        await _submit(client, caller, ticket_id)
        await _approve(client, caller, ticket_id)
        caller.use("pfrei-engineer")
        response = await client.post(f"/firewall/changes/{ticket_id}/push", json={"confirm": True})
        assert response.status_code == 403
        assert response.json()["details"]["reason"] == "approver_cannot_implement"
    finally:
        del PRINCIPALS["pfrei-engineer"]


async def test_push_needs_a_recent_step_up(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _propose(client, caller, session)
    await _submit(client, caller, ticket_id)
    await _approve(client, caller, ticket_id)
    caller.use("msteiner-no-mfa")
    response = await client.post(f"/firewall/changes/{ticket_id}/push", json={"confirm": True})
    assert response.status_code == 401
    assert response.json()["code"] == "step_up_required"


async def test_verify_before_push_is_a_conflict(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _propose(client, caller, session)
    caller.use("msteiner")
    response = await client.post(f"/firewall/changes/{ticket_id}/verify")
    assert response.status_code == 409


async def test_hidden_or_other_tickets_answer_404(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _propose(client, caller, session)
    cannot_see_the_confidential_change = "internal-only"
    caller.use(cannot_see_the_confidential_change)
    assert (await client.get(f"/firewall/changes/{ticket_id}")).status_code == 404
    caller.use("rkeller")
    assert (await client.get(f"/firewall/changes/{INCIDENT}")).status_code == 404


async def test_proposing_needs_work_on_the_source_ticket(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await imported(client, caller)
    reads_nothing_of_the_incident = "msteiner"
    caller.use(reads_nothing_of_the_incident)
    response = await client.post("/firewall/changes", json=narrow_88())
    assert response.status_code == 404
    caller.use("rkeller")
    unknown = await client.post(
        "/firewall/changes", json=narrow_88(ruleId="firewall_rule:fw-zh-01-999")
    )
    assert unknown.status_code == 422


async def test_connector_down_on_push_answers_503_and_changes_nothing(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    fortigate: FortiGateMock,
) -> None:
    ticket_id = await _propose(client, caller, session)
    await _submit(client, caller, ticket_id)
    await _approve(client, caller, ticket_id)
    fortigate.inject_failure(FailureMode.UNREACHABLE)
    caller.use("msteiner")
    before = await outbox_count(session)
    response = await client.post(f"/firewall/changes/{ticket_id}/push", json={"confirm": True})
    assert response.status_code == 503
    assert response.json()["code"] == "connector_unavailable"
    assert await outbox_count(session) == before


async def test_each_mutation_yields_one_activity_entry_and_one_audit_record(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await imported(client, caller)
    start = await outbox_count(session)
    ticket_id = await _propose(client, caller, session)
    await decide_with_flow(session, CHANGE_RISK, caller.now)
    await _submit(client, caller, ticket_id)
    await _approve(client, caller, ticket_id)
    caller.use("msteiner")
    await client.post(f"/firewall/changes/{ticket_id}/push", json={"confirm": True})
    await client.post(f"/firewall/changes/{ticket_id}/verify")
    events = [e for e in await outbox_since(session, start) if e.aggregate_type == "ticket"]
    types = [e.event_type for e in events if e.aggregate_id == ticket_id]
    assert types == [
        "ticket.created",
        "firewall.change_assessed",
        "ticket.transitioned",
        "ticket.decided",
        "ticket.decided",
        "firewall.change_pushed",
        "firewall.change_verified",
    ]
    await process_pending(session, limit=1000)
    await session.run_sync(lambda s: append_all(s))
    for event in events:
        entries = list(
            await session.scalars(
                select(ActivityEntry.text_md).where(ActivityEntry.event_ref == str(event.event_id))
            )
        )
        records = list(
            await session.scalars(
                select(AuditRecord.action).where(
                    AuditRecord.details["eventId"].astext == str(event.event_id)
                )
            )
        )
        assert (event.event_type, len(entries), records) == (
            event.event_type,
            1,
            [event.event_type],
        )
    notes = list(
        await session.scalars(
            select(ActivityEntry.text_md)
            .where(ActivityEntry.ticket_id == ticket_id)
            .order_by(ActivityEntry.created_at)
        )
    )
    assert any("pushed the change of rule #88" in n and "Firewall policy" in n for n in notes)
    assert any(
        n.startswith("KNOTS assessed the change risk as medium (review, 1 finding(s)) with KNOTS")
        and "flow simple-firewall-risk v1" in n
        for n in notes
    )
    assert (await session.run_sync(lambda s: verify_database(s))).ok
    state = await session.scalar(select(Ticket.state).where(Ticket.id == ticket_id))
    assert state == "closed"


async def test_rules_above_the_callers_clearance_stay_hidden(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    from vibesoar_db.models import Entity

    await imported(client, caller)
    entity = await session.scalar(select(Entity).where(Entity.id == RULE_88))
    assert entity is not None
    entity.attributes = {**entity.attributes, "classification": "cid"}
    await session.flush()
    caller.use("rkeller")
    assert (await client.get(f"/firewall/rules/{RULE_88}")).status_code == 404
    response = await client.post("/firewall/changes", json=narrow_88())
    assert response.status_code == 422
    assert response.json()["details"]["field"] == "ruleId"
