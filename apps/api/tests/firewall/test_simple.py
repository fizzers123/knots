"""KNOTS Simple Firewall Rule Management (SM-011): the change risk assessment and the
recertification selection as decisions of the shipped flows."""

import json
from datetime import datetime, timedelta

import httpx
import pytest
from knots.testing import Flow as Notebook
from knots.testing import Lookups, decision_item
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.firewall import assessment
from vibesoar_api.firewall.risk import Flow, assess, usage
from vibesoar_api.firewall.rulebase import Rule
from vibesoar_audit.writer import append_all
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.decisions import (
    MAX_CONTEXT_BYTES,
    DecisionStatus,
    FallbackReason,
    Verdict,
)
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.firewall import (
    AddressObject,
    FirewallChangeKind,
    RuleAction,
    RuleSnapshot,
)
from vibesoar_db.models import ActivityEntry, Decision, Entity, Provenance, User
from vibesoar_worker.firewall_decisions import selection

from .conftest import (
    NOW,
    RULE_88,
    Caller,
    imported,
    narrow_88,
    set_next_ticket_number,
)
from .deciding import (
    CHANGE_RISK,
    FLOWS,
    RECERTIFICATION,
    change_assessment,
    decide_with_flow,
    decide_without_flow,
    system_scope,
)

CHANGE = "FW-CHG-48231"


async def _propose(client: httpx.AsyncClient, caller: Caller, session: AsyncSession) -> str:
    await imported(client, caller)
    await set_next_ticket_number(session, 48231)
    caller.use("rkeller")
    response = await client.post("/firewall/changes", json=narrow_88())
    assert response.status_code == 201, response.text
    return str(response.json()["ticketId"])


async def _jobs(session: AsyncSession, task: str) -> list[dict[str, object]]:
    await session.execute(text("RESET ROLE"))
    try:
        rows = await session.execute(
            text("SELECT queue_name, args FROM procrastinate_jobs WHERE task_name = :task"),
            {"task": task},
        )
        return [{"queue": q, "args": a} for q, a in rows]
    finally:
        await session.execute(text("SET LOCAL ROLE app_rw"))


async def test_a_proposal_requests_the_assessment_and_shows_it_pending(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _propose(client, caller, session)
    assert ticket_id == CHANGE

    change = (await client.get(f"/firewall/changes/{ticket_id}")).json()
    assert change["risk"]["riskClass"] == "high", "fail closed while pending"
    assert change["risk"]["findings"] == []
    assert change["risk"]["usage"]["affectedSources"] == ["192.0.2.45"], "KNOTS' measurement"
    pending = await change_assessment(session, ticket_id)
    assert pending.status is DecisionStatus.PENDING
    assert (pending.subject, pending.assessment) == (f"ticket:{ticket_id}", None)
    description = (await client.get(f"/tickets/{ticket_id}")).json()["descriptionMd"]
    assert "assessment pending (KNOTS Simple Firewall Rule Management)" in description

    async with system_scope(session):
        row = await session.scalar(select(Decision).where(Decision.subject == f"ticket:{CHANGE}"))
    assert row is not None
    assert (row.point, row.requested_by, str(row.id)) == (CHANGE_RISK, "rkeller", pending.id)
    assert row.input is not None
    context = row.input["context"]
    assert isinstance(context, dict)
    assert context["firewallId"] == "device:fw-zh-01"
    assert context["ruleId"] == RULE_88
    counts = context["usage"]
    assert isinstance(counts, dict)
    assert {k: counts[k] for k in ("windowDays", "complete", "hits", "affectedFlows")} == {
        "windowDays": 90,
        "complete": True,
        "hits": 2,
        "affectedFlows": 1,
    }
    assert counts["affectedSources"] == 1
    assert "192.0.2.45" not in json.dumps(context), "counts only, never a client address"
    jobs = await _jobs(session, assessment.ASSESS_TASK)
    assert jobs == [{"queue": "decisions", "args": {}}]


async def test_a_change_too_large_to_describe_stays_high_and_is_not_blocked(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def huge(*_args: object) -> dict[str, JsonValue]:
        return {"padding": "x" * (MAX_CONTEXT_BYTES + 1)}

    monkeypatch.setattr(assessment, "change_context", huge)
    ticket_id = await _propose(client, caller, session)
    change = (await client.get(f"/firewall/changes/{ticket_id}")).json()
    assert change["risk"]["riskClass"] == "high"
    async with system_scope(session):
        assert await session.scalar(select(Decision.id)) is None
    assert await _jobs(session, assessment.ASSESS_TASK) == []


async def test_the_flow_s_assessment_replaces_pending_once(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _propose(client, caller, session)
    assert await decide_with_flow(session, CHANGE_RISK, NOW) == 1
    assert await decide_with_flow(session, CHANGE_RISK, NOW) == 0, "nothing pending any more"

    decided = await change_assessment(session, ticket_id)
    assert decided.status is DecisionStatus.DECIDED
    assert decided.decided_by is not None
    assert (decided.decided_by.flow_id, decided.decided_by.version) == ("simple-firewall-risk", 1)
    assert decided.assessment is not None
    assert (decided.assessment.verdict, decided.assessment.risk_class) == (
        Verdict.REVIEW,
        RiskClass.MEDIUM,
    )
    finding = decided.assessment.findings[0]
    assert (finding.kind, finding.message_key) == (
        "blocks_traffic",
        "firewall.change.blocks_traffic",
    )
    assert finding.fields == {"affectedFlows": 1, "affectedSources": 1, "windowDays": 90}


async def test_without_a_flow_in_prod_the_change_fails_closed(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _propose(client, caller, session)
    await decide_without_flow(session, CHANGE_RISK, NOW)

    risk = (await client.get(f"/firewall/changes/{ticket_id}")).json()["risk"]
    assert (risk["riskClass"], risk["findings"]) == ("high", [])
    fallback = await change_assessment(session, ticket_id)
    assert (fallback.status, fallback.fallback_reason) == (
        DecisionStatus.FALLBACK,
        FallbackReason.NO_FLOW,
    )
    assert fallback.assessment is not None
    assert fallback.assessment.verdict is Verdict.UNKNOWN
    await process_pending(session, limit=1000)
    await session.run_sync(lambda s: append_all(s))
    notes = list(
        await session.scalars(
            select(ActivityEntry.text_md).where(ActivityEntry.ticket_id == ticket_id)
        )
    )
    assert any(
        "assessed the change risk as high (unknown, 1 finding(s)) with the KNOTS default, "
        "fail closed (no flow)" in n
        for n in notes
    )


async def test_the_assessment_informs_the_four_eyes_approval_and_never_replaces_it(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Even "acceptable, low" (a customer's lenient flow) approves nothing."""
    ticket_id = await _propose(client, caller, session)
    lenient = {"blocks_traffic_min_flows": 1000}
    await decide_with_flow(session, CHANGE_RISK, NOW, parameters=lenient)
    decided = await change_assessment(session, ticket_id)
    assert decided.assessment is not None
    assert decided.assessment.verdict is Verdict.ACCEPTABLE
    assert (await client.get(f"/tickets/{ticket_id}")).json()["state"] == "open"

    caller.use("msteiner")
    submitted = await client.post(
        f"/tickets/{ticket_id}/transitions", json={"toState": "waiting_for_approval"}
    )
    assert submitted.status_code == 200, submitted.text
    requester_holding_the_approver_role = "rkeller-approver"
    caller.use(requester_holding_the_approver_role)
    own = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert own.status_code == 403
    caller.use("rhuber")
    first = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert first.status_code == 200, first.text
    assert first.json()["state"] == "waiting_for_approval", "the second approver is needed"
    caller.use("msteiner")
    push = await client.post(f"/firewall/changes/{ticket_id}/push", json={"confirm": True})
    assert push.status_code == 409


OFFICE = AddressObject(name="Office-Clients-Net", network="192.0.2.0/24")
FINANCE = AddressObject(name="Finance-Clients-Net", network="192.0.2.128/28")
SERVER = AddressObject(name="FS-ZH01", network="198.51.100.20/32")
ALL = AddressObject(name="all", network="0.0.0.0/0")
RISK_FLOW = Notebook.load(FLOWS / "simple-firewall-risk" / "flow.ipynb")


def snapshot(policy_id: int = 88, **changes: object) -> RuleSnapshot:
    base = RuleSnapshot(
        policy_id=policy_id,
        name=f"r{policy_id}",
        source_zone_id="zone:office-clients",
        destination_zone_id="zone:srv-finance",
        source_addresses=[OFFICE],
        destination_addresses=[SERVER],
        services=["SMB"],
        ports=[445],
        action=RuleAction.ACCEPT,
        enabled=True,
    )
    return base.model_copy(update=changes)


def rule_id(policy_id: int) -> str:
    return f"firewall_rule:fw-zh-01-{policy_id}"


def flow(at_days: int, source: str) -> Flow:
    import ipaddress

    return Flow(
        at=NOW - timedelta(days=at_days),
        source=ipaddress.ip_address(source),
        destination=ipaddress.ip_address("198.51.100.20"),
        port=445,
        policy_id=88,
    )


type Case = tuple[FirewallChangeKind, dict[str, object], list[RuleSnapshot], list[Flow] | None]
CASES: dict[str, Case] = {
    "narrow, nothing in the way": (FirewallChangeKind.NARROW, {}, [], [flow(1, "192.0.2.130")]),
    "narrow, blocks the laptop": (
        FirewallChangeKind.NARROW,
        {},
        [],
        [flow(1, "192.0.2.45"), flow(2, "192.0.2.130")],
    ),
    "narrow, unused": (FirewallChangeKind.NARROW, {}, [], []),
    "narrow, log unreadable": (FirewallChangeKind.NARROW, {}, [], None),
    "disable": (FirewallChangeKind.DISABLE, {"enabled": False}, [], [flow(1, "192.0.2.130")]),
    "shadowed by an earlier rule": (
        FirewallChangeKind.NARROW,
        {},
        [snapshot(10, source_addresses=[OFFICE])],
        [flow(1, "192.0.2.130")],
    ),
    "a later deny is shadowed": (
        FirewallChangeKind.NARROW,
        {},
        [snapshot(120, source_addresses=[FINANCE], action=RuleAction.DENY)],
        [flow(1, "192.0.2.130")],
    ),
    "conflict with a deny": (
        FirewallChangeKind.NARROW,
        {},
        [
            snapshot(
                121,
                source_addresses=[AddressObject(name="w", network="192.0.2.0/25"), FINANCE],
                ports=[445, 139],
                action=RuleAction.DENY,
            )
        ],
        [flow(1, "192.0.2.130")],
    ),
    "overlap and wildcard rules": (
        FirewallChangeKind.NARROW,
        {},
        [
            snapshot(130, source_addresses=[ALL], ports=[445, 139], source_zone_id=None),
            snapshot(140, destination_addresses=[], action=RuleAction.DENY),
        ],
        [flow(1, "192.0.2.130")],
    ),
    "modify, more services": (
        FirewallChangeKind.MODIFY,
        {"services": ["SMB", "HTTPS"], "ports": [443, 445]},
        [],
        [flow(1, "192.0.2.130")],
    ),
    "modify, more destinations, overlapping a deny": (
        FirewallChangeKind.MODIFY,
        {"destination_addresses": [SERVER, AddressObject(name="db", network="198.51.100.0/28")]},
        [snapshot(120, source_addresses=[FINANCE], action=RuleAction.DENY)],
        [flow(1, "192.0.2.130"), flow(2, "192.0.2.45")],
    ),
    "modify, from a disabled rule": (
        FirewallChangeKind.MODIFY,
        {"services": ["SMB"]},
        [],
        [flow(1, "192.0.2.130")],
    ),
}
"""The shipped flow and the reference logic decide each case alike. Since FT-010 a
modification may widen the rule (the ``modify`` cases); they agree on that too."""


@pytest.mark.parametrize("case", sorted(CASES))
def test_the_shipped_flow_decides_like_the_reference_check(case: str) -> None:
    kind, changes, others, flows = CASES[case]
    current = snapshot(enabled=case != "modify, from a disabled rule")
    proposed = snapshot().model_copy(update={"source_addresses": [FINANCE], **changes})
    if kind is FirewallChangeKind.DISABLE:
        proposed = snapshot().model_copy(update=changes)
    rules = [Rule.of(rule_id(o.policy_id), o) for o in others]
    reference = assess(
        kind, Rule.of(RULE_88, current), Rule.of(RULE_88, proposed), rules, flows, NOW
    )

    summary = usage(Rule.of(RULE_88, current), Rule.of(RULE_88, proposed), flows, NOW, None)
    context = assessment.change_context(RULE_88, kind, current, proposed, summary)
    table = [(RULE_88, current), *((rule_id(o.policy_id), o) for o in others)]
    entries = [{"id": i, "policy": p.model_dump(mode="json", by_alias=True)} for i, p in table]
    lookups = Lookups(rulebase={"device:fw-zh-01": json.loads(json.dumps(entries))})
    item = decision_item(f"ticket:{CHANGE}", context, point=CHANGE_RISK.value)
    decided = RISK_FLOW.run([item], lookups=lookups).decision_for(f"ticket:{CHANGE}")
    assert decided is not None
    findings = decided["findings"]
    assert isinstance(findings, list)
    kinds = [str(f["kind"]) for f in findings if isinstance(f, dict)]
    assert decided["riskClass"] == reference.risk_class.value
    assert kinds == [f.kind.value for f in reference.findings]


async def _select(session: AsyncSession, at: datetime = NOW) -> int:
    async with system_scope(session):
        requested = await selection.request_all(session, at, force=True)
    await decide_with_flow(session, RECERTIFICATION, at)
    return requested


async def test_an_import_queues_the_selection_and_orphans_are_selected(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Rules 12 and 40 have no request ticket and no traffic in this test world: orphaned
    and unused. #88 has its request and an owner; its yearly review (2023) is overdue in
    this world."""
    await imported(client, caller)
    jobs = await _jobs(session, assessment.SELECT_TASK)
    assert jobs == [{"queue": "decisions", "args": {"force": True}}]
    every_rule_of_fw_zh_01 = 4
    assert await _select(session) == every_rule_of_fw_zh_01

    async with system_scope(session):
        rules = {
            e.id: e.attributes.get("recertificationSelection")
            for e in await session.scalars(
                select(Entity).where(Entity.id.like("firewall_rule:fw-zh-01-%"))
            )
            if "~" not in e.id
        }
    verdicts = {
        rule: (s["assessment"]["verdict"], [f["kind"] for f in s["assessment"]["findings"]])
        for rule, s in rules.items()
        if isinstance(s, dict)
    }
    orphaned_and_unused = ("selected", ["orphaned", "unused"])
    assert verdicts[rule_id(12)] == orphaned_and_unused
    assert verdicts[rule_id(40)] == orphaned_and_unused
    yearly_review_of_2023_overdue = ("selected", ["review_due"])
    assert verdicts[RULE_88] == yearly_review_of_2023_overdue


async def test_a_campaign_adds_the_rules_the_selection_chose(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await imported(client, caller)
    await session.execute(
        update(Provenance)
        .where(Provenance.object_id == RULE_88)
        .values(next_review_at=NOW + timedelta(days=200))
    )
    await _select(session)
    caller.use("lmeier")
    body = {"dueBefore": NOW.isoformat()}
    nothing = await client.post("/firewall/recertification-campaigns", json=body)
    assert nothing.status_code == 201, nothing.text
    assert nothing.json()["tickets"] == [], "not due, and the flow did not select it"

    await session.execute(text("RESET ROLE"))
    await session.execute(update(User).where(User.id == "rhuber").values(active=False))
    await session.execute(text("SET LOCAL ROLE app_rw"))
    selected_once_the_owner_has_left = NOW + timedelta(hours=1)
    await _select(session, selected_once_the_owner_has_left)
    caller.use("lmeier")
    campaign = await client.post("/firewall/recertification-campaigns", json=body)
    assert campaign.status_code == 201, campaign.text
    [ticket] = campaign.json()["tickets"]
    assert ticket["ruleIds"] == [RULE_88]
    description = (await client.get(f"/tickets/{ticket['ticketId']}")).json()["descriptionMd"]
    assert (
        "selected, owner left (KNOTS Simple Firewall Rule Management, flow "
        "simple-firewall-recert v1)" in description
    )


async def test_a_selection_without_a_flow_uses_today_s_rule(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await imported(client, caller)
    async with system_scope(session):
        await selection.request_all(session, NOW, force=True)
    await decide_without_flow(session, RECERTIFICATION, NOW)
    campaign_rules = await assessment.latest_selections(session, [RULE_88, rule_id(12)])
    orphan = campaign_rules[rule_id(12)]
    assert orphan.status is DecisionStatus.FALLBACK
    assert orphan.assessment is not None
    assert orphan.assessment.verdict is Verdict.SELECTED, "the KNOTS default: orphaned"
    assert assessment.selects(orphan)
    assert "the KNOTS default" in assessment.reasons(orphan)
