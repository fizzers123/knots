"""SM-011: the firewall decisions in the worker, end to end with the shipped flows in the
flow sandbox: requested, decided by the PROD flow (or fail closed without one), and put
on the change record or the rule, with one ticket event per assessed change."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from vibesoar_api.firewall.store import ChangeRecord
from vibesoar_contracts.decisions import DecisionStatus, FallbackReason, Verdict
from vibesoar_contracts.enums import (
    Capability,
    Classification,
    EntityKind,
    Priority,
    RiskClass,
    TicketType,
)
from vibesoar_contracts.firewall import (
    AddressObject,
    FirewallChangeKind,
    RiskAssessment,
    RuleAction,
    RuleSnapshot,
    UsageSummary,
)
from vibesoar_contracts.flows import DecisionPoint, FlowRunStatus, RunEnvironment
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.firewall_decisions import projection, tasks
from vibesoar_worker.flows import decisions, runtime
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings

from .conftest import Repo, Sessions, register

NOW = datetime(2026, 10, 31, 9, tzinfo=UTC)
RISK = "simple-firewall-risk"
RECERT = "simple-firewall-recert"
RULE_88 = "firewall_rule:fw-zh-01-88"
RULE_12 = "firewall_rule:fw-zh-01-12"
CHANGE = "FW-CHG-48231"
OFFICE = AddressObject(name="Office-Clients-Net", network="192.0.2.0/24")
FINANCE = AddressObject(name="Finance-Clients-Net", network="192.0.2.128/28")
SERVER = AddressObject(name="FS-ZH01", network="198.51.100.20/32")
PROXY = AddressObject(name="Proxy-ZH", network="198.51.100.10/32")


def snapshot(policy_id: int, sources: AddressObject, destination: AddressObject) -> RuleSnapshot:
    return RuleSnapshot(
        policy_id=policy_id,
        name=f"rule-{policy_id}",
        source_zone_id="zone:office-clients",
        destination_zone_id="zone:srv-finance" if policy_id == 88 else "zone:dmz-proxy",
        source_addresses=[sources],
        destination_addresses=[destination],
        services=["SMB"] if policy_id == 88 else ["PROXY"],
        ports=[445] if policy_id == 88 else [8080],
        action=RuleAction.ACCEPT,
        enabled=True,
    )


CURRENT = snapshot(88, OFFICE, SERVER)
PROPOSED = snapshot(88, FINANCE, SERVER)
USAGE = UsageSummary(
    window_days=90, complete=True, hits=2, last_hit_at=None, affected_flows=0, affected_sources=[]
)


@pytest.fixture
async def runner(sessions: Sessions, repo: Repo) -> AsyncIterator[FlowRunner]:
    flows = FlowRunner(sessions, repo.repository(), SandboxSettings(), now=lambda: NOW)
    runtime.configure(flows)
    yield flows
    runtime.configure(None)


async def world(owner: Sessions) -> None:
    """Rules #12 (orphaned) and #88 (FW-REQ-31402, owner rhuber) of fw-zh-01."""
    async with owner() as session, session.begin():
        await session.merge(db.User(id="rhuber", display_name="Regula Huber", roles=["approver"]))
        await session.merge(
            db.AssignmentGroup(
                id="sm011-network-security",
                name="Network Security",
                capability=Capability.FIREWALL_POLICY,
            )
        )
        for rule_id, rule, hits in (
            (RULE_12, snapshot(12, OFFICE, PROXY), 4),
            (RULE_88, CURRENT, 2),
        ):
            session.add(
                db.Entity(
                    id=rule_id,
                    kind=EntityKind.FIREWALL_RULE,
                    display_name=f"Rule #{rule.policy_id}",
                    attributes={
                        "policy": rule.model_dump(mode="json", by_alias=True),
                        "hits90d": hits,
                        "lastHit": "2026-10-27T07:31:30Z",
                    },
                    sources=["fortigate"],
                )
            )
        await session.flush()
        session.add(
            db.Provenance(
                object_id=RULE_12,
                reason="Baseline",
                next_review_at=datetime(2027, 3, 1, tzinfo=UTC),
            )
        )
        await session.merge(
            db.Ticket(
                id="FW-REQ-31402",
                type=TicketType.FIREWALL_REQUEST,
                title="Finance clients to Srv-Finance SMB",
                state="closed",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="sm011-network-security",
            )
        )
        await session.flush()
        session.add(
            db.Provenance(
                object_id=RULE_88,
                request_ticket_id="FW-REQ-31402",
                business_owner_id="rhuber",
                reason="Finance staff need SMB access to FS-ZH01.",
                next_review_at=datetime(2026, 12, 31, tzinfo=UTC),
            )
        )


async def propose(sessions: Sessions) -> uuid.UUID:
    """What the API does when a change is proposed: the pending request and the record."""
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        decision_id = await decisions.request(
            session,
            DecisionPoint.FIREWALL_CHANGE_RISK,
            f"ticket:{CHANGE}",
            {
                "ruleId": RULE_88,
                "firewallId": "device:fw-zh-01",
                "kind": "narrow",
                "current": CURRENT.model_dump(mode="json", by_alias=True),
                "proposed": PROPOSED.model_dump(mode="json", by_alias=True),
                "usage": {
                    "windowDays": 90,
                    "complete": True,
                    "hits": 2,
                    "affectedFlows": 0,
                    "affectedSources": 0,
                },
            },
            now=NOW,
        )
        pending = await decisions.get(session, decision_id)
        assert pending is not None
        record = ChangeRecord(
            classification=Classification.CONFIDENTIAL,
            ticket_id=CHANGE,
            rule_id=RULE_88,
            kind=FirewallChangeKind.NARROW,
            reason_md="Finance clients only.",
            source_ticket_id="SEC-INC-48213",
            request_ticket_id="FW-REQ-31402",
            requested_by="rkeller",
            business_owner_id="rhuber",
            current=CURRENT,
            proposed=PROPOSED,
            risk=RiskAssessment(
                risk_class=RiskClass.HIGH, checked_at=NOW, findings=[], usage=USAGE
            ),
            assessment=pending,
            created_at=NOW,
        )
        session.add(
            db.Entity(
                id=f"{RULE_88}~{CHANGE.lower()}",
                kind=EntityKind.FIREWALL_RULE,
                display_name=f"Rule #88 change {CHANGE}",
                attributes=record.model_dump(mode="json", by_alias=True),
                sources=[],
            )
        )
    return decision_id


async def change_record(owner: Sessions) -> ChangeRecord:
    async with owner() as session, session.begin():
        entity = await session.get(db.Entity, f"{RULE_88}~{CHANGE.lower()}", populate_existing=True)
        assert entity is not None
        return ChangeRecord.model_validate(entity.attributes)


async def events(owner: Sessions, event_type: str) -> list[db.OutboxEvent]:
    async with owner() as session, session.begin():
        return list(
            await session.scalars(
                select(db.OutboxEvent).where(db.OutboxEvent.event_type == event_type)
            )
        )


def flow_repo(repo: Repo) -> str:
    repo.copy_flow(RISK)
    repo.copy_flow(RECERT)
    return repo.commit("KNOTS Simple Firewall Rule Management")


async def test_the_prod_flow_assesses_a_change_and_the_record_shows_it(
    owner: Sessions, sessions: Sessions, repo: Repo, runner: FlowRunner
) -> None:
    """KNOTS' own usage measurement stays in the record, and the change is projected once."""
    await world(owner)
    commit = flow_repo(repo)
    await register(owner, repo, RISK, commit, point=DecisionPoint.FIREWALL_CHANGE_RISK)
    await propose(sessions)
    before = (await change_record(owner)).assessment
    assert before is not None
    assert before.status is DecisionStatus.PENDING

    assert await tasks.assess_pending() == 1

    record = await change_record(owner)
    assessment = record.assessment
    assert assessment is not None
    assert assessment.status is DecisionStatus.DECIDED
    assert assessment.decided_by is not None
    assert (
        assessment.decided_by.flow_id,
        assessment.decided_by.version,
        assessment.decided_by.commit_sha,
    ) == (
        RISK,
        1,
        commit,
    )
    assert assessment.assessment is not None
    assert (assessment.assessment.verdict, assessment.assessment.risk_class) == (
        Verdict.ACCEPTABLE,
        RiskClass.LOW,
    )
    assert record.risk.risk_class is RiskClass.LOW
    assert record.risk.usage == USAGE
    [event] = await events(owner, projection.CHANGE_ASSESSED)
    assert (event.aggregate_type, event.aggregate_id, event.actor_id) == ("ticket", CHANGE, None)
    assert event.payload["flowId"] == RISK
    assert "192.0.2" not in str(event.payload)
    assert await tasks.assess_pending() == 0


async def test_without_a_prod_flow_the_change_fails_closed(
    owner: Sessions, sessions: Sessions, repo: Repo, runner: FlowRunner
) -> None:
    await world(owner)
    await propose(sessions)

    assert await tasks.assess_pending() == 1

    record = await change_record(owner)
    assert record.assessment is not None
    assert (record.assessment.status, record.assessment.fallback_reason) == (
        DecisionStatus.FALLBACK,
        FallbackReason.NO_FLOW,
    )
    assert record.risk.risk_class is RiskClass.HIGH
    [event] = await events(owner, projection.CHANGE_ASSESSED)
    assert "fail closed (no flow)" in str(event.payload["object"])


async def test_the_prod_flow_selects_rules_for_recertification(
    owner: Sessions, sessions: Sessions, repo: Repo, runner: FlowRunner
) -> None:
    await world(owner)
    commit = flow_repo(repo)
    await register(owner, repo, RECERT, commit, point=DecisionPoint.FIREWALL_RECERTIFICATION)

    assert await tasks.select_due(force=False) == 2
    asked_again_within_the_day = await tasks.select_due(force=False)
    assert asked_again_within_the_day == 0

    async with owner() as session, session.begin():
        rules = {
            e.id: e.attributes["recertificationSelection"]
            for e in await session.scalars(
                select(db.Entity).where(db.Entity.kind == EntityKind.FIREWALL_RULE)
            )
        }
    orphan, owned = rules[RULE_12], rules[RULE_88]
    assert isinstance(orphan, dict)
    assert isinstance(owned, dict)
    assert orphan["status"] == "decided"
    assert orphan["decidedBy"]["flowId"] == RECERT
    assert orphan["assessment"]["verdict"] == "selected"
    assert [f["kind"] for f in orphan["assessment"]["findings"]] == ["orphaned"]
    assert owned["assessment"]["verdict"] == "not_selected"


async def test_the_test_pipeline_runs_both_flows_on_their_synthetic_inputs(
    owner: Sessions, sessions: Sessions, repo: Repo, runner: FlowRunner
) -> None:
    """Every synthetic input is decided, none rejected."""
    commit = flow_repo(repo)
    for flow_id, point in (
        (RISK, DecisionPoint.FIREWALL_CHANGE_RISK),
        (RECERT, DecisionPoint.FIREWALL_RECERTIFICATION),
    ):
        ref = await register(owner, repo, flow_id, commit, point=point)
        outcome, resolved = await decisions.evaluate(
            runner,
            ref,
            decisions.synthetic_items(point),
            environment=RunEnvironment.TEST,
            lookups=decisions.synthetic_lookups(point),
            record=False,
        )
        assert outcome.record.status is FlowRunStatus.SUCCEEDED
        assert resolved is not None
        assert {r.status for r in resolved} == {DecisionStatus.DECIDED}
        assert len({r.record.verdict for r in resolved if r.record is not None}) == 2
