"""Canaries through PROD: the path is checked step by step, the canary item is tagged
``testing`` in ``knots-canary`` with no SLA, test and real data never mix, automations only
ever dry-run for test data, and every run is audited."""

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime

from prometheus_client import REGISTRY
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from vibesoar_audit.writer import append_all
from vibesoar_contracts.automations import AutomationRunStatus
from vibesoar_contracts.content_tests import (
    AUDIT_CANARY_RUN,
    CANARY_TEAM_ID,
    CanaryRun,
    CanaryRunStatus,
    CanaryStepName,
    CanaryStepStatus,
    CanaryTrigger,
)
from vibesoar_contracts.enums import ContextStatus
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.playbooks import PlaybookMode, PlaybookPreview
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db import models as db
from vibesoar_worker.canary import store
from vibesoar_worker.canary.definitions import CanaryDefinition, default_catalog
from vibesoar_worker.canary.injector import InjectionError
from vibesoar_worker.canary.runner import CanaryRunner, CanarySettings
from vibesoar_worker.canary.service import CanaryService
from vibesoar_worker.detection import sla
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.flows import automations

from .conftest import (
    Deferrals,
    FakeEngine,
    Sessions,
    World,
    add_flow_version,
    enable_rules,
    version_row,
)

CATALOG = default_catalog()
S = CanaryStepName


def definition(flow_id: str | None = None, rule_id: str | None = None) -> CanaryDefinition:
    found = CATALOG.for_flow(flow_id) if flow_id else CATALOG.for_automation(rule_id or "")
    assert found is not None
    return found


def statuses(run: CanaryRun) -> dict[CanaryStepName, CanaryStepStatus]:
    return {s.name: s.status for s in run.steps}


async def drive(world: World, run_ids: Sequence[str], rounds: int = 200) -> list[CanaryRun]:
    """Advance the runs (like ``vibesoar.canary.watch``) while PROD does its work."""
    wanted = {uuid.UUID(i) for i in run_ids}
    finished: dict[uuid.UUID, CanaryRun] = {}
    for _ in range(rounds):
        await world.pump()
        for run in await world.runner.advance_all():
            if uuid.UUID(run.id) in wanted:
                finished[uuid.UUID(run.id)] = run
        if set(finished) == wanted:
            break
    assert set(finished) == wanted, "the canaries did not finish"
    return [finished[uuid.UUID(i)] for i in run_ids]


async def ticket_facts(owner: Sessions, ticket_id: str) -> tuple[db.Ticket, set[str], int]:
    async with owner() as session:
        ticket = await session.get(db.Ticket, ticket_id)
        assert ticket is not None
        tags = set(
            await session.scalars(
                select(db.TicketTag.tag_id).where(db.TicketTag.ticket_id == ticket_id)
            )
        )
        clocks = await session.scalar(
            select(func.count())
            .select_from(db.TicketSlaClock)
            .where(db.TicketSlaClock.ticket_id == ticket_id)
        )
        return ticket, tags, int(clocks or 0)


def real_xdr_alert(world: World, alert_id: str, *, device: str, user: str, severity: str) -> None:
    world.sources.defender_xdr.publish(
        "alert",
        {
            "id": alert_id,
            "title": "Suspicious credential access",
            "severity": severity,
            "category": "CredentialAccess",
            "firstActivityDateTime": datetime.now(UTC).isoformat(),
            "evidence": [
                {
                    "@odata.type": "#microsoft.graph.security.deviceEvidence",
                    "deviceDnsName": device,
                },
                {
                    "@odata.type": "#microsoft.graph.security.userEvidence",
                    "userAccount": {"userPrincipalName": user},
                },
                {
                    "@odata.type": "#microsoft.graph.security.ipEvidence",
                    "ipAddress": "203.0.113.47",
                },
            ],
        },
        event_id=alert_id,
    )


def received(source: str) -> float:
    return REGISTRY.get_sample_value("vibesoar_signals_received_total", {"source": source}) or 0.0


async def test_a_canary_passes_end_to_end_and_its_item_counts_nowhere(
    owner: Sessions, world: World
) -> None:
    """A signal canary (NB-037): Silver is skipped. With no SLA policy and no clock the item
    is in no SLA count, at-risk list or breach, and the canary signal is in no business
    metric."""
    await add_flow_version(owner, "defender-xdr", 1, status=FlowVersionStatus.IN_PROD)
    before = received("defender-xdr")

    run = await world.runner.run(
        definition("defender-xdr"), CanaryTrigger.SCHEDULE, version=1, pump=world.pump
    )

    assert run.status is CanaryRunStatus.PASSED, run.steps
    assert statuses(run) == {
        S.EVENT_INJECTED: CanaryStepStatus.PASSED,
        S.DECISION_RECORDED: CanaryStepStatus.SKIPPED,
        S.SIGNAL_STORED: CanaryStepStatus.PASSED,
        S.BRONZE_RECORDED: CanaryStepStatus.PASSED,
        S.BRONZE_SEALED: CanaryStepStatus.SKIPPED,
        S.SILVER_RECORDED: CanaryStepStatus.SKIPPED,
        S.GOLD_RECORDED: CanaryStepStatus.SKIPPED,
        S.WORK_ITEM_CORRELATED: CanaryStepStatus.PASSED,
        S.CONTEXT_SECTIONS: CanaryStepStatus.PASSED,
        S.AUTOMATION_DRY_RUN: CanaryStepStatus.SKIPPED,
        S.BRONZE_SHIPPED: CanaryStepStatus.SKIPPED,
        S.CLOSED: CanaryStepStatus.PASSED,
    }
    assert all(s.duration_ms is not None for s in run.steps if s.status is CanaryStepStatus.PASSED)
    assert run.ticket_id is not None
    assert run.version == 1
    assert run.ended_at is not None
    ticket, tags, clocks = await ticket_facts(owner, run.ticket_id)
    assert tags == {TESTING_TAG}
    assert ticket.assignment_group_id == CANARY_TEAM_ID
    assert ticket.sla_policy_id is None
    assert clocks == 0
    assert ticket.state == "resolved"
    assert ticket.closed_at is not None
    assert received("defender-xdr") == before
    async with owner() as session:
        [signal] = await session.scalars(
            select(db.Signal).where(db.Signal.ticket_id == run.ticket_id)
        )
        assert signal.testing is True
        stored = await session.get(db.CanaryRun, uuid.UUID(run.id))
        assert stored is not None
        assert stored.status is CanaryRunStatus.PASSED
        events = list(
            await session.scalars(
                select(db.OutboxEvent).where(db.OutboxEvent.aggregate_id == run.id)
            )
        )
    assert [e.event_type for e in events] == [AUDIT_CANARY_RUN]
    assert events[0].payload["status"] == "passed"
    assert "title" not in events[0].payload


async def test_every_canary_run_is_audited(owner: Sessions, world: World) -> None:
    await add_flow_version(owner, "defender-xdr", 1, status=FlowVersionStatus.IN_PROD)
    run = await world.runner.run(
        definition("defender-xdr"), CanaryTrigger.SCHEDULE, version=1, pump=world.pump
    )
    async with owner() as session, session.begin():
        await session.run_sync(lambda s: _append(s))
        records = await session.scalar(
            select(func.count())
            .select_from(db.AuditRecord)
            .where(
                db.AuditRecord.action == AUDIT_CANARY_RUN, db.AuditRecord.resource.contains(run.id)
            )
        )
    assert records == 1


def _append(session: Session) -> None:
    append_all(session)


async def test_a_real_sla_still_applies_to_real_items(owner: Sessions, world: World) -> None:
    assert sla.applies([])
    assert not sla.applies([TESTING_TAG])
    real_xdr_alert(
        world, "real-1", device="laptop-zh-0412", user="rkeller@privatbank.example", severity="high"
    )
    await world.intake.poll_once()
    async with owner() as session:
        [signal] = await session.scalars(select(db.Signal))
    assert signal.testing is False
    assert signal.ticket_id is not None
    ticket, tags, clocks = await ticket_facts(owner, signal.ticket_id)
    assert tags == set()
    assert ticket.assignment_group_id != CANARY_TEAM_ID
    assert clocks > 0


async def test_test_data_and_real_data_never_mix(owner: Sessions, world: World) -> None:
    """A real alert naming the canary device AND a real account stays a real alert: it does
    not join the canary item, and it is not testing. A second canary on the same device
    never joins that real incident."""
    await add_flow_version(owner, "defender-xdr", 1, status=FlowVersionStatus.IN_PROD)
    canary = definition("defender-xdr")
    run_id = await world.runner.start(canary, CanaryTrigger.SCHEDULE, version=1)
    await world.intake.poll_once()
    run = await world.runner.advance(run_id)
    assert run is not None
    assert run.ticket_id is not None
    real_xdr_alert(
        world,
        "real-mixed",
        device="canary-xdr-01",
        user="rkeller@privatbank.example",
        severity="high",
    )
    await world.intake.poll_once()
    async with owner() as session:
        real = await session.get(db.Signal, signal_id("defender-xdr", "real-mixed"))
    assert real is not None
    assert real.testing is False
    assert real.ticket_id is not None
    assert real.ticket_id != run.ticket_id
    _, real_tags, _ = await ticket_facts(owner, real.ticket_id)
    assert real_tags == set()
    second = await world.runner.run(canary, CanaryTrigger.SCHEDULE, version=1, pump=world.pump)
    assert second.status is CanaryRunStatus.PASSED, second.steps
    assert second.ticket_id not in {real.ticket_id, None}


async def test_automations_only_dry_run_for_canaries(owner: Sessions, world: World) -> None:
    """The same rule on a real critical alert still starts its playbook."""
    await enable_rules(owner, "isolate-critical-edr", "phishing-purge-reported")
    for rule_id in ("isolate-critical-edr", "phishing-purge-reported"):
        run = await world.runner.run(
            definition(rule_id=rule_id), CanaryTrigger.SCHEDULE, version=None, pump=world.pump
        )
        assert run.status is CanaryRunStatus.PASSED, run.steps
        step = next(s for s in run.steps if s.name is S.AUTOMATION_DRY_RUN)
        assert step.status is CanaryStepStatus.PASSED
        assert step.message == f"{rule_id}: would_start"
    assert world.engine.started == []
    async with owner() as session:
        runs = list(await session.scalars(select(db.AutomationRun)))
    canary_runs = [r for r in runs if (r.message or "").startswith("dry_run: ")]
    assert {r.rule_id for r in canary_runs} == {"isolate-critical-edr", "phishing-purge-reported"}
    assert all(
        r.status is AutomationRunStatus.SKIPPED and r.playbook_run_id is None for r in canary_runs
    )
    real_xdr_alert(
        world,
        "real-crit",
        device="laptop-zh-0412",
        user="rkeller@privatbank.example",
        severity="critical",
    )
    await world.pump()
    assert [s[1].playbook_id for s in world.engine.started] == ["credential-stealer-response"]


class PreviewEngine(FakeEngine):
    previews: int = 0

    async def preview(
        self,
        playbook_id: str,
        ticket_id: str,
        inputs: object,
        *,
        requested_by: str,
    ) -> PlaybookPreview:
        del inputs, requested_by
        PreviewEngine.previews += 1
        return PlaybookPreview(
            playbook_id=playbook_id,
            playbook_version=1,
            ticket_id=ticket_id,
            mode=PlaybookMode.BUILTIN,
            approvals_needed=0,
            ready=False,
        )


async def test_a_dry_run_previews_the_playbook_and_reports_not_ready(
    owner: Sessions, world: World, sessions: Sessions
) -> None:
    """Not a flow canary: nothing is degraded, and the item is closed anyway."""
    await enable_rules(owner, "isolate-critical-edr")
    world.engine = PreviewEngine()
    run = await world.runner.run(
        definition(rule_id="isolate-critical-edr"),
        CanaryTrigger.SCHEDULE,
        version=None,
        pump=world.pump,
    )
    assert run.status is CanaryRunStatus.FAILED
    step = next(s for s in run.steps if s.name is S.AUTOMATION_DRY_RUN)
    assert step.message == "isolate-critical-edr: outcome not_ready"
    assert PreviewEngine.previews >= 1
    assert world.engine.started == []
    assert run.ticket_id is not None
    ticket, _, _ = await ticket_facts(owner, run.ticket_id)
    assert ticket.state == "resolved"
    del sessions


async def test_a_ticket_event_on_a_testing_item_is_a_dry_run(owner: Sessions, world: World) -> None:
    trigger = automations.Trigger(
        "x", datetime.now(UTC), "SEC-INC-1", {}, (), ticket_tags=frozenset({TESTING_TAG})
    )
    assert trigger.mode.value == "dry_run"
    assert (
        automations.Trigger("y", datetime.now(UTC), None, {}, (), signal_testing=True).mode.value
        == "dry_run"
    )
    assert automations.Trigger("z", datetime.now(UTC), None, {}, ()).mode.value == "live"
    del owner, world


async def test_an_injection_failure_is_an_error_and_degrades_nothing(
    owner: Sessions, world: World, sessions: Sessions
) -> None:
    await add_flow_version(owner, "defender-xdr", 1, status=FlowVersionStatus.IN_PROD)

    class Down:
        async def inject(self, source_id: str, events: object) -> None:
            raise InjectionError("ConnectorUnavailableError")

    runner = CanaryRunner(sessions, Down(), settings=CanarySettings(timeout_seconds=2))
    run = await runner.run(definition("defender-xdr"), CanaryTrigger.SCHEDULE, version=1)
    assert run.status is CanaryRunStatus.ERROR
    assert run.error_summary == "injection failed: ConnectorUnavailableError"
    assert {s.status for s in run.steps} == {CanaryStepStatus.SKIPPED}
    assert (await version_row(owner, "defender-xdr", 1)).status is FlowVersionStatus.IN_PROD
    del world


async def test_a_step_that_never_gets_there_fails_after_the_timeout(
    owner: Sessions, world: World
) -> None:
    """Context sections are not the source flow's step: the version is not degraded."""
    await add_flow_version(owner, "defender-xdr", 1, status=FlowVersionStatus.IN_PROD)
    world.section_status = ContextStatus.DEGRADED
    run = await world.runner.run(
        definition("defender-xdr"), CanaryTrigger.SCHEDULE, version=1, pump=world.pump
    )
    assert run.status is CanaryRunStatus.FAILED
    step = next(s for s in run.steps if s.name is S.CONTEXT_SECTIONS)
    assert step.status is CanaryStepStatus.FAILED
    assert step.message is not None
    assert "endpoint=degraded" in step.message
    assert statuses(run)[S.CLOSED] is CanaryStepStatus.SKIPPED
    assert (await version_row(owner, "defender-xdr", 1)).status is FlowVersionStatus.IN_PROD
    assert run.ticket_id is not None
    ticket, _, _ = await ticket_facts(owner, run.ticket_id)
    assert ticket.state == "resolved"


async def test_a_portal_canary_checks_the_signal_only(owner: Sessions, world: World) -> None:
    await add_flow_version(owner, "portal", 1, status=FlowVersionStatus.IN_PROD)
    run = await world.runner.run(
        definition("portal"), CanaryTrigger.SCHEDULE, version=1, pump=world.pump
    )
    assert run.status is CanaryRunStatus.PASSED, run.steps
    assert statuses(run)[S.SIGNAL_STORED] is CanaryStepStatus.PASSED
    assert statuses(run)[S.WORK_ITEM_CORRELATED] is CanaryStepStatus.SKIPPED
    assert run.ticket_id is None


async def test_the_schedule_runs_each_subject_once_at_a_time(owner: Sessions, world: World) -> None:
    """While a subject's canary is still running the schedule starts no other: no pile-up."""
    await add_flow_version(owner, "defender-xdr", 1, status=FlowVersionStatus.IN_PROD)
    await add_flow_version(owner, "sentinel", 1, status=FlowVersionStatus.IN_PROD)
    await enable_rules(owner, "isolate-critical-edr")
    first = await world.service.schedule()
    assert len(first) == 3
    assert await world.service.schedule() == []
    runs = await drive(world, first)
    assert [r.status for r in runs] == [CanaryRunStatus.PASSED] * 3, [r.steps for r in runs]
    assert {(r.flow_id, r.automation_id) for r in runs} == {
        ("defender-xdr", None),
        ("sentinel", None),
        (None, "isolate-critical-edr"),
    }
    assert len(await world.service.schedule()) == 3


async def test_a_promotion_gets_its_canary_once(owner: Sessions, world: World) -> None:
    await add_flow_version(owner, "defender-xdr", 1, status=FlowVersionStatus.IN_PROD)
    async with owner() as session, session.begin():
        session.add(
            db.OutboxEvent(
                event_type=store.PROMOTED,
                aggregate_type="flow_version",
                aggregate_id="defender-xdr:1",
                actor_id="admin2",
                payload={"flowId": "defender-xdr", "version": 1},
            )
        )
    deferrals = Deferrals()
    [run_id] = await world.service.watch(deferrals)
    assert world.forgotten == 1
    assert await world.service.watch(deferrals) == []
    assert deferrals.run_ids == [], "a flow canary is no record canary"
    [run] = await drive(world, [run_id])
    assert run.trigger is CanaryTrigger.PROMOTION
    assert run.status is CanaryRunStatus.PASSED


async def test_nothing_runs_when_switched_off(
    owner: Sessions, sessions: Sessions, world: World
) -> None:
    await add_flow_version(owner, "defender-xdr", 1, status=FlowVersionStatus.IN_PROD)
    off = CanaryService(sessions, world.runner, settings=CanarySettings(enabled=False))
    assert await off.schedule() == []
    assert await off.on_prod_changes() == []
    async with owner() as session:
        assert await session.scalar(text("SELECT count(*) FROM canary_runs")) == 0
