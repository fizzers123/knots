"""Security review LR-1, LR-4 and LR-5 through the real intake, correlation and canary
runner: a real alert is never hidden as a test item, and a canary never knocks a healthy
PROD flow over.

The reviewer's proofs of concept (``test_lr_canary_paths.py``) are the first two tests:
before the fix, a real Defender alert on a laptop renamed ``CANARY-WS-07`` became a
hidden ``testing`` item of ``knots-canary`` without SLA, and thirty such alerts used up
the canary budget so the next scheduled canary failed and degraded a healthy version.
"""

import uuid
from datetime import UTC, datetime, timedelta

from prometheus_client import REGISTRY
from pydantic import JsonValue
from sqlalchemy import func, select, text, update

from vibesoar_contracts.content_tests import (
    CANARY_TEAM_ID,
    CanaryRunStatus,
    CanaryStepStatus,
    CanaryTrigger,
)
from vibesoar_contracts.flows import FlowEnvironment, FlowVersionStatus
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db import models as db
from vibesoar_worker.canary import integrity, store
from vibesoar_worker.canary.definitions import default_catalog
from vibesoar_worker.canary.health import SourceHealth
from vibesoar_worker.canary.runner import CanaryRunner, CanarySettings, degrades
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.store import CANARY_IMPERSONATION_EVENT

from .conftest import Sessions, World, add_flow_version, version_row
from .test_acceptance import VersionedNormaliser
from .test_canary import drive, ticket_facts

XDR = "defender-xdr"
CATALOG = default_catalog()


def disguised_alert(
    world: World,
    alert_id: str,
    host: str,
    *,
    upn: str | None = None,
    category: str = "CredentialAccess",
) -> None:
    """A REAL high-severity EDR alert on a laptop the attacker renamed (local admin):
    SYSTEM context, so the flow names no user, and the file evidence is ignored."""
    user: dict[str, JsonValue] = (
        {"accountName": "SYSTEM", "domainName": "NT AUTHORITY"}
        if upn is None
        else {"userPrincipalName": upn}
    )
    world.sources.defender_xdr.publish(
        "alert",
        {
            "id": alert_id,
            "title": "LSASS memory read by unsigned process",
            "severity": "high",
            "category": category,
            "firstActivityDateTime": datetime.now(UTC).isoformat(),
            "evidence": [
                {
                    "@odata.type": "#microsoft.graph.security.deviceEvidence",
                    "deviceDnsName": f"{host}.corp.privatbank.example",
                },
                {"@odata.type": "#microsoft.graph.security.userEvidence", "userAccount": user},
                {"@odata.type": "#microsoft.graph.security.fileEvidence"},
            ],
        },
        event_id=alert_id,
    )


def impersonations() -> float:
    return (
        REGISTRY.get_sample_value("vibesoar_signals_canary_impersonation_total", {"source": XDR})
        or 0.0
    )


async def test_lr1_a_real_alert_on_a_renamed_host_is_a_real_incident(
    owner: Sessions, world: World
) -> None:
    """It escalates normally (a real queue, no testing tag, SLA clocks running) and is
    flagged as possible tampering: a metric, and one audited event noted on the item, which
    names entity kinds only, never a key."""
    before = impersonations()
    disguised_alert(world, "da-real-lsass-1", "canary-ws-07")
    await world.pump()
    async with owner() as session:
        signal = (
            await session.scalars(
                select(db.Signal).where(db.Signal.external_id == "da-real-lsass-1")
            )
        ).one()
    assert signal.entity_refs == ["device:canary-ws-07"]
    assert signal.testing is False
    assert signal.integrity_reason == "canary_impersonation"
    assert signal.ticket_id is not None
    ticket, tags, clocks = await ticket_facts(owner, signal.ticket_id)
    assert ticket.assignment_group_id != CANARY_TEAM_ID
    assert TESTING_TAG not in tags
    assert clocks > 0
    assert impersonations() == before + 1
    async with owner() as session:
        events = list(
            await session.scalars(
                select(db.OutboxEvent).where(
                    db.OutboxEvent.event_type == CANARY_IMPERSONATION_EVENT
                )
            )
        )
    assert len(events) == 1
    assert events[0].payload["ticketId"] == signal.ticket_id
    assert events[0].payload["reason"] == "canary_impersonation"
    assert events[0].payload["entityKinds"] == ["device"]
    assert "canary-ws-07" not in str(events[0].payload)


async def test_lr1_a_host_named_like_a_declared_canary_is_still_real(
    owner: Sessions, world: World
) -> None:
    """``definitions.yaml`` is public: the attacker names host and account exactly like
    the defender-xdr canary. Without the run's registration it stays real."""
    disguised_alert(world, "da-real-lsass-2", "canary-xdr-01", upn="canary-xdr@privatbank.example")
    await world.pump()
    async with owner() as session:
        signal = await session.get(db.Signal, signal_id(XDR, "da-real-lsass-2"))
    assert signal is not None
    assert set(signal.entity_refs) <= set(CATALOG.canaries[1].canary_entity_ids(uuid.uuid4()))
    assert signal.testing is False
    assert signal.integrity_reason == "canary_impersonation"
    assert signal.ticket_id is not None
    ticket, tags, _ = await ticket_facts(owner, signal.ticket_id)
    assert ticket.assignment_group_id != CANARY_TEAM_ID
    assert tags == set()


async def test_a_registered_canary_is_testing_and_not_flagged(
    owner: Sessions, world: World
) -> None:
    await add_flow_version(owner, XDR, 1, status=FlowVersionStatus.IN_PROD)
    definition = CATALOG.for_flow(XDR)
    assert definition is not None
    run = await world.runner.run(definition, CanaryTrigger.SCHEDULE, version=1, pump=world.pump)
    assert run.status is CanaryRunStatus.PASSED, run.steps
    async with owner() as session:
        row = await session.get(db.CanaryRun, uuid.UUID(run.id))
        assert row is not None
        assert row.registered_signal_ids == definition.signal_ids(uuid.UUID(run.id))
        assert row.canary_entity_ids == definition.canary_entity_ids(uuid.UUID(run.id))
        [signal] = await session.scalars(
            select(db.Signal).where(db.Signal.ticket_id == run.ticket_id)
        )
        assert signal.testing is True
        assert signal.integrity_reason is None


FORMER_TESTING_BUDGET_PER_SOURCE_AND_HOUR = 30


async def test_lr4_look_alike_alerts_cannot_use_up_the_canary_slot(
    owner: Sessions, world: World
) -> None:
    """The flood goes into the real budget: real items, none hidden."""
    await add_flow_version(owner, XDR, 1, status=FlowVersionStatus.IN_PROD)
    for i in range(FORMER_TESTING_BUDGET_PER_SOURCE_AND_HOUR):
        disguised_alert(world, f"da-flood-{i}", f"canary-x{i:02d}")
    await world.pump()
    definition = CATALOG.for_flow(XDR)
    assert definition is not None
    run = await world.runner.run(definition, CanaryTrigger.SCHEDULE, version=1, pump=world.pump)
    assert run.status is CanaryRunStatus.PASSED, run.steps
    assert (await version_row(owner, XDR, 1)).status is FlowVersionStatus.IN_PROD
    async with owner() as session:
        hidden = await session.scalar(
            select(func.count())
            .select_from(db.Signal)
            .where(db.Signal.external_id.like("da-flood-%"), db.Signal.testing.is_(True))
        )
    assert hidden == 0


async def test_lr4_a_canary_that_fails_during_an_outage_is_an_error(
    owner: Sessions, world: World, sessions: Sessions
) -> None:
    """The intake was healthy (its cursor fresh) when the product, or the mock world, went
    down: every read fails from then on. Even after a promotion, nothing degrades while PROD
    cannot read the source."""
    await add_flow_version(owner, XDR, 1, status=FlowVersionStatus.IN_PROD)
    definition = CATALOG.for_flow(XDR)
    assert definition is not None
    await world.intake.poll_once()
    now = datetime.now(UTC)
    world.sources.defender_xdr.add_outage(now, now + timedelta(hours=1), truncated_ratio=0.0)
    runner = CanaryRunner(
        sessions,
        world.runner.injector,
        settings=CanarySettings(timeout_seconds=1),
        health=SourceHealth(world.intake),
    )
    run = await runner.run(definition, CanaryTrigger.PROMOTION, version=1, pump=world.pump)
    world.sources.defender_xdr.clear_outages()
    assert run.status is CanaryRunStatus.ERROR
    assert run.error_summary in {
        "intake not healthy: source_outage",
        "intake not healthy: breaker_open",
    }
    assert CanaryStepStatus.FAILED not in {s.status for s in run.steps}
    assert (await version_row(owner, XDR, 1)).status is FlowVersionStatus.IN_PROD


async def test_lr4_a_stale_intake_is_a_lag_alarm(owner: Sessions, world: World) -> None:
    health = SourceHealth(lag_alarm_seconds=60)
    async with world.sessions() as session, session.begin():
        assert await health.problem(session, XDR, datetime.now(UTC)) == "intake_lag"
    await world.intake.poll_once()
    async with world.sessions() as session, session.begin():
        assert await health.problem(session, XDR, datetime.now(UTC)) is None
    async with owner() as session, session.begin():
        await session.execute(
            text(
                "UPDATE signal_source_cursors SET updated_at = now() - interval '10 minutes' "
                "WHERE source_id = :s"
            ),
            {"s": XDR},
        )
    async with world.sessions() as session, session.begin():
        assert await health.problem(session, XDR, datetime.now(UTC)) == "intake_lag"


def test_only_a_promotion_rollback_or_a_streak_of_three_degrades() -> None:
    assert degrades(CanaryTrigger.PROMOTION, 0, 3)
    assert degrades(CanaryTrigger.ROLLBACK, 0, 3)
    assert not degrades(CanaryTrigger.SCHEDULE, 1, 3)
    assert not degrades(CanaryTrigger.SCHEDULE, 2, 3)
    assert degrades(CanaryTrigger.SCHEDULE, 3, 3)


async def test_lr4_a_degraded_version_that_passes_again_is_a_rollback_target(
    owner: Sessions, sessions: Sessions, world: World
) -> None:
    """The cause goes away (say, the product sent evidence again): the next canary passes,
    and after a later promotion of v2, v1 is the rollback target again."""
    await add_flow_version(owner, XDR, 1, status=FlowVersionStatus.IN_PROD)
    flow = VersionedNormaliser(broken=frozenset({1}))
    flow.active = 1
    normalisers.register(flow)
    definition = CATALOG.for_flow(XDR)
    assert definition is not None
    failed = await world.runner.run(definition, CanaryTrigger.PROMOTION, version=1, pump=world.pump)
    assert failed.status is CanaryRunStatus.FAILED
    assert (await version_row(owner, XDR, 1)).status is FlowVersionStatus.DEGRADED
    flow.broken = frozenset()
    [passed] = await drive(world, await world.service.schedule())
    assert passed.status is CanaryRunStatus.PASSED, passed.steps
    v1 = await version_row(owner, XDR, 1)
    assert v1.status is FlowVersionStatus.IN_PROD
    assert v1.degraded_at is None
    async with owner() as session:
        recovered = list(
            await session.scalars(
                select(db.OutboxEvent).where(
                    db.OutboxEvent.event_type == store.AUDIT_FLOW_RECOVERED
                )
            )
        )
    assert [e.payload["version"] for e in recovered] == [1]
    async with owner() as session, session.begin():
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.flow_id == XDR, db.FlowVersion.version == 1)
            .values(status=FlowVersionStatus.RETIRED, environment=FlowEnvironment.NONE)
        )
    await add_flow_version(owner, XDR, 2, status=FlowVersionStatus.IN_PROD, promoted_minutes_ago=5)
    async with sessions() as session, session.begin():
        assert await store.rollback_target(session, XDR) == 1


async def _tamper_below_the_api(owner: Sessions, hidden_ticket: str, tagged_ticket: str) -> None:
    """Tampering below the API (the database login can turn on system scope): one real
    incident moved into knots-canary with the commit-time check switched off (as data from
    before migration 0015 would be), one real incident tagged testing."""
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        await session.execute(
            update(db.Ticket)
            .where(db.Ticket.id == hidden_ticket)
            .values(assignment_group_id=CANARY_TEAM_ID)
        )
        session.add(db.TicketTag(ticket_id=tagged_ticket, tag_id=TESTING_TAG))


async def test_the_integrity_sweep_reports_hidden_items_once(owner: Sessions, world: World) -> None:
    """LR-5 and LR-12: the sweep finds each tampered item, the real canary item passes every
    check, and a second sweep reports nothing again."""
    await add_flow_version(owner, XDR, 1, status=FlowVersionStatus.IN_PROD)
    definition = CATALOG.for_flow(XDR)
    assert definition is not None
    run = await world.runner.run(definition, CanaryTrigger.SCHEDULE, version=1, pump=world.pump)
    assert run.status is CanaryRunStatus.PASSED
    disguised_alert(world, "da-real-hidden", "laptop-zh-0999")
    disguised_alert(world, "da-real-tagged", "laptop-zh-0998", category="Execution")
    await world.pump()
    async with owner() as session:
        hidden = await session.get(db.Signal, signal_id(XDR, "da-real-hidden"))
        tagged = await session.get(db.Signal, signal_id(XDR, "da-real-tagged"))
    assert hidden is not None
    assert hidden.ticket_id is not None
    assert tagged is not None
    assert tagged.ticket_id is not None
    assert hidden.ticket_id != tagged.ticket_id
    await _tamper_below_the_api(owner, hidden.ticket_id, tagged.ticket_id)

    first = await integrity.sweep(world.sessions)
    assert first.found[integrity.Violation.UNTAGGED_CANARY_ITEM] == [hidden.ticket_id]
    assert first.found[integrity.Violation.TESTING_OUTSIDE_CANARY_TEAM] == [tagged.ticket_id]
    assert first.found[integrity.Violation.UNREGISTERED_TESTING_ITEM] == [tagged.ticket_id]
    assert run.ticket_id not in {t for ids in first.found.values() for t in ids}
    assert (
        REGISTRY.get_sample_value(
            "vibesoar_canary_integrity_violations", {"kind": "untagged_canary_item"}
        )
        == 1.0
    )
    second = await integrity.sweep(world.sessions)
    assert second.found == first.found
    assert all(not ids for ids in second.reported.values())
    async with owner() as session:
        events = list(
            await session.scalars(
                select(db.OutboxEvent).where(db.OutboxEvent.event_type == integrity.EVENT)
            )
        )
    assert sorted((e.aggregate_id, e.payload["kind"]) for e in events) == sorted(
        [
            (hidden.ticket_id, "untagged_canary_item"),
            (tagged.ticket_id, "testing_outside_canary_team"),
            (tagged.ticket_id, "unregistered_testing_item"),
        ]
    )
