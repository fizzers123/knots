"""Acceptance: the credential stealer playbook on SEC-INC-48213, end to end.

The run goes through the real action engine and the mock connectors; the real outbox
writers then run: the activity consumer (VS-014) and the hash-chained audit writer (VS-012).
Each event must yield exactly one activity entry and one audit record, and the ticket's
feed must show the run in order.
"""

from sqlalchemy import func, select

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all, verify_database
from vibesoar_contracts.playbooks import PlaybookRunStatus
from vibesoar_db import models as db

from .conftest import (
    APPROVER,
    CREDENTIAL_STEALER_INPUTS,
    DEVICE,
    INCIDENT,
    STARTER,
    World,
    status_of,
)

HIGH_STEPS = [
    "isolate-device",
    "collect-evidence",
    "reset-password",
    "revoke-sessions",
    "block-c2-firewall",
]


def expected_parent_events() -> list[str]:
    """The parent run's events in order: each high-risk step (isolate, evidence, password,
    sessions, firewall) approved; the C2 blocked on all endpoints (medium risk: no
    approval); the condition, with no further devices; the approval gate before
    eradication; the child tasks to patch 7-Zip and to review the firewall."""
    approved = [
        "action_run.requested",
        "playbook.waiting_for_approval",
        "action_run.approved",
        "action_run.succeeded",
    ]
    queued = ["action_run.requested", "action_run.succeeded"]
    return [
        "playbook.started",
        *approved * len(HIGH_STEPS),
        *queued,
        "playbook.condition_evaluated",
        *approved,
        *queued,
        *queued,
        "playbook.completed",
    ]


async def test_credential_stealer_playbook_creates_the_expected_activity_in_order(
    world: World,
) -> None:
    run = await world.start("credential-stealer-response", CREDENTIAL_STEALER_INPUTS)
    assert run.status is PlaybookRunStatus.WAITING_FOR_APPROVAL
    assert run.current_step_id == "isolate-device"

    run = await world.drive(run)

    assert run.status is PlaybookRunStatus.SUCCEEDED
    assert status_of(run, "isolate-other-devices") == "skipped"
    assert all(status_of(run, s) == "succeeded" for s in HIGH_STEPS)
    assert DEVICE in world.suite.defender_endpoint.isolated
    children = [s.child_ticket_id for s in run.steps if s.kind.value == "child_task"]
    assert all(c is not None for c in children)
    assert children[0] is not None
    assert children[0].startswith("SEC-VUL-")
    assert children[1] is not None
    assert children[1].startswith("FW-CHG-")

    events = await world.run_events(run)
    async with world.sessions() as session, session.begin():
        child_events = list(
            await session.scalars(
                select(db.OutboxEvent)
                .where(db.OutboxEvent.aggregate_id.in_([c for c in children if c]))
                .order_by(db.OutboxEvent.id)
            )
        )
        await process_pending(session, limit=10_000)
    async with world.sessions() as session, session.begin():
        await session.run_sync(lambda s: append_all(s))

    assert [e.event_type for e in events] == expected_parent_events()
    assert [e.event_type for e in child_events] == ["ticket.created", "ticket.created"]

    async with world.sessions() as session:
        for event in [*events, *child_events]:
            entries = await session.scalar(
                select(func.count())
                .select_from(db.ActivityEntry)
                .where(db.ActivityEntry.event_ref == str(event.event_id))
            )
            records = await session.scalar(
                select(func.count())
                .select_from(db.AuditRecord)
                .where(db.AuditRecord.details["eventId"].astext == str(event.event_id))
            )
            assert (event.event_type, entries, records) == (event.event_type, 1, 1)

        by_ref = {str(e.event_id): e for e in events}
        feed = sorted(
            await session.execute(
                select(
                    db.ActivityEntry.text_md,
                    db.ActivityEntry.created_at,
                    db.ActivityEntry.event_ref,
                ).where(
                    db.ActivityEntry.ticket_id == INCIDENT,
                    db.ActivityEntry.event_ref.in_(list(by_ref)),
                )
            ),
            key=lambda row: (row.created_at, by_ref[str(row.event_ref)].id),
        )
        assert [by_ref[str(row.event_ref)].event_type for row in feed] == expected_parent_events()
        times = [row.created_at for row in feed]
        assert times == sorted(times)
        texts = [row.text_md for row in feed]
        assert (
            texts[0] == "R. Keller started playbook Credential stealer response via Orchestration"
        )
        assert texts[2] == (
            "KNOTS paused playbook Credential stealer response at Isolate the device: "
            "approval needed via Orchestration"
        )
        assert texts[-1] == "KNOTS completed playbook Credential stealer response via Orchestration"

        approvals = list(
            await session.scalars(
                select(db.Approval.approver_id).where(
                    db.Approval.subject_id.in_([str(r.id) for r in await world.action_runs(run)])
                )
            )
        )
        assert approvals
        assert set(approvals) == {APPROVER}
        result = await session.run_sync(lambda s: verify_database(s))
        assert result.ok

    runs = await world.action_runs(run)
    assert {r.requested_by for r in runs} == {STARTER}
    assert {r.ticket_id for r in runs} == {INCIDENT}
    assert all(r.idempotency_key.startswith(f"pb:{run.id}:") for r in runs)


async def test_child_tasks_are_linked_to_the_incident_and_inherit_its_classification(
    world: World,
) -> None:
    run = await world.drive(
        await world.start("credential-stealer-response", CREDENTIAL_STEALER_INPUTS)
    )
    child_id = next(s.child_ticket_id for s in run.steps if s.step_id == "patch-task")
    assert child_id is not None
    async with world.sessions() as session:
        child = await session.get(db.Ticket, child_id)
        event = await session.scalar(
            select(db.OutboxEvent).where(db.OutboxEvent.aggregate_id == child_id)
        )
    assert child is not None
    assert child.parent_id == INCIDENT
    assert child.classification.value == "confidential"
    assert child.assignment_group_id == "vulnerability-management"
    assert child.state == "open"
    assert child.created_by == STARTER
    assert event is not None
    assert event.actor_id == STARTER
    assert set(event.payload) >= {
        "ticketId",
        "type",
        "state",
        "priority",
        "classification",
        "assignmentGroupId",
        "parentId",
    }
    assert "title" not in event.payload, "titles never enter the outbox"
