from uuid import UUID

import pytest
from sqlalchemy import func, select

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ActionRunStatus, ApprovalDecision
from vibesoar_contracts.playbooks import (
    OverlayStatus,
    PlaybookRunStatus,
    PlaybookStart,
    StepStatus,
)
from vibesoar_db import models as db
from vibesoar_worker.actions import FourEyesViolationError
from vibesoar_worker.playbooks import (
    PlaybookInputError,
    PlaybookLibrary,
    PlaybookNotApplicableError,
    PlaybookNotReadyError,
    PlaybookVersionError,
    UnknownPlaybookError,
    UnknownTicketError,
    load_playbook,
)
from vibesoar_worker.playbooks.engine import PlaybookEngine

from .conftest import (
    APPROVER,
    C2_IP,
    CREDENTIAL_STEALER_INPUTS,
    DEVICE,
    FW_REQ,
    INCIDENT,
    SECOND_APPROVER,
    STARTER,
    World,
    status_of,
)

SIX_DEVICES: list[JsonValue] = [f"device:laptop-zh-{n:04d}" for n in range(1, 7)]


async def outbox_count(world: World) -> int:
    async with world.sessions() as session:
        return await session.scalar(select(func.count()).select_from(db.OutboxEvent)) or 0


async def action_run_count(world: World) -> int:
    async with world.sessions() as session:
        return await session.scalar(select(func.count()).select_from(db.ActionRun)) or 0


async def test_a_step_above_the_blast_radius_limit_stops_and_asks_for_approval(
    world: World,
) -> None:
    """Acceptance: the blast-radius limit holds the step. Advancing again does not run the
    step and does not repeat the pause note. The
    starter cannot approve (NFR-05); someone else can, then the playbook goes on."""
    run = await world.start("blast-radius-check", {"deviceIds": SIX_DEVICES})

    assert run.status is PlaybookRunStatus.WAITING_FOR_APPROVAL
    assert run.current_step_id == "isolate-many"
    assert status_of(run, "collect") == "pending"
    assert world.fake.calls == [], "nothing was executed"
    assert world.deferred == [], "nothing was queued"
    (action_run,) = await world.action_runs(run)
    assert action_run.status is ActionRunStatus.WAITING_FOR_APPROVAL
    requested, paused = [
        e for e in await world.run_events(run) if e.event_type != "playbook.started"
    ]
    assert requested.payload["approvalsNeeded"] == 1
    reasons = requested.payload["approvalReasons"]
    assert isinstance(reasons, list)
    assert any("blast-radius limit of 5" in str(r) for r in reasons)
    assert paused.event_type == "playbook.waiting_for_approval"
    assert paused.payload["stepId"] == "isolate-many"

    again = await world.engine.advance(run.ref())
    assert again.status is PlaybookRunStatus.WAITING_FOR_APPROVAL
    assert world.fake.calls == []
    assert len(await world.run_events(run)) == 3

    with pytest.raises(FourEyesViolationError):
        await world.approve_current(run, approver=STARTER)
    await world.approve_current(run, approver=APPROVER)
    done = await world.drive(await world.engine.advance(run.ref()))
    assert done.status is PlaybookRunStatus.SUCCEEDED
    assert [c.action_id for c in world.fake.calls] == ["fake.isolate_device", "fake.collect_logs"]


async def test_a_step_within_the_blast_radius_limit_needs_no_approval(world: World) -> None:
    run = await world.start("blast-radius-check", {"deviceIds": SIX_DEVICES[:5]})
    assert run.status is PlaybookRunStatus.RUNNING
    assert status_of(run, "isolate-many") == "queued"
    run = await world.drive(run)
    assert run.status is PlaybookRunStatus.SUCCEEDED


async def test_preview_flags_the_blast_radius_before_execution(world: World) -> None:
    preview = await world.engine.preview(
        "blast-radius-check", INCIDENT, {"deviceIds": SIX_DEVICES}, requested_by=STARTER
    )
    item = preview.items[0]
    assert item.exceeds_blast_radius
    assert item.blast_radius_limit == 5
    assert item.approvals_needed == 1
    assert item.targets == SIX_DEVICES


async def test_preview_lists_every_action_and_target_and_changes_nothing(world: World) -> None:
    """The dry run of the whole playbook (NFR-16). Five high-risk actions and the gate need
    one approval each."""
    before = (await outbox_count(world), await action_run_count(world))
    snapshot = world.suite.defender_endpoint.snapshot()

    preview = await world.engine.preview(
        "credential-stealer-response", INCIDENT, CREDENTIAL_STEALER_INPUTS, requested_by=STARTER
    )

    assert (await outbox_count(world), await action_run_count(world)) == before
    assert world.suite.defender_endpoint.snapshot() == snapshot
    assert preview.ready
    assert [(i.step_id, i.action_id, i.will_run) for i in preview.items] == [
        ("isolate-device", "endpoint.isolate", True),
        ("collect-evidence", "endpoint.live_response", True),
        ("reset-password", "directory.reset_password", True),
        ("revoke-sessions", "entra.revoke_sessions", True),
        ("block-c2-firewall", "firewall.block_ip", True),
        ("block-c2-endpoints", "endpoint.block_ioc", True),
        ("other-devices", None, True),
        ("isolate-other-devices", "endpoint.isolate", False),
        ("approve-eradication", "playbook.approval_gate", True),
        ("patch-task", "playbook.child_task", True),
        ("firewall-review-task", "playbook.child_task", True),
    ]
    assert preview.targets == [DEVICE, "user:jmeier", f"ip:{C2_IP}"]
    by_id = {i.step_id: i for i in preview.items}
    assert by_id["isolate-device"].connector_id == "defender-endpoint"
    assert by_id["isolate-device"].risk_class is not None
    assert by_id["isolate-device"].params["deviceIds"] == [DEVICE]
    assert by_id["isolate-device"].params["comment"] == f"{INCIDENT}: contain credential stealer"
    assert by_id["patch-task"].ticket_type is not None
    assert by_id["patch-task"].assignment_group_id == "vulnerability-management"
    assert preview.approvals_needed == 6


async def test_preview_marks_steps_after_a_status_condition_as_unknown(world: World) -> None:
    preview = await world.engine.preview("branching", INCIDENT, {}, requested_by=STARTER)
    will_run = {i.step_id: i.will_run for i in preview.items}
    assert will_run["isolate-extra"] is False
    assert will_run["no-extra"] is True
    assert will_run["escalate"] is None


async def test_a_playbook_with_invalid_steps_cannot_start(world: World) -> None:
    preview = await world.engine.preview("broken", INCIDENT, {}, requested_by=STARTER)
    assert not preview.ready
    errors = {i.step_id: i.error for i in preview.items}
    assert errors["bad"] is not None
    assert "deviceIds" in errors["bad"]
    assert errors["unknown"] is not None

    before = (await outbox_count(world), await action_run_count(world))
    with pytest.raises(PlaybookNotReadyError, match="bad, unknown"):
        await world.start("broken")
    assert (await outbox_count(world), await action_run_count(world)) == before


async def test_start_rejects_bad_requests_before_writing_anything(world: World) -> None:
    before = (await outbox_count(world), await action_run_count(world))
    with pytest.raises(UnknownPlaybookError):
        await world.start("no-such-playbook")
    with pytest.raises(UnknownTicketError):
        await world.start("credential-stealer-response", ticket_id="SEC-INC-99999")
    with pytest.raises(PlaybookNotApplicableError):
        await world.start("credential-stealer-response", ticket_id=FW_REQ)
    with pytest.raises(PlaybookInputError, match="deviceId is required"):
        await world.start("credential-stealer-response", {"userId": "jmeier", "c2Ip": C2_IP})
    with pytest.raises(PlaybookInputError, match="unknown inputs: shell"):
        await world.start(
            "credential-stealer-response", {**CREDENTIAL_STEALER_INPUTS, "shell": "id"}
        )
    with pytest.raises(PlaybookInputError, match="deviceId must be of type entity_id"):
        await world.start(
            "credential-stealer-response", {**CREDENTIAL_STEALER_INPUTS, "deviceId": "a b"}
        )
    assert (await outbox_count(world), await action_run_count(world)) == before


async def test_the_same_key_starts_the_same_run_once(world: World) -> None:
    first = await world.start("blast-radius-check", {"deviceIds": SIX_DEVICES}, key="k-0000001")
    events = [e.id for e in await world.run_events(first)]
    second = await world.start("blast-radius-check", {"deviceIds": SIX_DEVICES}, key="k-0000001")
    assert second.id == first.id
    assert [e.id for e in await world.run_events(first)] == events
    assert len(await world.action_runs(first)) == 1
    other = await world.start("blast-radius-check", {"deviceIds": SIX_DEVICES}, key="k-0000002")
    assert other.id != first.id


async def test_a_run_on_another_version_cannot_resume(world: World) -> None:
    run = await world.start("blast-radius-check", {"deviceIds": SIX_DEVICES[:1]})
    newer = world.engine.library.get("blast-radius-check").model_copy(update={"version": 2})
    library = PlaybookLibrary([newer])
    engine = PlaybookEngine(world.service, world.sessions, library)
    with pytest.raises(PlaybookVersionError):
        await engine.advance(run.ref())


async def test_start_schedules_unfinished_runs(world: World) -> None:
    scheduled: list[str] = []

    async def schedule(ref: object) -> None:
        scheduled.append(getattr(ref, "id", ""))

    engine = PlaybookEngine(world.service, world.sessions, world.engine.library, schedule=schedule)
    run = await engine.start(
        INCIDENT,
        PlaybookStart(
            playbook_id="blast-radius-check",
            inputs={"deviceIds": SIX_DEVICES},
            idempotency_key="schedule-0001",
        ),
        started_by=STARTER,
    )
    assert scheduled == [run.id]


async def test_a_dual_approval_gate_needs_two_different_approvers(world: World) -> None:
    run = await world.start("gates")
    assert run.status is PlaybookRunStatus.WAITING_FOR_APPROVAL
    assert run.current_step_id == "dual"
    with pytest.raises(FourEyesViolationError):
        await world.approve_current(run, approver=STARTER)
    await world.approve_current(run, approver=APPROVER)
    with pytest.raises(FourEyesViolationError):
        await world.approve_current(run, approver=APPROVER)
    still = await world.engine.advance(run.ref())
    assert still.status is PlaybookRunStatus.WAITING_FOR_APPROVAL
    await world.approve_current(run, approver=SECOND_APPROVER)
    await world.drain()
    run = await world.drive(await world.engine.advance(run.ref()))
    assert run.status is PlaybookRunStatus.SUCCEEDED
    assert [c.action_id for c in world.fake.calls] == ["fake.collect_logs"]


async def test_a_rejected_step_ends_the_playbook(world: World) -> None:
    run = await world.start("blast-radius-check", {"deviceIds": SIX_DEVICES})
    step = next(s for s in run.steps if s.step_id == "isolate-many")
    assert step.action_run_id is not None
    await world.service.decide(
        UUID(step.action_run_id), approver_id=APPROVER, decision=ApprovalDecision.REJECT
    )
    run = await world.engine.advance(run.ref())
    assert run.status is PlaybookRunStatus.REJECTED
    assert status_of(run, "collect") == "pending"
    assert world.fake.calls == []
    last = (await world.run_events(run))[-1]
    assert last.event_type == "playbook.rejected"
    assert last.payload["object"] == "Blast radius check: Isolate the devices was rejected"
    await world.engine.advance(run.ref())
    assert (await world.run_events(run))[-1].id == last.id, "the end is recorded once"


async def test_a_failed_step_stops_the_playbook(world: World) -> None:
    world.fake.fail_with = PermissionError("HTTP 403")
    run = await world.drive(await world.start("blast-radius-check", {"deviceIds": [DEVICE]}))
    assert run.status is PlaybookRunStatus.FAILED
    assert run.current_step_id == "isolate-many"
    assert status_of(run, "collect") == "pending"
    assert (await world.run_events(run))[-1].event_type == "playbook.failed"


async def test_branches_follow_inputs_and_earlier_step_status(world: World) -> None:
    """Only the wipe of step "first" fails, and the run continues; the status condition
    then creates the escalation task."""
    world.fake.fail_with = PermissionError("HTTP 403")
    world.fake.fail_times = 1
    run = await world.start("branching", {"extraDevices": [DEVICE]})
    run = await world.drive(run)
    assert run.status is PlaybookRunStatus.SUCCEEDED
    assert status_of(run, "first") == "failed"
    assert status_of(run, "isolate-extra") == "succeeded"
    assert status_of(run, "no-extra") == "skipped"
    assert status_of(run, "escalate") == "succeeded"
    branches = {s.step_id: s.branch for s in run.steps if s.kind.value == "condition"}
    assert branches == {"by-input": "then", "by-status": "then"}
    conditions = [
        e.payload["branch"]
        for e in await world.run_events(run)
        if e.event_type == "playbook.condition_evaluated"
    ]
    assert conditions == ["then", "then"]


async def test_otherwise_branch_runs_without_extra_devices(world: World) -> None:
    run = await world.drive(await world.start("branching"))
    assert run.status is PlaybookRunStatus.SUCCEEDED
    assert status_of(run, "isolate-extra") == "skipped"
    assert status_of(run, "no-extra") == "succeeded"
    assert status_of(run, "escalate") == "skipped"
    assert all(s.status is not StepStatus.PENDING for s in run.steps)


async def test_overlay_starts_and_tracks_the_external_playbook(world: World) -> None:
    run = await world.start("overlay-phishing", {"sender": "billing@invoices-portal.example"})
    assert run.status is PlaybookRunStatus.RUNNING
    await world.drain()
    run = await world.engine.advance(run.ref())
    assert run.overlay is not None
    assert run.overlay.status is OverlayStatus.STARTED
    external_id = run.overlay.external_run_id
    assert external_id is not None
    assert world.soar.started[0].external_playbook_id == "pb-phishing-v3"
    assert world.soar.started[0].ticket_id == INCIDENT

    world.soar.set_status(external_id, OverlayStatus.RUNNING)
    assert (await world.engine.advance(run.ref())).status is PlaybookRunStatus.RUNNING
    world.soar.set_status(external_id, OverlayStatus.COMPLETED)
    done = await world.engine.advance(run.ref())
    assert done.status is PlaybookRunStatus.SUCCEEDED
    await world.engine.advance(run.ref())
    assert len(world.soar.started) == 1, "started once"

    statuses = [
        e.payload["overlayStatus"]
        for e in await world.run_events(run)
        if e.event_type == "playbook.overlay_status"
    ]
    assert statuses == ["started", "running", "completed"]


async def test_overlay_tracking_survives_an_outage_of_the_external_soar(world: World) -> None:
    run = await world.start("overlay-phishing", {"sender": "billing@invoices-portal.example"})
    await world.drain()
    run = await world.engine.advance(run.ref())
    assert run.overlay is not None
    external_id = run.overlay.external_run_id
    assert external_id is not None
    the_soar_forgets_the_run = world.soar.runs.pop
    the_soar_forgets_the_run(external_id)
    again = await world.engine.advance(run.ref())
    assert again.status is PlaybookRunStatus.RUNNING


async def test_overlay_without_its_connector_fails(world: World) -> None:
    preview = await world.engine.preview("overlay-unwired", INCIDENT, {}, requested_by=STARTER)
    assert preview.items[0].action_id == "soar.start_playbook"
    run = await world.start("overlay-unwired")
    assert run.status is PlaybookRunStatus.FAILED


def test_overlay_definitions_need_a_target() -> None:
    with pytest.raises(ValueError, match="overlay"):
        load_playbook("id: x-overlay\nversion: 1\ntitle: X\nappliesTo: [incident]\nmode: overlay\n")
