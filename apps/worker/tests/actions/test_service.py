import asyncio
import json
import logging
import uuid
from dataclasses import dataclass, field
from uuid import UUID

import pytest
import structlog
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ConnectorRegistry,
    DevFileSecretsProvider,
    DryRunNotSupportedError,
    InvalidParamsError,
    PermanentConnectorError,
    UnknownActionError,
)
from vibesoar_connector_sdk.models import ConnectorDescription
from vibesoar_connector_sdk.testing import FakeConnector
from vibesoar_contracts.actions import ActionRun, ActionRunCreate
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import (
    ActionRunStatus,
    ApprovalDecision,
    ApprovalSubjectType,
    RiskClass,
)
from vibesoar_db import models as db
from vibesoar_worker.actions import (
    ActionService,
    FourEyesViolationError,
    IdempotencyConflictError,
    InvalidReferenceError,
    InvalidRunStateError,
    RetryableActionError,
    RunNotFoundError,
)

REQUESTER = "smoke-analyst"
APPROVER = "smoke-approver"
SECOND_APPROVER = "smoke-approver-two"
TICKET = "SEC-INC-0001"


@dataclass
class Harness:
    service: ActionService
    connector: FakeConnector
    sessions: async_sessionmaker[AsyncSession]
    deferred: list[UUID] = field(default_factory=list)

    async def request(
        self,
        action_id: str,
        params: dict[str, JsonValue] | None = None,
        *,
        dry_run: bool = False,
        key: str | None = None,
        requested_by: str = REQUESTER,
        ticket_id: str = TICKET,
    ) -> ActionRun:
        outcome = await self.service.request_run(
            ticket_id,
            ActionRunCreate(
                action_id=action_id,
                params=params or {},
                dry_run=dry_run,
                idempotency_key=key or f"test-{uuid.uuid4()}",
            ),
            requested_by=requested_by,
        )
        return outcome.run

    async def execute(self, run: ActionRun, *, final_attempt: bool = False) -> ActionRunStatus:
        return await self.service.execute_run(UUID(run.id), final_attempt=final_attempt)

    async def events(self, run: ActionRun) -> list[db.OutboxEvent]:
        async with self.sessions() as session:
            rows = await session.scalars(
                select(db.OutboxEvent)
                .where(db.OutboxEvent.aggregate_id == run.id)
                .order_by(db.OutboxEvent.id)
            )
            return list(rows)


@pytest.fixture
async def harness(
    sessions: async_sessionmaker[AsyncSession], provider: DevFileSecretsProvider
) -> Harness:
    connector = FakeConnector(secrets=provider)
    registry = ConnectorRegistry(redactor=provider.redactor)
    await registry.register(connector)
    deferred: list[UUID] = []

    async def defer(run_id: UUID) -> None:
        deferred.append(run_id)

    service = ActionService(sessions, registry, defer=defer)
    return Harness(service, connector, sessions, deferred)


def devices(n: int) -> dict[str, JsonValue]:
    return {"deviceIds": [f"device:laptop-zh-{i:04d}" for i in range(n)]}


async def test_low_risk_run_is_queued_executed_and_recorded(harness: Harness) -> None:
    run = await harness.request("fake.isolate_device", devices(2))

    assert run.status is ActionRunStatus.QUEUED
    assert run.targets == ["device:laptop-zh-0000", "device:laptop-zh-0001"]
    assert harness.deferred == [UUID(run.id)]

    assert await harness.execute(run) is ActionRunStatus.SUCCEEDED
    done = await harness.service.get_run(UUID(run.id))
    assert done.status is ActionRunStatus.SUCCEEDED
    assert done.finished_at is not None
    assert done.result is not None
    assert done.result["targets"] == run.targets
    assert harness.connector.calls[0].idempotency_key == run.idempotency_key
    assert [e.event_type for e in await harness.events(run)] == [
        "action_run.requested",
        "action_run.succeeded",
    ]


async def test_same_idempotency_key_never_executes_twice(harness: Harness) -> None:
    """Acceptance: the same idempotency key never executes twice. The job may be delivered
    several times, also concurrently; skipped deliveries report the status they found
    (running or already succeeded)."""
    key = f"test-{uuid.uuid4()}"
    first = await harness.request("fake.isolate_device", devices(1), key=key)
    again = await harness.request("fake.isolate_device", devices(1), key=key)
    assert again.id == first.id

    statuses = await asyncio.gather(*(harness.execute(first) for _ in range(3)))
    after = await harness.request("fake.isolate_device", devices(1), key=key)
    assert await harness.execute(after) is ActionRunStatus.SUCCEEDED

    assert len(harness.connector.calls) == 1
    assert set(statuses) <= {ActionRunStatus.RUNNING, ActionRunStatus.SUCCEEDED}
    assert after.id == first.id
    async with harness.sessions() as session:
        count = await session.scalar(
            text("SELECT count(*) FROM action_runs WHERE idempotency_key = :k"), {"k": key}
        )
    assert count == 1
    assert len([e for e in await harness.events(first) if e.event_type.endswith("requested")]) == 1


async def test_concurrent_requests_with_one_key_create_one_run(harness: Harness) -> None:
    key = f"test-{uuid.uuid4()}"
    runs = await asyncio.gather(
        *(harness.request("fake.isolate_device", devices(1), key=key) for _ in range(5))
    )
    assert len({run.id for run in runs}) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"params": devices(2)},
        {"action_id": "fake.collect_logs", "params": {}},
        {"requested_by": APPROVER},
        {"dry_run": True},
    ],
)
async def test_reused_key_with_a_different_request_is_rejected(
    harness: Harness, change: dict[str, JsonValue]
) -> None:
    key = f"test-{uuid.uuid4()}"
    await harness.request("fake.isolate_device", devices(1), key=key)
    action_id = change.get("action_id", "fake.isolate_device")
    params = change.get("params", devices(1))
    requested_by = change.get("requested_by", REQUESTER)
    assert isinstance(action_id, str)
    assert isinstance(params, dict)
    assert isinstance(requested_by, str)
    with pytest.raises(IdempotencyConflictError):
        await harness.request(
            action_id,
            params,
            key=key,
            requested_by=requested_by,
            dry_run=change.get("dry_run") is True,
        )


async def test_high_risk_waits_for_approval_and_requester_cannot_approve(
    harness: Harness,
) -> None:
    run = await harness.request("fake.disable_account")
    assert run.status is ActionRunStatus.WAITING_FOR_APPROVAL
    assert harness.deferred == []

    status_after_a_stray_job = await harness.execute(run)
    assert status_after_a_stray_job is ActionRunStatus.WAITING_FOR_APPROVAL
    assert harness.connector.calls == []

    with pytest.raises(FourEyesViolationError):
        await harness.service.decide(
            UUID(run.id), approver_id=REQUESTER, decision=ApprovalDecision.APPROVE
        )

    approved = await harness.service.decide(
        UUID(run.id), approver_id=APPROVER, decision=ApprovalDecision.APPROVE, note="ok"
    )
    assert approved.status is ActionRunStatus.QUEUED
    assert approved.approved_by == APPROVER
    assert harness.deferred == [UUID(run.id)]
    assert await harness.execute(run) is ActionRunStatus.SUCCEEDED

    async with harness.sessions() as session:
        approvals = list(
            await session.scalars(
                select(db.Approval).where(
                    db.Approval.subject_type == ApprovalSubjectType.ACTION_RUN,
                    db.Approval.subject_id == run.id,
                )
            )
        )
    assert [(a.step, a.approver_id, a.decision) for a in approvals] == [
        (1, APPROVER, ApprovalDecision.APPROVE)
    ]
    assert [e.event_type for e in await harness.events(run)] == [
        "action_run.requested",
        "action_run.approved",
        "action_run.succeeded",
    ]


@dataclass
class RaisedRisk(FakeConnector):
    """A connector whose active version raises an action's risk class after a request
    was planned (a promoted content version, CG11)."""

    raised: dict[str, RiskClass] = field(default_factory=dict)

    async def describe(self) -> ConnectorDescription:
        found = await super().describe()
        actions = [
            a.model_copy(update={"risk_class": self.raised.get(a.id, a.risk_class)})
            for a in found.actions
        ]
        return found.model_copy(update={"actions": actions})


async def test_a_risk_raised_after_the_request_needs_the_stricter_approvals(
    sessions: async_sessionmaker[AsyncSession], provider: DevFileSecretsProvider
) -> None:
    """CN-040 security review (CG11, CN-T12): planned as high (one approval), executed
    under a version that makes it critical (two): it is not executed. The same
    requirement as planned executes as before."""
    connector = RaisedRisk(secrets=provider)
    registry = ConnectorRegistry(redactor=provider.redactor)
    await registry.register(connector)

    async def defer(run_id: UUID) -> None:
        return None

    harness = Harness(ActionService(sessions, registry, defer=defer), connector, sessions)
    run = await harness.request("fake.disable_account")
    assert run.status is ActionRunStatus.WAITING_FOR_APPROVAL
    await harness.service.decide(
        UUID(run.id), approver_id=APPROVER, decision=ApprovalDecision.APPROVE
    )
    connector.raised["fake.disable_account"] = RiskClass.CRITICAL
    assert await harness.execute(run) is ActionRunStatus.FAILED
    assert connector.calls == []
    failed = await harness.service.get_run(UUID(run.id))
    assert failed.result == {"error": "approval_requirement_raised"}
    connector.raised.clear()
    again = await harness.request("fake.disable_account")
    await harness.service.decide(
        UUID(again.id), approver_id=APPROVER, decision=ApprovalDecision.APPROVE
    )
    assert await harness.execute(again) is ActionRunStatus.SUCCEEDED


async def test_critical_needs_two_different_approvers(harness: Harness) -> None:
    run = await harness.request("fake.wipe_device", devices(1))
    run_id = UUID(run.id)

    first = await harness.service.decide(
        run_id, approver_id=APPROVER, decision=ApprovalDecision.APPROVE
    )
    assert first.status is ActionRunStatus.WAITING_FOR_APPROVAL
    with pytest.raises(FourEyesViolationError):
        await harness.service.decide(
            run_id, approver_id=APPROVER, decision=ApprovalDecision.APPROVE
        )
    second = await harness.service.decide(
        run_id, approver_id=SECOND_APPROVER, decision=ApprovalDecision.APPROVE
    )
    assert second.status is ActionRunStatus.QUEUED
    with pytest.raises(InvalidRunStateError):
        await harness.service.decide(
            run_id, approver_id=SECOND_APPROVER, decision=ApprovalDecision.APPROVE
        )


async def test_rejected_run_never_executes(harness: Harness) -> None:
    run = await harness.request("fake.disable_account")
    rejected = await harness.service.decide(
        UUID(run.id), approver_id=APPROVER, decision=ApprovalDecision.REJECT, note="no"
    )
    assert rejected.status is ActionRunStatus.REJECTED
    assert rejected.finished_at is not None
    assert await harness.execute(run) is ActionRunStatus.REJECTED
    assert harness.connector.calls == []
    assert harness.deferred == []


async def test_blast_radius_above_limit_waits_for_approval(harness: Harness) -> None:
    """NFR-16: at most five devices isolated per run without approval."""
    within = await harness.request("fake.isolate_device", devices(5))
    above = await harness.request("fake.isolate_device", devices(6))
    assert within.status is ActionRunStatus.QUEUED
    assert above.status is ActionRunStatus.WAITING_FOR_APPROVAL
    requested = (await harness.events(above))[0]
    assert requested.payload["approvalsNeeded"] == 1


async def test_dry_run_runs_without_approval_and_says_so(harness: Harness) -> None:
    run = await harness.request("fake.wipe_device", devices(3), dry_run=True)
    assert run.status is ActionRunStatus.QUEUED
    assert await harness.execute(run) is ActionRunStatus.SUCCEEDED
    assert harness.connector.calls[0].dry_run is True
    done = await harness.service.get_run(UUID(run.id))
    assert done.dry_run
    assert done.result is not None
    assert done.result["dryRun"] is True


async def test_invalid_requests_are_rejected_before_storage(harness: Harness) -> None:
    with pytest.raises(UnknownActionError):
        await harness.request("fake.unknown")
    with pytest.raises(InvalidParamsError):
        await harness.request("fake.isolate_device", {"deviceIds": []})
    with pytest.raises(DryRunNotSupportedError):
        await harness.request("fake.collect_logs", dry_run=True)
    with pytest.raises(InvalidReferenceError):
        await harness.request("fake.collect_logs", ticket_id="SEC-INC-9999")
    with pytest.raises(InvalidReferenceError):
        await harness.request("fake.collect_logs", requested_by="nobody")


async def test_unknown_run(harness: Harness) -> None:
    missing = uuid.uuid4()
    with pytest.raises(RunNotFoundError):
        await harness.service.get_run(missing)
    with pytest.raises(RunNotFoundError):
        await harness.service.decide(
            missing, approver_id=APPROVER, decision=ApprovalDecision.APPROVE
        )
    with pytest.raises(RunNotFoundError):
        await harness.service.execute_run(missing, final_attempt=False)


async def test_decide_on_a_queued_run_is_rejected(harness: Harness) -> None:
    run = await harness.request("fake.collect_logs")
    with pytest.raises(InvalidRunStateError):
        await harness.service.decide(
            UUID(run.id), approver_id=APPROVER, decision=ApprovalDecision.APPROVE
        )


async def test_transient_failure_requeues_until_the_last_attempt(harness: Harness) -> None:
    harness.connector.fail_with = ConnectionError("503")
    harness.connector.fail_times = 1
    run = await harness.request("fake.collect_logs")

    with pytest.raises(RetryableActionError):
        await harness.execute(run)
    requeued = await harness.service.get_run(UUID(run.id))
    assert requeued.status is ActionRunStatus.QUEUED
    assert requeued.result is not None
    assert "lastError" in requeued.result

    assert await harness.execute(run) is ActionRunStatus.SUCCEEDED
    assert len(harness.connector.calls) == 1


async def test_final_attempt_marks_the_run_failed(harness: Harness) -> None:
    harness.connector.fail_with = ConnectionError("503")
    run = await harness.request("fake.collect_logs")
    assert await harness.execute(run, final_attempt=True) is ActionRunStatus.FAILED
    failed = await harness.service.get_run(UUID(run.id))
    assert failed.result is not None
    assert "fake-edr" in str(failed.result["error"])
    assert [e.event_type for e in await harness.events(run)][-1] == "action_run.failed"


async def test_timeout_is_retryable(harness: Harness) -> None:
    past_the_one_second_isolate_timeout = 2.0
    harness.connector.delay_seconds = past_the_one_second_isolate_timeout
    run = await harness.request("fake.isolate_device", devices(1))
    with pytest.raises(RetryableActionError, match="timed out"):
        await harness.execute(run)


async def test_permanent_failure_fails_without_retry(harness: Harness) -> None:
    harness.connector.fail_with = PermanentConnectorError("device not managed")
    run = await harness.request("fake.collect_logs")
    assert await harness.execute(run) is ActionRunStatus.FAILED


async def test_credentials_never_reach_results_logs_db_or_api(
    harness: Harness, token: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Acceptance: connector credentials never appear in action results, logs or API responses."""
    caplog.set_level(logging.DEBUG)
    harness.connector.leak_secret = True

    with structlog.testing.capture_logs() as logs:
        ok = await harness.request("fake.isolate_device", devices(1))
        await harness.execute(ok)
        harness.connector.fail_with = ConnectionError("upstream said no")
        retry = await harness.request("fake.collect_logs")
        with pytest.raises(RetryableActionError) as info:
            await harness.execute(retry)
        await harness.execute(retry, final_attempt=True)
        harness.connector.fail_with = PermanentConnectorError("refused")
        permanent = await harness.request("fake.collect_logs")
        await harness.execute(permanent)

    assert token not in str(info.value)
    assert token not in json.dumps(logs, default=str)
    assert token not in caplog.text
    api_responses = [
        (await harness.service.get_run(UUID(run.id))).model_dump_json()
        for run in (ok, retry, permanent)
    ]
    assert all(token not in body for body in api_responses)
    assert "[redacted]" in api_responses[0]
    statuses = json.dumps([s.model_dump(mode="json") for s in harness.service.registry.statuses()])
    assert token not in statuses

    async with harness.sessions() as session:
        dump = await session.scalar(
            text(
                "SELECT string_agg(t::text, ' ') FROM ("
                " SELECT row_to_json(a) AS t FROM action_runs a"
                " UNION ALL SELECT row_to_json(o) FROM outbox o) rows"
            )
        )
    assert dump is not None
    assert token not in dump


async def test_events_carry_the_sentence_for_the_activity_note(harness: Harness) -> None:
    """verb, object and via let the activity note read "X started Isolate device via ..."."""
    queued = await harness.request("fake.isolate_device", devices(1))
    waiting = await harness.request("fake.isolate_device", devices(6))
    dry = await harness.request("fake.wipe_device", devices(1), dry_run=True)
    await harness.execute(queued)

    started, succeeded = await harness.events(queued)
    [requested] = await harness.events(waiting)
    [dry_requested] = await harness.events(dry)
    sentence = [
        (e.payload["verb"], e.payload["object"], e.payload["via"])
        for e in (started, succeeded, requested, dry_requested)
    ]
    assert sentence == [
        ("started", "Isolate device", "fake-edr"),
        ("ran", "Isolate device", "fake-edr"),
        ("requested approval for", "Isolate device", "fake-edr"),
        ("started", "a dry run of Wipe device", "fake-edr"),
    ]
    assert succeeded.actor_id is None
