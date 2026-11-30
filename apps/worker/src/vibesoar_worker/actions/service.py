"""The action engine: request, approve and execute action runs (NFR-05, NFR-12, NFR-16).

Run lifecycle::

    request ──► waiting_for_approval ──approve(s)──► queued ──► running ──► succeeded
       │                │                              ▲  │                └► failed
       │                └──reject──► rejected          │  └─retryable error─┘ (until the
       └──────── (no approval needed) ─────────────────┘                     last attempt)

Idempotency: ``action_runs.idempotency_key`` is UNIQUE. A repeated request with the same
key returns the existing run, and only the transition ``queued -> running`` (a single
conditional UPDATE) lets a worker call the connector, so a run never executes twice
however often its job is delivered.

Connector versions (ADR 0018 CG16, CN-014): a run records the definition version of its
connector at request (``planned_connector_version``) and the version, implementation and
content hash that executed it; all ``NULL`` for a code connector. The events carry them
when they are set. Under ``notebooks`` an action with an Act notebook in PROD is planned
on that Act version (NB-050b; ``plannedConnectorChain`` in the ``requested`` event and
``connectorChain`` in the last one name the chain, ``<capability>--act-<source>-<action>``
or the connector id), and the approvals are re-checked against the Act version that
executes, which the execution is pinned to. A run on a ``testing`` work item reaches the
broker marked as such (``run_marks``), so a content connector refuses every write but a
dry run (CG14).
"""

import copy
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import UUID

import structlog
from pydantic import JsonValue, TypeAdapter
from sqlalchemy import exists, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ActionParams,
    ApprovalRule,
    ConnectorError,
    ConnectorRegistry,
    ConnectorRunner,
    ExecutionResult,
    RetryableConnectorError,
    RiskClassApprovalRule,
    SdkError,
    plan_run,
)
from vibesoar_connector_sdk.broker import run_marks
from vibesoar_contracts.actions import ActionRun, ActionRunCreate
from vibesoar_contracts.enums import ActionRunStatus, ApprovalDecision, ApprovalSubjectType
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db import models as db
from vibesoar_worker.actions.errors import (
    FourEyesViolationError,
    IdempotencyConflictError,
    InvalidReferenceError,
    InvalidRunStateError,
    RetryableActionError,
    RunNotFoundError,
)
from vibesoar_worker.connectors import (
    ExecutedVersion,
    ExecutionRecord,
    planned_version,
    recording_execution,
    shadow,
)

if TYPE_CHECKING:
    from vibesoar_worker.connectors.notebooks import ActAtExecution

log = structlog.get_logger("vibesoar.actions")

Defer = Callable[[UUID], Awaitable[None]]
Now = Callable[[], datetime]

APPROVAL_REQUIREMENT_RAISED = "approval_requirement_raised"
"""The run's error when the executing version needs more approvals than it got."""


_VERBS: dict[str, str] = {
    "approval_recorded": "approved",
    "approved": "approved",
    "rejected": "rejected",
    "succeeded": "ran",
    "failed": "could not run",
}
"""Event to verb of the activity note. ``requested`` is "requested approval for" or
"started" (see ``_verb``)."""


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class RequestOutcome:
    run: ActionRun
    created: bool
    """False when the idempotency key was already used: nothing new happened."""


def to_contract(row: db.ActionRun) -> ActionRun:
    return ActionRun.model_validate(
        {
            "id": str(row.id),
            "action_id": row.action_id,
            "ticket_id": row.ticket_id,
            "params": row.params,
            "dry_run": row.dry_run,
            "targets": list(row.targets),
            "status": row.status,
            "requested_by": row.requested_by,
            "approved_by": row.approved_by,
            "idempotency_key": row.idempotency_key,
            "result": row.result,
            "created_at": row.created_at,
            "finished_at": row.finished_at,
            "planned_connector_version": row.planned_connector_version,
            "connector_version": row.connector_version,
            "implementation": row.implementation,
            "planned_connector_chain": row.planned_connector_chain,
            "connector_chain": row.connector_chain,
        }
    )


def _versions(row: db.ActionRun) -> dict[str, JsonValue]:
    """The connector version fields of an event, only where the run has them (CG16)."""
    found: dict[str, JsonValue] = {}
    if row.planned_connector_version is not None:
        found["plannedConnectorVersion"] = row.planned_connector_version
    if row.planned_connector_chain is not None:
        found["plannedConnectorChain"] = row.planned_connector_chain
    if row.connector_chain is not None:
        found["connectorChain"] = row.connector_chain
    if row.connector_version is not None:
        found["connectorVersion"] = row.connector_version
    if row.implementation is not None:
        found["implementation"] = row.implementation.value
    if row.content_sha256 is not None:
        found["contentSha256"] = row.content_sha256
    return found


class ActionService:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        registry: ConnectorRegistry,
        *,
        defer: Defer,
        rule: ApprovalRule | None = None,
        now: Now = _utcnow,
    ) -> None:
        self._sessions = sessions
        self.registry = registry
        self._defer = defer
        self._rule: ApprovalRule = rule if rule is not None else RiskClassApprovalRule()
        self._now = now

    @staticmethod
    def _verb(event: str, row: db.ActionRun) -> str:
        if event == "requested":
            waiting = row.status is ActionRunStatus.WAITING_FOR_APPROVAL
            return "requested approval for" if waiting else "started"
        return _VERBS.get(event, event.replace("_", " "))

    def _describe(self, action_id: str) -> tuple[str, str]:
        """The action's title and its connector id, or the id and ``vibesoar``."""
        if action_id in self.registry.catalog:
            spec = self.registry.catalog.get(action_id)
            return spec.title, spec.connector_id
        return action_id, "vibesoar"

    def _redact(self, text: str) -> str:
        return self.registry.redactor.redact_text(text)[:1000]

    def _emit(
        self,
        session: AsyncSession,
        row: db.ActionRun,
        event: str,
        actor_id: str | None,
        extra: dict[str, JsonValue] | None = None,
    ) -> None:
        """One outbox event per state change; activity and audit writers consume it.

        ``verb``, ``object`` and ``via`` make the activity note read as a sentence, for
        example "A. Vogel requested approval for Isolate device via Defender Endpoint".
        """
        title, via = self._describe(row.action_id)
        subject = f"a dry run of {title}" if row.dry_run else title
        step = (extra or {}).get("step")
        if event in {"approval_recorded", "approved", "rejected"} and isinstance(step, int):
            subject = f"{subject} (step {step})"
        payload: dict[str, JsonValue] = {
            "ticketId": row.ticket_id,
            "actionId": row.action_id,
            "status": row.status.value,
            "dryRun": row.dry_run,
            "targets": list(row.targets),
            "verb": self._verb(event, row),
            "object": subject[:500],
            "via": via,
            **_versions(row),
        }
        payload.update(extra or {})
        session.add(
            db.OutboxEvent(
                event_type=f"action_run.{event}",
                aggregate_type="action_run",
                aggregate_id=str(row.id),
                actor_id=actor_id,
                payload=dict(payload),
            )
        )

    async def request_run(
        self, ticket_id: str, request: ActionRunCreate, *, requested_by: str
    ) -> RequestOutcome:
        """Validate and store a run. Raises SDK errors for unknown actions or bad params.

        Under ``notebooks`` the run records the PROD Act version that executes it (NB-050b).
        A queued run is deferred also for a duplicate request: re-deferring is safe (the
        queueing lock and the ``queued -> running`` claim), and it heals a deferral lost in
        a crash."""
        plan = plan_run(self.registry.catalog, self._rule, request)
        params: dict[str, object] = plan.params.model_dump(mode="json")
        async with self._sessions() as session:
            try:
                async with session.begin():
                    planned = await planned_version(session, plan.spec.connector_id, plan.spec.id)
                    row = (
                        await session.scalars(
                            insert(db.ActionRun)
                            .values(
                                action_id=plan.spec.id,
                                ticket_id=ticket_id,
                                params=params,
                                dry_run=plan.dry_run,
                                targets=list(plan.targets),
                                status=plan.initial_status,
                                requested_by=requested_by,
                                idempotency_key=request.idempotency_key,
                                created_at=self._now(),
                                planned_connector_version=(
                                    planned.version if planned is not None else None
                                ),
                                planned_connector_chain=(
                                    planned.chain if planned is not None else None
                                ),
                            )
                            .on_conflict_do_nothing(index_elements=["idempotency_key"])
                            .returning(db.ActionRun)
                        )
                    ).one_or_none()
                    if row is None:
                        existing = await self._existing(session, request.idempotency_key)
                        same = (
                            existing.action_id == plan.spec.id
                            and existing.ticket_id == ticket_id
                            and existing.requested_by == requested_by
                            and existing.dry_run == plan.dry_run
                            and existing.params == params
                        )
                        if not same:
                            msg = "idempotency key already used for a different request"
                            raise IdempotencyConflictError(msg)
                        outcome = RequestOutcome(to_contract(existing), created=False)
                    else:
                        for step in range(1, plan.approval.approvals_needed + 1):
                            session.add(
                                db.Approval(
                                    subject_type=ApprovalSubjectType.ACTION_RUN,
                                    subject_id=str(row.id),
                                    step=step,
                                    requested_by=requested_by,
                                )
                            )
                        self._emit(
                            session,
                            row,
                            "requested",
                            requested_by,
                            {
                                "approvalsNeeded": plan.approval.approvals_needed,
                                "approvalReasons": list(plan.approval.reasons),
                            },
                        )
                        outcome = RequestOutcome(to_contract(row), created=True)
            except IntegrityError:
                msg = "ticket or requesting user does not exist"
                raise InvalidReferenceError(msg) from None
        log.info(
            "action_run.requested" if outcome.created else "action_run.duplicate_request",
            run_id=outcome.run.id,
            action_id=outcome.run.action_id,
            status=outcome.run.status.value,
        )
        if outcome.run.status is ActionRunStatus.QUEUED:
            await self._defer(UUID(outcome.run.id))
        return outcome

    async def _existing(self, session: AsyncSession, key: str) -> db.ActionRun:
        row = (
            await session.scalars(select(db.ActionRun).where(db.ActionRun.idempotency_key == key))
        ).one()
        return row

    async def get_run(self, run_id: UUID) -> ActionRun:
        async with self._sessions() as session:
            row = await session.get(db.ActionRun, run_id)
            if row is None:
                raise RunNotFoundError(str(run_id))
            return to_contract(row)

    async def decide(
        self, run_id: UUID, *, approver_id: str, decision: ApprovalDecision, note: str = ""
    ) -> ActionRun:
        """Record one approval step. The last approval queues the run; a rejection ends it."""
        async with self._sessions() as session, session.begin():
            row = await session.get(db.ActionRun, run_id, with_for_update=True)
            if row is None:
                raise RunNotFoundError(str(run_id))
            if row.status is not ActionRunStatus.WAITING_FOR_APPROVAL:
                msg = f"run is {row.status.value}, not waiting_for_approval"
                raise InvalidRunStateError(msg)
            if approver_id == row.requested_by:
                msg = "the requester cannot approve their own run"
                raise FourEyesViolationError(msg)
            approvals = (
                await session.scalars(
                    select(db.Approval)
                    .where(
                        db.Approval.subject_type == ApprovalSubjectType.ACTION_RUN,
                        db.Approval.subject_id == str(run_id),
                    )
                    .order_by(db.Approval.step)
                    .with_for_update()
                )
            ).all()
            if any(a.approver_id == approver_id for a in approvals):
                msg = "each approval step needs a different approver"
                raise FourEyesViolationError(msg)
            pending = next((a for a in approvals if a.decision is None), None)
            if pending is None:
                msg = "no pending approval step"
                raise InvalidRunStateError(msg)
            now = self._now()
            pending.decision = decision
            pending.approver_id = approver_id
            pending.decided_at = now
            pending.note = note
            if decision is ApprovalDecision.REJECT:
                row.status = ActionRunStatus.REJECTED
                row.finished_at = now
                event = "rejected"
            elif all(a.decision is ApprovalDecision.APPROVE for a in approvals):
                row.status = ActionRunStatus.QUEUED
                row.approved_by = approver_id
                event = "approved"
            else:
                event = "approval_recorded"
            self._emit(session, row, event, approver_id, {"step": pending.step})
            run = to_contract(row)
        log.info(f"action_run.{event}", run_id=run.id, action_id=run.action_id)
        if run.status is ActionRunStatus.QUEUED:
            await self._defer(run_id)
        return run

    async def execute_run(self, run_id: UUID, *, final_attempt: bool) -> ActionRunStatus:
        """Called by the queue task. Executes at most once per run.

        Raises ``RetryableActionError`` for a transient failure unless ``final_attempt``;
        the run is then back in ``queued`` for the next attempt. Any other exception is an
        engine bug, and it fails the run rather than leave it in ``running``.

        The connector notebook helpers are imported in the body: the notebook runtime
        imports the kernels, which import this module. Under ``notebooks`` the PROD Act
        version that executes the run is looked up once; the re-check uses it, and the
        execution is pinned to it (NB-050b). Plan shadow (CN-021, K7): a candidate in TEST
        renders its requests for this run, never sends them; it never raises and never
        changes the run.
        """
        claimed = await self._claim(run_id)
        if isinstance(claimed, ActionRunStatus):
            log.info("action_run.skipped", run_id=str(run_id), status=claimed.value)
            return claimed
        action_id, raw_params, dry_run, key, testing = claimed
        from vibesoar_worker.connectors.notebooks import act_at_execution, executing_act

        log.info("action_run.started", run_id=str(run_id), action_id=action_id)
        record = ExecutionRecord()
        try:
            spec, runner = self.registry.runner_for_action(action_id)
            params = spec.parse_params(_json_object(raw_params))
            at = await act_at_execution(spec.connector_id, action_id)
            raised = await self._requirement_raised(run_id, runner, action_id, params, dry_run, at)
            if raised:
                return await self._finish(
                    run_id, ActionRunStatus.FAILED, {"error": APPROVAL_REQUIREMENT_RAISED}
                )
            shadow.observe_action(spec.connector_id, action_id, params)
            with run_marks(testing=testing), recording_execution(record), executing_act(at):
                result = await runner.execute(spec, params, dry_run=dry_run, idempotency_key=key)
        except RetryableConnectorError as error:
            message = self._redact(str(error))
            if not final_attempt:
                await self._requeue(run_id, message)
                raise RetryableActionError(message) from None
            return await self._finish(
                run_id, ActionRunStatus.FAILED, {"error": message}, record.executed
            )
        except (ConnectorError, SdkError) as error:
            message = self._redact(str(error))
            return await self._finish(
                run_id, ActionRunStatus.FAILED, {"error": message}, record.executed
            )
        except Exception as error:
            message = f"unexpected {type(error).__name__}"
            return await self._finish(
                run_id, ActionRunStatus.FAILED, {"error": message}, record.executed
            )
        found = _result_json(result)
        self._after_action(spec.connector_id, action_id, params, dry_run, found)
        return await self._finish(run_id, ActionRunStatus.SUCCEEDED, found, record.executed)

    def _after_action(
        self,
        connector_id: str,
        action_id: str,
        params: ActionParams,
        dry_run: bool,
        result: dict[str, JsonValue],
    ) -> None:
        """Plan shadow of an Act notebook in script form (NB-050, ND9): the candidate runs
        in the action sandbox on PROD's **redacted** result, in a background task; its
        requests are rendered, never sent. Never raises, never waits, never changes the
        run's result (a copy is redacted for the shadow)."""
        try:
            redacted = self.registry.redactor.redact_object(copy.deepcopy(result))
            shadow.after_action(connector_id, action_id, params, dry_run=dry_run, result=redacted)
        except Exception as error:
            log.warning("action_run.plan_shadow_failed", error_type=type(error).__name__)

    async def _requirement_raised(
        self,
        run_id: UUID,
        runner: ConnectorRunner,
        action_id: str,
        params: ActionParams,
        dry_run: bool,
        at: "ActAtExecution | None" = None,
    ) -> bool:
        """CG11, CN-T12: the version that executes may need more approvals than the run
        got (a promotion raised the risk class or lowered the blast radius after the
        request). Then the run is not executed; a new request is planned on the version
        in force (CN-040 security review).

        Under ``notebooks`` with an Act notebook in PROD for the action (``at``), the
        executing version is that Act version, never the base connector (NB-050b); when
        that version is unavailable there is nothing to re-check, and execute refuses the
        run. An action the connector does not know is not re-checked either: the connector
        refuses it itself, with its own error."""
        if at is not None and at.found is not None:
            executing = at.spec
        else:
            executing = await runner.action_spec(action_id)
        if executing is None:
            return False
        needed = self._rule.requirement(executing, params, dry_run=dry_run).approvals_needed
        if needed == 0:
            return False
        async with self._sessions() as session:
            approved = await session.scalar(
                select(func.count())
                .select_from(db.Approval)
                .where(
                    db.Approval.subject_type == ApprovalSubjectType.ACTION_RUN,
                    db.Approval.subject_id == str(run_id),
                    db.Approval.decision == ApprovalDecision.APPROVE,
                )
            )
        if (approved or 0) >= needed:
            return False
        log.warning(
            "action_run.approval_requirement_raised",
            run_id=str(run_id),
            action_id=action_id,
            needed=needed,
            approved=approved or 0,
        )
        return True

    async def _claim(
        self, run_id: UUID
    ) -> tuple[str, dict[str, object], bool, str, bool] | ActionRunStatus:
        """``queued -> running`` in one conditional UPDATE, or the current status."""
        async with self._sessions() as session, session.begin():
            claimed = (
                await session.scalars(
                    update(db.ActionRun)
                    .where(
                        db.ActionRun.id == run_id,
                        db.ActionRun.status == ActionRunStatus.QUEUED,
                    )
                    .values(status=ActionRunStatus.RUNNING)
                    .returning(db.ActionRun),
                    execution_options={"synchronize_session": False},
                )
            ).one_or_none()
            if claimed is not None:
                testing = await session.scalar(
                    select(
                        exists().where(
                            db.TicketTag.ticket_id == claimed.ticket_id,
                            db.TicketTag.tag_id == TESTING_TAG,
                        )
                    )
                )
                return (
                    claimed.action_id,
                    dict(claimed.params),
                    claimed.dry_run,
                    claimed.idempotency_key,
                    bool(testing),
                )
            current = await session.get(db.ActionRun, run_id)
            if current is None:
                raise RunNotFoundError(str(run_id))
            return current.status

    async def _requeue(self, run_id: UUID, message: str) -> None:
        async with self._sessions() as session, session.begin():
            await session.execute(
                update(db.ActionRun)
                .where(db.ActionRun.id == run_id, db.ActionRun.status == ActionRunStatus.RUNNING)
                .values(status=ActionRunStatus.QUEUED, result={"lastError": message}),
                execution_options={"synchronize_session": False},
            )
        log.warning("action_run.retry_scheduled", run_id=str(run_id), error=message)

    async def _finish(
        self,
        run_id: UUID,
        status: ActionRunStatus,
        result: dict[str, JsonValue],
        executed: ExecutedVersion | None = None,
    ) -> ActionRunStatus:
        """Store the redacted result and emit the final event.

        The chain recorded is the executing version's: an Act notebook's (NB-050b) or the
        connector definition's. A connector that names its outcome says so in the note
        (AN-034): a sighting is "published" only after a read-back, else "not confirmed".
        """
        redacted = self.registry.redactor.redact_object(result)
        async with self._sessions() as session, session.begin():
            row = await session.get(db.ActionRun, run_id, with_for_update=True)
            if row is None:
                raise RunNotFoundError(str(run_id))
            row.status = status
            row.result = dict(redacted)
            row.finished_at = self._now()
            if executed is not None:
                row.connector_version = executed.version.version
                row.implementation = executed.implementation
                row.content_sha256 = executed.version.content_sha256
                row.connector_chain = executed.version.connector_id
            extra: dict[str, JsonValue] = {}
            if status is ActionRunStatus.FAILED:
                extra["error"] = redacted.get("error")
            outcome = _note_outcome(redacted) if status is ActionRunStatus.SUCCEEDED else None
            if outcome is not None:
                title, _ = self._describe(row.action_id)
                extra["outcome"] = outcome
                extra["object"] = f"{title}: {outcome.replace('_', ' ')}"[:500]
            self._emit(session, row, status.value, None, extra)
        if status is ActionRunStatus.FAILED:
            log.warning("action_run.failed", run_id=str(run_id), error=redacted.get("error"))
        else:
            log.info("action_run.succeeded", run_id=str(run_id))
        return status


_JSON_OBJECT: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])
_OUTCOME = re.compile(r"^[a-z][a-z_]{0,31}$")


def _note_outcome(result: Mapping[str, JsonValue]) -> str | None:
    """``data.outcome`` of a successful result when it is a short slug (``published``,
    ``not_confirmed``), else ``None``: never free text of a product."""
    data = result.get("data")
    outcome = data.get("outcome") if isinstance(data, dict) else None
    return outcome if isinstance(outcome, str) and _OUTCOME.fullmatch(outcome) else None


def _json_object(value: dict[str, object]) -> dict[str, JsonValue]:
    return _JSON_OBJECT.validate_python(value)


def _result_json(result: ExecutionResult) -> dict[str, JsonValue]:
    return _json_object(result.model_dump(mode="json"))
