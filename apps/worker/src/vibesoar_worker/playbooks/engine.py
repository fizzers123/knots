"""The playbook engine: preview (dry run), start and advance runs (NFR-05, NFR-12, NFR-16).

Every step that changes something is an action run of the action engine
(``ActionService``): connector actions, approval gates and child tasks alike. So every
step gets the idempotency key ``pb:<runId>:<stepId>``, the approval gate (risk class and
blast-radius limit), four-eyes on approval and one outbox event per state change.

A run keeps no state of its own. ``advance(ref)`` walks the steps in order and asks the
action engine for each step's run with the step's key: an existing run is returned as it
is, a missing one is requested. The walk stops at the first step that is not finished
(waiting for approval, queued, running) or that failed. Calling ``advance`` again is
always safe, which is what the queue task does until the run is finished.

**Configuration (FT-031, ADR 0025 S6).** ``preview`` and ``start`` first resolve the
playbook's configuration in force (``configuration.resolve``: the ``response`` version,
its hash and this playbook's values) and refuse with ``PlaybookConfigError`` and a reason
code when it is missing, invalid, outside its bounds, written for another version, or the
domain is unavailable; no step starts. ``{{ config.<name> }}`` renders from it. A run keeps
the configuration it started with (``PlaybookRunRef.configuration``). Three keys have a
meaning in code: a step's ``blastRadius`` lowers its limit to the smallest of the
catalog's, the action kind's ceiling and the configured value (above it, at least one
approval, as the catalog's limit); ``approvalFromRisk`` adds a human gate (the
``playbook.approval_gate`` action, key ``pb:<runId>:<stepId>:gate``) before every action
step at or above that risk; ``excludedServiceTiers`` refuses targets that are hosts of
those inventory tiers.
"""

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Literal
from uuid import uuid5

import structlog
from pydantic import JsonValue, TypeAdapter
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ApprovalRule,
    ConnectorError,
    RiskClassApprovalRule,
    SdkError,
    plan_run,
)
from vibesoar_contracts.actions import ActionRun, ActionRunCreate
from vibesoar_contracts.connector_content import risk_rank
from vibesoar_contracts.enums import ActionRunStatus, RiskClass
from vibesoar_contracts.playbooks import (
    ActionStep,
    ApprovalGateStep,
    ChildTaskStep,
    ConditionStep,
    OverlayRun,
    OverlayStatus,
    PlaybookConfigInForce,
    PlaybookDefinition,
    PlaybookMode,
    PlaybookPreview,
    PlaybookPreviewItem,
    PlaybookRefusalReason,
    PlaybookRun,
    PlaybookRunRef,
    PlaybookRunStatus,
    PlaybookStart,
    PlaybookStep,
    PlaybookStepState,
    StepKind,
    StepStatus,
    walk_steps,
)
from vibesoar_db import models as db
from vibesoar_worker.actions import ActionEngineError, ActionService
from vibesoar_worker.inventory.store import host_services
from vibesoar_worker.playbooks import events
from vibesoar_worker.playbooks.builtin import (
    APPROVAL_GATE,
    CHILD_TASK,
    DUAL_APPROVAL_GATE,
    EVENT_NAMESPACE,
)
from vibesoar_worker.playbooks.configuration import (
    ConfigRefusal,
    ResponseSource,
    kind_ceiling,
    resolve,
    response_in_force,
)
from vibesoar_worker.playbooks.context import (
    Scope,
    TemplateError,
    TicketFacts,
    evaluate,
    render,
    validate_inputs,
)
from vibesoar_worker.playbooks.loader import PlaybookLibrary
from vibesoar_worker.playbooks.overlay import RUN_QUERY, START_PLAYBOOK, parse_run_status

log = structlog.get_logger("vibesoar.playbooks")

OVERLAY_STEP = "start-external"
Schedule = Callable[[PlaybookRunRef], Awaitable[None]]
PREVIEW_RUN_ID = "00000000-0000-0000-0000-000000000000"
_JSON_OBJECT: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])


class PlaybookError(Exception):
    pass


class UnknownPlaybookError(PlaybookError, LookupError):
    pass


class UnknownTicketError(PlaybookError, LookupError):
    pass


class PlaybookNotApplicableError(PlaybookError):
    """The playbook is not made for this ticket type."""


class PlaybookNotReadyError(PlaybookError):
    """The preview has errors (unknown action, invalid params); nothing was started."""

    def __init__(self, preview: PlaybookPreview) -> None:
        self.preview = preview
        failing = [i.step_id for i in preview.items if i.error and i.will_run is not False]
        super().__init__(f"playbook cannot start, steps with errors: {', '.join(failing)}")


class PlaybookVersionError(PlaybookError):
    """The run was started on another version of the playbook than the library holds."""


class PlaybookConfigError(PlaybookError):
    """The playbook's configuration does not allow a run (FT-031); nothing was started.
    ``reason`` is a ``PlaybookRefusalReason``, ``path`` a schema path, never a value."""

    def __init__(self, refusal: ConfigRefusal) -> None:
        self.reason: PlaybookRefusalReason = refusal.reason
        self.path = refusal.path
        super().__init__(str(refusal))


EXCLUDED_TIER_ERROR = "target_excluded_tier: a target is a host of an excluded service tier"
GATE_SUFFIX = "gate"


def gate_key(run_id: str, step_id: str) -> str:
    """The idempotency key of the configured approval gate before a step."""
    return f"{step_key(run_id, step_id)}:{GATE_SUFFIX}"


def configured_limit(
    definition: PlaybookDefinition, step: PlaybookStep | None, config: PlaybookConfigInForce | None
) -> int | None:
    """The configured ``blastRadius`` of an action step, if it has one."""
    if not isinstance(step, ActionStep) or config is None:
        return None
    key = definition.blast_radius_key(step)
    value = None if key is None else config.values.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def effective_limit(action_id: str, catalog: int | None, configured: int | None) -> int | None:
    """The smallest of the catalog's limit, the action kind's ceiling and the configured
    value; the catalog's alone when nothing is configured (as before FT-031)."""
    if configured is None:
        return catalog
    found = [v for v in (catalog, kind_ceiling(action_id), configured) if v is not None]
    return min(found)


def approval_from_risk(config: PlaybookConfigInForce | None) -> RiskClass | None:
    value = None if config is None else config.values.get("approvalFromRisk")
    return RiskClass(value) if isinstance(value, str) and value in set(RiskClass) else None


def excluded_tiers(config: PlaybookConfigInForce | None) -> frozenset[str]:
    value = None if config is None else config.values.get("excludedServiceTiers")
    return (
        frozenset(v for v in value if isinstance(v, str))
        if isinstance(value, list)
        else frozenset()
    )


def gate_reasons(
    step: PlaybookStep | None,
    config: PlaybookConfigInForce | None,
    *,
    risk: RiskClass,
    targets: int,
    limit: int | None,
    configured: int | None,
    approvals_needed: int,
) -> list[str]:
    """Why the configuration puts a human gate before this action step (empty: none)."""
    if not isinstance(step, ActionStep):
        return []
    reasons: list[str] = []
    floor = approval_from_risk(config)
    if floor is not None and risk_rank(risk) >= risk_rank(floor):
        reasons.append(f"configuration: approval from risk {floor.value}")
    if configured is not None and limit is not None and targets > limit and approvals_needed == 0:
        reasons.append(f"configuration: {targets} targets exceed the configured limit of {limit}")
    return reasons


def step_key(run_id: str, step_id: str) -> str:
    return f"pb:{run_id}:{step_id}"


_STEP_STATUS: Mapping[ActionRunStatus, StepStatus] = {
    ActionRunStatus.PENDING: StepStatus.QUEUED,
    ActionRunStatus.QUEUED: StepStatus.QUEUED,
    ActionRunStatus.RUNNING: StepStatus.RUNNING,
    ActionRunStatus.WAITING_FOR_APPROVAL: StepStatus.WAITING_FOR_APPROVAL,
    ActionRunStatus.SUCCEEDED: StepStatus.SUCCEEDED,
    ActionRunStatus.FAILED: StepStatus.FAILED,
    ActionRunStatus.REJECTED: StepStatus.REJECTED,
    ActionRunStatus.CANCELLED: StepStatus.FAILED,
}
_STOP_STATUS: Mapping[StepStatus, PlaybookRunStatus] = {
    StepStatus.QUEUED: PlaybookRunStatus.RUNNING,
    StepStatus.RUNNING: PlaybookRunStatus.RUNNING,
    StepStatus.WAITING_FOR_APPROVAL: PlaybookRunStatus.WAITING_FOR_APPROVAL,
    StepStatus.FAILED: PlaybookRunStatus.FAILED,
    StepStatus.REJECTED: PlaybookRunStatus.REJECTED,
}


@dataclass
class _Walk:
    ref: PlaybookRunRef
    definition: PlaybookDefinition
    scope: Scope
    states: dict[str, PlaybookStepState] = field(default_factory=dict)
    stop: tuple[PlaybookRunStatus, str] | None = None


@dataclass
class _PreviewWalk:
    definition: PlaybookDefinition
    scope: Scope
    started_by: str
    config: PlaybookConfigInForce | None
    items: list[PlaybookPreviewItem]


def _kind(step: PlaybookStep) -> StepKind:
    return StepKind(step.type)


def _data(run: ActionRun) -> Mapping[str, JsonValue]:
    data = (run.result or {}).get("data")
    return data if isinstance(data, dict) else {}


class PlaybookEngine:
    def __init__(
        self,
        service: ActionService,
        sessions: async_sessionmaker[AsyncSession],
        library: PlaybookLibrary,
        *,
        rule: ApprovalRule | None = None,
        schedule: Schedule | None = None,
        response: ResponseSource | None = None,
    ) -> None:
        """``rule`` must be the approval rule of ``service``; previews use it.

        ``schedule`` is called with the run after ``start`` while it is not finished (the
        worker passes ``tasks.defer_advance``, which keeps advancing it from the queue).
        ``response`` gives the ``response`` version in force (default: the job's loaded
        version, else the shipped baseline; ``None`` from it means unavailable).
        """
        self.service = service
        self._response: ResponseSource = response if response is not None else response_in_force
        self._schedule = schedule
        self.library = library
        self._sessions = sessions
        self._rule: ApprovalRule = rule if rule is not None else RiskClassApprovalRule()

    def _definition(self, playbook_id: str) -> PlaybookDefinition:
        try:
            return self.library.get(playbook_id)
        except LookupError:
            raise UnknownPlaybookError(playbook_id) from None

    def configuration(self, definition: PlaybookDefinition) -> PlaybookConfigInForce:
        """The configuration in force for ``definition``; ``PlaybookConfigError`` if none."""
        found = resolve(definition, self._response())
        if isinstance(found, ConfigRefusal):
            log.warning(
                "playbook.config_refused", playbook_id=definition.id, reason=found.reason.value
            )
            raise PlaybookConfigError(found)
        return found

    async def _ticket(self, ticket_id: str) -> TicketFacts:
        async with self._sessions() as session:
            row = await session.get(db.Ticket, ticket_id)
            if row is None:
                raise UnknownTicketError(ticket_id)
            return TicketFacts(
                id=row.id,
                type=row.type.value,
                priority=row.priority.value,
                classification=row.classification.value,
                state=row.state,
            )

    async def preview(
        self,
        playbook_id: str,
        ticket_id: str,
        inputs: Mapping[str, JsonValue],
        *,
        requested_by: str,
    ) -> PlaybookPreview:
        """Every step with its action, connector, targets and approvals. Changes nothing.

        Steps a condition rules out already have ``willRun`` false; steps behind a
        condition on an earlier step's status have ``willRun`` null and still count.
        Shows the configuration in force; refuses with ``PlaybookConfigError``.
        """
        definition = self._definition(playbook_id)
        config = self.configuration(definition)
        ticket = await self._ticket(ticket_id)
        values = validate_inputs(definition, inputs)
        plan = self.plan(definition, ticket, values, started_by=requested_by, config=config)
        return await self._with_tiers(plan, config)

    def plan(
        self,
        definition: PlaybookDefinition,
        ticket: TicketFacts,
        inputs: Mapping[str, JsonValue],
        *,
        started_by: str,
        config: PlaybookConfigInForce | None,
    ) -> PlaybookPreview:
        """The dry run on known ticket facts: pure, reads the catalog only (the suite's
        previews and the version 1 proof use it; ``preview`` adds the tier check)."""
        return self._preview(definition, ticket, inputs, started_by, config)

    def _preview(
        self,
        definition: PlaybookDefinition,
        ticket: TicketFacts,
        inputs: Mapping[str, JsonValue],
        started_by: str,
        config: PlaybookConfigInForce | None = None,
    ) -> PlaybookPreview:
        values = {} if config is None else config.values
        scope = Scope(inputs=inputs, ticket=ticket, steps={}, config=values)
        items: list[PlaybookPreviewItem] = []
        target = definition.overlay
        if definition.mode is PlaybookMode.OVERLAY and target is not None:
            item = self._preview_action(
                OVERLAY_STEP,
                f"Start {target.external_playbook_id} in {target.connector_id}",
                START_PLAYBOOK,
                {
                    "externalPlaybookId": target.external_playbook_id,
                    "ticketId": ticket.id,
                    "inputs": dict(inputs),
                },
                StepKind.ACTION,
                1,
                True,
            )
            items.append(item)
        else:
            walk = _PreviewWalk(definition, scope, started_by, config, items)
            self._preview_steps(definition.steps, walk, 1, True)
        counted = [item for item in items if item.will_run is not False]
        targets = list(dict.fromkeys(t for item in counted for t in item.targets))
        return PlaybookPreview(
            playbook_id=definition.id,
            playbook_version=definition.version,
            ticket_id=ticket.id,
            mode=definition.mode,
            items=items,
            targets=targets,
            approvals_needed=sum(item.approvals_needed for item in counted),
            ready=not any(item.error for item in counted),
            configuration=config,
        )

    async def _with_tiers(
        self, preview: PlaybookPreview, config: PlaybookConfigInForce | None
    ) -> PlaybookPreview:
        """Steps whose targets include a host of an excluded service tier get an error,
        so the preview is not ready and ``start`` refuses (``excludedServiceTiers``)."""
        excluded = excluded_tiers(config)
        if not excluded:
            return preview
        hosts = await self._excluded_hosts(preview.targets, excluded)
        if not hosts:
            return preview
        items = [
            item.model_copy(update={"error": EXCLUDED_TIER_ERROR})
            if set(item.targets) & hosts and item.error is None and item.will_run is not False
            else item
            for item in preview.items
        ]
        counted = [item for item in items if item.will_run is not False]
        return preview.model_copy(
            update={"items": items, "ready": not any(item.error for item in counted)}
        )

    async def _excluded_hosts(self, targets: list[str], excluded: frozenset[str]) -> set[str]:
        devices = [t for t in dict.fromkeys(targets) if t.startswith("device:")]
        if not devices:
            return set()
        async with self._sessions() as session:
            found = await host_services(session, devices)
        return {h.host_id for h in found if h.criticality.value in excluded}

    def _preview_steps(
        self, steps: list[PlaybookStep], walk: "_PreviewWalk", depth: int, will_run: bool | None
    ) -> None:
        scope, items = walk.scope, walk.items
        for step in steps:
            if isinstance(step, ConditionStep):
                verdict = evaluate(step.when, scope)
                items.append(
                    PlaybookPreviewItem(
                        step_id=step.id,
                        kind=StepKind.CONDITION,
                        title=step.title,
                        depth=depth,
                        will_run=will_run,
                    )
                )
                then_runs = None if verdict is None or will_run is None else verdict and will_run
                else_runs = (
                    None if verdict is None or will_run is None else (not verdict) and will_run
                )
                if will_run is False:
                    then_runs = else_runs = False
                self._preview_steps(step.then, walk, depth + 1, then_runs)
                self._preview_steps(step.otherwise, walk, depth + 1, else_runs)
                continue
            action_id, raw = self._action_of(
                step,
                scope.inputs,
                scope.ticket,
                PREVIEW_RUN_ID,
                started_by=walk.started_by,
                config=scope.config,
            )
            items.append(
                self._preview_action(
                    step.id,
                    step.title,
                    action_id,
                    raw,
                    _kind(step),
                    depth,
                    will_run,
                    step,
                    configured=configured_limit(walk.definition, step, walk.config),
                    config=walk.config,
                )
            )

    def _preview_action(
        self,
        step_id: str,
        title: str,
        action_id: str,
        raw: Mapping[str, JsonValue] | TemplateError,
        kind: StepKind,
        depth: int,
        will_run: bool | None,
        step: PlaybookStep | None = None,
        *,
        configured: int | None = None,
        config: PlaybookConfigInForce | None = None,
    ) -> PlaybookPreviewItem:
        child = step if isinstance(step, ChildTaskStep) else None
        base = PlaybookPreviewItem(
            step_id=step_id,
            kind=kind,
            title=title[:200],
            depth=depth,
            will_run=will_run,
            action_id=action_id,
            ticket_type=child.ticket_type if child else None,
            assignment_group_id=child.assignment_group_id if child else None,
        )
        if isinstance(raw, TemplateError):
            return base.model_copy(update={"error": str(raw)[:1000]})
        try:
            plan = plan_run(
                self.service.registry.catalog,
                self._rule,
                ActionRunCreate(
                    action_id=action_id, params=dict(raw), idempotency_key="playbook-preview"
                ),
            )
        except SdkError as error:
            return base.model_copy(update={"error": str(error)[:1000], "params": dict(raw)})
        limit = effective_limit(action_id, plan.spec.blast_radius_limit, configured)
        count = len(set(plan.params.targets()))
        exceeds = (
            plan.spec.exceeds_blast_radius(plan.params)
            if configured is None
            else limit is not None and count > limit
        )
        gate = gate_reasons(
            step,
            config,
            risk=plan.spec.risk_class,
            targets=count,
            limit=limit,
            configured=configured,
            approvals_needed=plan.approval.approvals_needed,
        )
        return base.model_copy(
            update={
                "connector_id": plan.spec.connector_id,
                "risk_class": plan.spec.risk_class,
                "params": _JSON_OBJECT.validate_python(plan.params.model_dump(mode="json")),
                "targets": list(plan.targets),
                "blast_radius_limit": limit,
                "exceeds_blast_radius": exceeds,
                "approvals_needed": plan.approval.approvals_needed + (1 if gate else 0),
                "approval_reasons": [*plan.approval.reasons, *gate],
            }
        )

    def _action_of(
        self,
        step: ActionStep | ApprovalGateStep | ChildTaskStep,
        inputs: Mapping[str, JsonValue],
        ticket: TicketFacts,
        run_id: str,
        *,
        started_by: str,
        config: Mapping[str, JsonValue] | None = None,
    ) -> tuple[str, dict[str, JsonValue] | TemplateError]:
        """The catalog action and rendered params of a step."""
        scope = Scope(inputs=inputs, ticket=ticket, steps={}, config=config or {})
        try:
            if isinstance(step, ActionStep):
                rendered = render(dict(step.params), scope)
                params = rendered if isinstance(rendered, dict) else {}
                return step.action_id, params
            if isinstance(step, ApprovalGateStep):
                gate = APPROVAL_GATE if step.approvals == 1 else DUAL_APPROVAL_GATE
                return gate, {"playbookRunId": run_id, "stepId": step.id}
            title = render(step.task_title, scope)
            return CHILD_TASK, {
                "parentTicketId": ticket.id,
                "ticketType": step.ticket_type.value,
                "title": title if isinstance(title, str) else step.task_title,
                "priority": step.priority.value,
                "assignmentGroupId": step.assignment_group_id,
                "requestedBy": started_by,
            }
        except TemplateError as error:
            action = step.action_id if isinstance(step, ActionStep) else CHILD_TASK
            return action, error

    async def start(
        self, ticket_id: str, request: PlaybookStart, *, started_by: str
    ) -> PlaybookRun:
        """Validate, preview, record ``playbook.started`` and run up to the first stop.

        Raises ``UnknownPlaybookError``, ``PlaybookConfigError``, ``UnknownTicketError``,
        ``PlaybookNotApplicableError``, ``PlaybookInputError`` or ``PlaybookNotReadyError``.
        The same idempotency key on the same ticket and playbook resumes the same run.
        """
        definition = self._definition(request.playbook_id)
        config = self.configuration(definition)
        ticket = await self._ticket(ticket_id)
        if ticket.type not in {t.value for t in definition.applies_to}:
            msg = f"playbook {definition.id} does not apply to {ticket.type} tickets"
            raise PlaybookNotApplicableError(msg)
        inputs = validate_inputs(definition, request.inputs)
        plan = await self._with_tiers(
            self._preview(definition, ticket, inputs, started_by, config), config
        )
        if not plan.ready:
            raise PlaybookNotReadyError(plan)
        run_id = uuid5(
            EVENT_NAMESPACE, f"run:{ticket_id}:{definition.id}:{request.idempotency_key}"
        )
        ref = PlaybookRunRef(
            id=str(run_id),
            playbook_id=definition.id,
            playbook_version=definition.version,
            ticket_id=ticket_id,
            started_by=started_by,
            inputs=inputs,
            configuration=config,
        )
        await events.emit(
            self._sessions,
            ref,
            "started",
            "started",
            actor_id=started_by,
            verb="started playbook",
            obj=definition.title,
            extra={
                "mode": definition.mode.value,
                "steps": len(plan.items),
                "targets": list(plan.targets),
                "approvalsNeeded": plan.approvals_needed,
                "responseVersion": config.response_version,
                "configSha256": config.config_sha256,
            },
        )
        log.info("playbook.started", playbook_id=definition.id, run_id=ref.id)
        run = await self.advance(ref)
        unfinished = (PlaybookRunStatus.RUNNING, PlaybookRunStatus.WAITING_FOR_APPROVAL)
        if self._schedule is not None and run.status in unfinished:
            await self._schedule(ref)
        return run

    async def advance(self, ref: PlaybookRunRef) -> PlaybookRun:
        """Run the playbook as far as it goes. A run started before configuration (FT-031)
        takes the configuration in force, which version 1 makes today's literals, and
        keeps it from now on."""
        definition = self._definition(ref.playbook_id)
        if definition.version != ref.playbook_version:
            msg = (
                f"run {ref.id} uses version {ref.playbook_version}, "
                f"the library has {definition.version}"
            )
            raise PlaybookVersionError(msg)
        if ref.configuration is None:
            ref = ref.model_copy(update={"configuration": self.configuration(definition)})
        config = ref.configuration
        ticket = await self._ticket(ref.ticket_id)
        if definition.mode is PlaybookMode.OVERLAY:
            return await self._advance_overlay(ref, definition)
        values = {} if config is None else config.values
        walk = _Walk(
            ref, definition, Scope(inputs=ref.inputs, ticket=ticket, steps={}, config=values)
        )
        await self._walk(walk, definition.steps)
        return await self._finish(walk)

    async def _walk(self, walk: _Walk, steps: list[PlaybookStep]) -> None:
        for step in steps:
            if walk.stop is not None:
                return
            if isinstance(step, ConditionStep):
                await self._condition(walk, step)
                continue
            state = await self._run_step(walk, step)
            walk.states[step.id] = state
            walk.scope = Scope(
                inputs=walk.scope.inputs,
                ticket=walk.scope.ticket,
                steps={**walk.scope.steps, step.id: state.status},
                config=walk.scope.config,
            )
            allowed_failure = (
                isinstance(step, ActionStep)
                and step.continue_on_failure
                and state.status is StepStatus.FAILED
                and state.action_run_id is not None
            )
            if state.status is not StepStatus.SUCCEEDED and not allowed_failure:
                walk.stop = (_STOP_STATUS[state.status], step.id)

    async def _condition(self, walk: _Walk, step: ConditionStep) -> None:
        verdict = evaluate(step.when, walk.scope) is True
        branch: Literal["then", "otherwise"] = "then" if verdict else "otherwise"
        walk.states[step.id] = PlaybookStepState(
            step_id=step.id,
            kind=StepKind.CONDITION,
            title=step.title,
            status=StepStatus.SUCCEEDED,
            branch=branch,
        )
        await events.emit(
            self._sessions,
            walk.ref,
            "condition_evaluated",
            f"condition:{step.id}",
            actor_id=None,
            verb="evaluated",
            obj=f"{step.title} as {'true' if verdict else 'false'}",
            extra={"stepId": step.id, "branch": branch},
        )
        for skipped, _ in walk_steps(step.otherwise if verdict else step.then):
            walk.states[skipped.id] = PlaybookStepState(
                step_id=skipped.id,
                kind=_kind(skipped),
                title=skipped.title,
                status=StepStatus.SKIPPED,
            )
        await self._walk(walk, step.then if verdict else step.otherwise)

    async def _run_step(
        self, walk: _Walk, step: ActionStep | ApprovalGateStep | ChildTaskStep
    ) -> PlaybookStepState:
        action_id, params = self._action_of(
            step,
            walk.ref.inputs,
            walk.scope.ticket,
            walk.ref.id,
            started_by=walk.ref.started_by,
            config=walk.scope.config,
        )
        state = PlaybookStepState(
            step_id=step.id,
            kind=_kind(step),
            title=step.title,
            status=StepStatus.FAILED,
            action_id=action_id,
        )
        if isinstance(params, TemplateError):
            log.warning("playbook.step_invalid", run_id=walk.ref.id, step_id=step.id)
            return state
        guard = await self._configured_guard(walk, step, action_id, params, state)
        if guard is not None:
            return guard
        try:
            outcome = await self.service.request_run(
                walk.ref.ticket_id,
                ActionRunCreate(
                    action_id=action_id,
                    params=params,
                    idempotency_key=step_key(walk.ref.id, step.id),
                ),
                requested_by=walk.ref.started_by,
            )
        except (SdkError, ActionEngineError) as error:
            log.warning(
                "playbook.step_rejected_by_engine",
                run_id=walk.ref.id,
                step_id=step.id,
                error=type(error).__name__,
            )
            return state
        run = outcome.run
        child = _data(run).get("childTicketId")
        return state.model_copy(
            update={
                "status": _STEP_STATUS[run.status],
                "action_run_id": run.id,
                "targets": list(run.targets),
                "child_ticket_id": child if isinstance(child, str) else None,
            }
        )

    async def _configured_guard(
        self,
        walk: _Walk,
        step: ActionStep | ApprovalGateStep | ChildTaskStep,
        action_id: str,
        params: dict[str, JsonValue],
        state: PlaybookStepState,
    ) -> PlaybookStepState | None:
        """What the configuration requires before an action step: no target on a host of
        an excluded tier (else the step fails), and the configured approval gate (until it
        is approved, the step's state is the gate's). ``None``: the step may be requested;
        an action the engine cannot plan is left to the action engine, which refuses it the
        same way when it is requested."""
        config = walk.ref.configuration
        if not isinstance(step, ActionStep) or config is None:
            return None
        try:
            plan = plan_run(
                self.service.registry.catalog,
                self._rule,
                ActionRunCreate(action_id=action_id, params=params, idempotency_key="pb-check"),
            )
        except SdkError:
            return None
        targets = list(plan.params.targets())
        excluded = excluded_tiers(config)
        if excluded and await self._excluded_hosts(targets, excluded):
            log.warning("playbook.step_target_excluded", run_id=walk.ref.id, step_id=step.id)
            return state
        configured = configured_limit(walk.definition, step, config)
        reasons = gate_reasons(
            step,
            config,
            risk=plan.spec.risk_class,
            targets=len(set(targets)),
            limit=effective_limit(action_id, plan.spec.blast_radius_limit, configured),
            configured=configured,
            approvals_needed=plan.approval.approvals_needed,
        )
        if not reasons:
            return None
        try:
            outcome = await self.service.request_run(
                walk.ref.ticket_id,
                ActionRunCreate(
                    action_id=APPROVAL_GATE,
                    params={"playbookRunId": walk.ref.id, "stepId": step.id},
                    idempotency_key=gate_key(walk.ref.id, step.id),
                ),
                requested_by=walk.ref.started_by,
            )
        except (SdkError, ActionEngineError) as error:
            log.warning(
                "playbook.gate_rejected_by_engine",
                run_id=walk.ref.id,
                step_id=step.id,
                error=type(error).__name__,
            )
            return state
        gate = outcome.run
        status = _STEP_STATUS[gate.status]
        if status is StepStatus.SUCCEEDED:
            return None
        return state.model_copy(update={"status": status, "action_run_id": gate.id})

    async def _finish(self, walk: _Walk) -> PlaybookRun:
        ref, definition = walk.ref, walk.definition
        for step, _ in walk_steps(definition.steps):
            if step.id not in walk.states:
                walk.states[step.id] = PlaybookStepState(
                    step_id=step.id, kind=_kind(step), title=step.title, status=StepStatus.PENDING
                )
        status, current = walk.stop if walk.stop else (PlaybookRunStatus.SUCCEEDED, None)
        title = walk.states[current].title if current else ""
        if status is PlaybookRunStatus.WAITING_FOR_APPROVAL and current:
            state = walk.states[current]
            await events.emit(
                self._sessions,
                ref,
                "waiting_for_approval",
                f"waiting:{current}",
                actor_id=None,
                verb="paused playbook",
                obj=f"{definition.title} at {title}: approval needed",
                extra={"stepId": current, "actionRunId": state.action_run_id},
            )
        elif status is PlaybookRunStatus.SUCCEEDED:
            await events.emit(
                self._sessions,
                ref,
                "completed",
                "completed",
                actor_id=None,
                verb="completed playbook",
                obj=definition.title,
            )
        elif status in (PlaybookRunStatus.FAILED, PlaybookRunStatus.REJECTED) and current:
            word = "was rejected" if status is PlaybookRunStatus.REJECTED else "failed"
            await events.emit(
                self._sessions,
                ref,
                status.value,
                "finished",
                actor_id=None,
                verb="stopped playbook",
                obj=f"{definition.title}: {title} {word}",
                extra={"stepId": current},
            )
        order = definition.step_ids()
        return PlaybookRun(
            id=ref.id,
            playbook_id=ref.playbook_id,
            playbook_version=ref.playbook_version,
            ticket_id=ref.ticket_id,
            started_by=ref.started_by,
            inputs=dict(ref.inputs),
            mode=definition.mode,
            status=status,
            current_step_id=current,
            steps=[walk.states[step_id] for step_id in order],
            configuration=ref.configuration,
        )

    async def _advance_overlay(
        self, ref: PlaybookRunRef, definition: PlaybookDefinition
    ) -> PlaybookRun:
        """Start and track the external playbook. The contract guarantees an overlay
        playbook names its target. Tracking is read only: an outage of the external SOAR
        leaves the run running."""
        target = definition.overlay
        if target is None:
            raise PlaybookError(definition.id)
        overlay = OverlayRun(
            connector_id=target.connector_id,
            external_playbook_id=target.external_playbook_id,
            status=OverlayStatus.STARTED,
        )
        run = PlaybookRun(
            id=ref.id,
            playbook_id=ref.playbook_id,
            playbook_version=ref.playbook_version,
            ticket_id=ref.ticket_id,
            started_by=ref.started_by,
            inputs=dict(ref.inputs),
            mode=PlaybookMode.OVERLAY,
            status=PlaybookRunStatus.FAILED,
            current_step_id=OVERLAY_STEP,
            overlay=overlay,
            configuration=ref.configuration,
        )
        spec_connector = None
        if START_PLAYBOOK in self.service.registry.catalog:
            spec_connector = self.service.registry.catalog.get(START_PLAYBOOK).connector_id
        if spec_connector != target.connector_id:
            log.warning("playbook.overlay_connector_missing", connector_id=target.connector_id)
            return run
        try:
            outcome = await self.service.request_run(
                ref.ticket_id,
                ActionRunCreate(
                    action_id=START_PLAYBOOK,
                    params={
                        "externalPlaybookId": target.external_playbook_id,
                        "ticketId": ref.ticket_id,
                        "inputs": dict(ref.inputs),
                    },
                    idempotency_key=step_key(ref.id, OVERLAY_STEP),
                ),
                requested_by=ref.started_by,
            )
        except (SdkError, ActionEngineError):
            return run
        started = outcome.run
        step_status = _STEP_STATUS[started.status]
        if step_status is not StepStatus.SUCCEEDED:
            return run.model_copy(update={"status": _STOP_STATUS[step_status]})
        external_id = _data(started).get("externalRunId")
        if not isinstance(external_id, str) or not external_id:
            return run
        overlay = overlay.model_copy(update={"external_run_id": external_id})
        try:
            result = await self.service.registry.runner(target.connector_id).query(
                RUN_QUERY, {"externalRunId": external_id}
            )
            status = parse_run_status(result).status
        except (ConnectorError, SdkError):
            return run.model_copy(update={"status": PlaybookRunStatus.RUNNING, "overlay": overlay})
        overlay = overlay.model_copy(update={"status": status})
        await events.emit(
            self._sessions,
            ref,
            "overlay_status",
            f"overlay:{status.value}",
            actor_id=None,
            verb="tracked playbook",
            obj=f"{definition.title} in {target.connector_id}: {status.value}",
            extra={"externalRunId": external_id, "overlayStatus": status.value},
        )
        playbook_status = {
            OverlayStatus.COMPLETED: PlaybookRunStatus.SUCCEEDED,
            OverlayStatus.FAILED: PlaybookRunStatus.FAILED,
        }.get(status, PlaybookRunStatus.RUNNING)
        return run.model_copy(
            update={
                "status": playbook_status,
                "overlay": overlay,
                "current_step_id": None if status is OverlayStatus.COMPLETED else OVERLAY_STEP,
            }
        )
