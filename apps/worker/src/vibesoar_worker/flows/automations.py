"""Automations: "when this happens, run that response playbook" (VS-022 playbooks only).

Flows never act; automations do, and only through the playbook engine, so every step
still passes the action engine (approval gate, blast radius, four-eyes, audit).

**Built-in rules** (:data:`BUILTIN_RULES`) are written by :func:`install_builtin_rules`
if missing, always switched off. Their ``maxRiskClass`` is the highest risk of the
actions their playbook may run, read from the action catalog (an action the catalog does
not know counts as ``critical``); a rule of risk ``medium`` or higher requires approval,
so switching it on needs two people (``enableAutomationRule``, ADR 0011, the database
checks it again).

**Evaluation** (:func:`evaluate`, task ``vibesoar.flows.automations`` every 10 s): for
every enabled rule, the events since it was switched on (at most ``WINDOW`` back):

- ``ticket_created`` and ``state_changed``: the ``ticket.created`` and
  ``ticket.transitioned`` events of the outbox (``state_changed`` also ``breach.closed``,
  the closing of a breach in place of ``ticket.transitioned``, AN-059);
- ``signal_received``: stored signals of the rule's kind.

Each (rule, event) pair is evaluated once: the rule's run is recorded in
``automation_runs`` with the event as ``triggerRef``. Conditions test the fields of
``AutomationConditionField`` only (never titles or descriptions). The playbook's
entity inputs come from the event's entities through the rule's explicit
``input_bindings`` (input name to entity kind); a single-entity input with more than one
candidate is refused (``ambiguous_input``). Before a rule fires, the person who switched
it on must still be an active ``soc_lead``, or the rule is switched off (audited). A
signal produced by a flow (``signal_flow_origins``) may start only a low-risk playbook
listed in ``VIBESOAR_AUTOMATIONS_FLOW_ORIGIN_PLAYBOOKS`` (``flow_origin_not_allowed``),
and every run names the flow version in its message. When a condition does not hold, a required
input is missing, the event has no work item or the playbook refuses to start, the run
is ``skipped`` with a short reason. Otherwise the playbook starts with the person who
switched the rule on as its starter (so that person cannot approve its steps) and the
run is ``started``.

**Test data never acts** (LIVE L9, ADR 0015): when the event is a ``testing`` signal or
belongs to a work item tagged ``testing`` (canaries, scenario runs),
``vibesoar_policy.testing.automation_mode`` says ``dry_run``, whatever the rule says. The
rule is evaluated as usual, but the playbook is never started: at most it is previewed
(``PlaybookEngine.preview``, which changes nothing), and the run is recorded ``skipped``
with ``dry_run: <outcome>`` (``would_start``, ``not_ready``, or the reason it would have
been skipped). No action ever reaches a product for such an event.
"""

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, Protocol, runtime_checkable

import structlog
from pydantic import JsonValue, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ActionCatalog
from vibesoar_contracts.automations import (
    FOUR_EYES_RISK,
    AutomationCondition,
    AutomationConditionField,
    AutomationConditionOperator,
    AutomationRunStatus,
    AutomationTrigger,
    AutomationTriggerKind,
)
from vibesoar_contracts.enums import RiskClass, Role
from vibesoar_contracts.playbooks import (
    ActionStep,
    ApprovalGateStep,
    PlaybookDefinition,
    PlaybookInputType,
    PlaybookPreview,
    PlaybookRun,
    PlaybookStart,
    walk_steps,
)
from vibesoar_contracts.signals import SignalKind
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy.roles import standing_roles
from vibesoar_policy.testing import AutomationMode, automation_mode
from vibesoar_worker.playbooks.context import PlaybookInputError
from vibesoar_worker.playbooks.engine import PlaybookConfigError, PlaybookError
from vibesoar_worker.playbooks.loader import PlaybookLibrary

log = structlog.get_logger("vibesoar.automations")

WINDOW: Final = timedelta(hours=1)
MAX_EVENTS: Final = 500
STATE_CHANGE_EVENTS: Final = ("ticket.transitioned", "breach.closed")
"""The outbox events of a ``state_changed`` trigger: a transition, and the closing of a
breach, which ``vibesoar_api.breaches`` records as ``breach.closed`` (AN-059) with the
same ``fromState`` and ``toState``."""
RISK_ORDER: Final = (RiskClass.LOW, RiskClass.MEDIUM, RiskClass.HIGH, RiskClass.CRITICAL)


class AutomationSettings(BaseSettings):
    """``VIBESOAR_AUTOMATIONS_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_AUTOMATIONS_", env_file=".env", extra="ignore", frozen=True
    )

    flow_origin_playbooks: frozenset[str] = frozenset()
    """Low-risk playbooks a signal produced by a flow may start (default: none)."""


@dataclass(frozen=True)
class RuleSpec:
    id: str
    name: str
    description: str
    trigger: AutomationTrigger
    conditions: tuple[AutomationCondition, ...]
    playbook_id: str
    input_bindings: tuple[tuple[str, str], ...] = ()
    """Playbook input name to the entity kind that fills it (review L1)."""


BUILTIN_RULES: Final = (
    RuleSpec(
        id="phishing-purge-reported",
        name="Purge reported phishing",
        description="When a reported mail joins an incident, block the sender and purge the "
        "mail from every mailbox (phishing-purge).",
        trigger=AutomationTrigger(
            kind=AutomationTriggerKind.SIGNAL_RECEIVED, signal_kind=SignalKind.REPORTED_MAIL
        ),
        conditions=(
            AutomationCondition(
                field=AutomationConditionField.SOURCE_ID,
                op=AutomationConditionOperator.EQUALS,
                value="report-phishing",
            ),
        ),
        playbook_id="phishing-purge",
        input_bindings=(("sender", "domain"), ("messageIds", "mail")),
    ),
    RuleSpec(
        id="isolate-critical-edr",
        name="Isolate on critical EDR alerts",
        description="When a critical Defender XDR alert joins an incident, isolate the device "
        "and contain the credential stealer (credential-stealer-response).",
        trigger=AutomationTrigger(
            kind=AutomationTriggerKind.SIGNAL_RECEIVED, signal_kind=SignalKind.ALERT
        ),
        conditions=(
            AutomationCondition(
                field=AutomationConditionField.SOURCE_ID,
                op=AutomationConditionOperator.EQUALS,
                value="defender-xdr",
            ),
            AutomationCondition(
                field=AutomationConditionField.SEVERITY,
                op=AutomationConditionOperator.EQUALS,
                value="critical",
            ),
        ),
        playbook_id="credential-stealer-response",
        input_bindings=(("deviceId", "device"), ("userId", "user"), ("c2Ip", "ip")),
    ),
)


def max_risk(definition: PlaybookDefinition, catalog: ActionCatalog) -> RiskClass | None:
    """Highest risk of the actions the playbook may run, ``None`` if it runs none."""
    found: list[RiskClass] = []
    for step, _ in walk_steps(definition.steps):
        if isinstance(step, ActionStep):
            known = step.action_id in catalog
            found.append(catalog.get(step.action_id).risk_class if known else RiskClass.CRITICAL)
        elif isinstance(step, ApprovalGateStep):
            found.append(RiskClass.CRITICAL if step.approvals > 1 else RiskClass.HIGH)
    return max(found, key=RISK_ORDER.index) if found else None


async def install_builtin_rules(
    session: AsyncSession, library: PlaybookLibrary, catalog: ActionCatalog, now: datetime
) -> list[str]:
    """Insert the built-in rules that are missing, switched off. Returns their ids."""
    existing = set(await session.scalars(select(db.AutomationRule.id)))
    added: list[str] = []
    for spec in BUILTIN_RULES:
        if spec.id in existing or spec.playbook_id not in library:
            continue
        risk = max_risk(library.get(spec.playbook_id), catalog)
        session.add(
            db.AutomationRule(
                id=spec.id,
                name=spec.name,
                description=spec.description,
                trigger=spec.trigger.model_dump(mode="json", by_alias=True),
                conditions=[c.model_dump(mode="json", by_alias=True) for c in spec.conditions],
                playbook_id=spec.playbook_id,
                input_bindings=dict(spec.input_bindings),
                enabled=False,
                requires_approval=risk in FOUR_EYES_RISK,
                max_risk_class=risk,
                created_at=now,
                updated_at=now,
            )
        )
        added.append(spec.id)
    await session.flush()
    return added


@dataclass(frozen=True)
class Trigger:
    """One event a rule may fire on."""

    ref: str
    at: datetime
    ticket_id: str | None
    fields: dict[AutomationConditionField, str]
    entity_refs: tuple[str, ...]
    origin: tuple[str, int] | None = None
    """The flow version that produced the signal (``signal_flow_origins``), if any."""
    ticket_tags: frozenset[str] = frozenset()
    """The tags of the event's work item (``testing`` makes every firing a dry run)."""
    signal_testing: bool = False
    """``Signal.testing`` of the signal that fired the rule (a canary signal)."""

    @property
    def mode(self) -> AutomationMode:
        return automation_mode(ticket_tags=self.ticket_tags, signal_testing=self.signal_testing)


def holds(condition: AutomationCondition, fields: dict[AutomationConditionField, str]) -> bool:
    if condition.field is AutomationConditionField.ENTITY_KIND:
        kinds = set(fields.get(condition.field, "").split(",")) - {""}
        values = condition.value if isinstance(condition.value, list) else [condition.value]
        hit = bool(kinds & set(values))
        return not hit if condition.op is AutomationConditionOperator.NOT_EQUALS else hit
    value = fields.get(condition.field)
    if value is None:
        return False
    if condition.op is AutomationConditionOperator.EQUALS:
        return value == condition.value
    if condition.op is AutomationConditionOperator.NOT_EQUALS:
        return value != condition.value
    return isinstance(condition.value, list) and value in condition.value


MISSING = "inputs_missing"
AMBIGUOUS = "ambiguous_input"


def inputs_for(
    definition: PlaybookDefinition, entity_refs: Sequence[str], bindings: Mapping[str, str]
) -> dict[str, JsonValue] | str:
    """Playbook inputs from the event's entities through the rule's explicit bindings
    (input name to entity kind, review L1), or why not: a required input without a
    value (``inputs_missing``) or a single-entity input with more than one candidate
    (``ambiguous_input``). Inputs without a binding stay unset."""
    values: dict[str, JsonValue] = {}
    for spec in definition.inputs:
        kind = bindings.get(spec.name)
        matching = [r for r in entity_refs if kind is not None and r.startswith(f"{kind}:")]
        keys = [r.split(":", 1)[1] for r in matching]
        single = spec.type in (PlaybookInputType.ENTITY_ID, PlaybookInputType.STRING)
        if single and len(matching) > 1:
            return AMBIGUOUS
        value: JsonValue = None
        if spec.type is PlaybookInputType.ENTITY_ID and matching:
            value = matching[0]
        elif spec.type is PlaybookInputType.ENTITY_IDS and matching:
            value = list(matching)
        elif spec.type is PlaybookInputType.STRING and keys:
            value = keys[0]
        elif spec.type is PlaybookInputType.STRING_LIST and keys:
            value = list(keys)
        if value is not None:
            values[spec.name] = value
        elif spec.required:
            return MISSING
    return values


async def _ticket_fields(
    session: AsyncSession, ticket_id: str
) -> dict[AutomationConditionField, str]:
    ticket = await session.get(db.Ticket, ticket_id)
    if ticket is None:
        return {}
    return {
        AutomationConditionField.TICKET_TYPE: ticket.type.value,
        AutomationConditionField.PRIORITY: ticket.priority.value,
        AutomationConditionField.CLASSIFICATION: ticket.classification.value,
        AutomationConditionField.ASSIGNMENT_GROUP_ID: ticket.assignment_group_id,
    }


async def _ticket_tags(session: AsyncSession, ticket_id: str | None) -> frozenset[str]:
    if ticket_id is None:
        return frozenset()
    rows = await session.scalars(
        select(db.TicketTag.tag_id).where(db.TicketTag.ticket_id == ticket_id)
    )
    return frozenset(str(t) for t in rows)


async def _ticket_entities(session: AsyncSession, ticket_id: str) -> tuple[str, ...]:
    rows = await session.scalars(
        select(db.Signal.entity_refs).where(db.Signal.ticket_id == ticket_id).limit(50)
    )
    return tuple(dict.fromkeys(r for refs in rows for r in refs if isinstance(r, str)))


def _with_entities(
    fields: dict[AutomationConditionField, str], refs: Sequence[str]
) -> dict[AutomationConditionField, str]:
    kinds = sorted({r.split(":", 1)[0] for r in refs})
    return {**fields, AutomationConditionField.ENTITY_KIND: ",".join(kinds)}


async def triggers(
    session: AsyncSession, trigger: AutomationTrigger, since: datetime
) -> list[Trigger]:
    found: list[Trigger] = []
    if trigger.kind is AutomationTriggerKind.SIGNAL_RECEIVED:
        signals = await session.scalars(
            select(db.Signal)
            .where(db.Signal.received_at >= since, db.Signal.kind == trigger.signal_kind)
            .order_by(db.Signal.received_at, db.Signal.id)
            .limit(MAX_EVENTS)
        )
        for signal in signals:
            refs = tuple(r for r in signal.entity_refs if isinstance(r, str))
            fields = {
                AutomationConditionField.SOURCE_ID: signal.source_id,
                AutomationConditionField.SEVERITY: signal.severity.value,
            }
            if signal.ticket_id is not None:
                fields.update(await _ticket_fields(session, signal.ticket_id))
            origin = await session.get(db.SignalFlowOrigin, signal.id)
            found.append(
                Trigger(
                    str(signal.id),
                    signal.received_at,
                    signal.ticket_id,
                    _with_entities(fields, refs),
                    refs,
                    (origin.flow_id, origin.version) if origin is not None else None,
                    ticket_tags=await _ticket_tags(session, signal.ticket_id),
                    signal_testing=signal.testing,
                )
            )
        return found
    event_types = (
        ("ticket.created",)
        if trigger.kind is AutomationTriggerKind.TICKET_CREATED
        else STATE_CHANGE_EVENTS
    )
    events = await session.scalars(
        select(db.OutboxEvent)
        .where(
            db.OutboxEvent.event_type.in_(event_types),
            db.OutboxEvent.aggregate_type == "ticket",
            db.OutboxEvent.occurred_at >= since,
        )
        .order_by(db.OutboxEvent.occurred_at, db.OutboxEvent.id)
        .limit(MAX_EVENTS)
    )
    for event in events:
        if (
            trigger.kind is AutomationTriggerKind.STATE_CHANGED
            and event.payload.get("toState") != trigger.to_state
        ):
            continue
        fields = await _ticket_fields(session, event.aggregate_id)
        if not fields:
            continue
        if trigger.ticket_types and fields[AutomationConditionField.TICKET_TYPE] not in {
            t.value for t in trigger.ticket_types
        }:
            continue
        refs = await _ticket_entities(session, event.aggregate_id)
        found.append(
            Trigger(
                str(event.event_id),
                event.occurred_at,
                event.aggregate_id,
                _with_entities(fields, refs),
                refs,
                ticket_tags=await _ticket_tags(session, event.aggregate_id),
            )
        )
    return found


class PlaybookStarter(Protocol):
    """What evaluation needs from the playbook engine (``PlaybookEngine``)."""

    async def start(
        self, ticket_id: str, request: PlaybookStart, *, started_by: str
    ) -> PlaybookRun: ...


@runtime_checkable
class PlaybookPreviewer(Protocol):
    """The engine's dry run of a whole playbook (``PlaybookEngine.preview``): changes
    nothing, starts nothing."""

    async def preview(
        self,
        playbook_id: str,
        ticket_id: str,
        inputs: Mapping[str, JsonValue],
        *,
        requested_by: str,
    ) -> PlaybookPreview: ...


def refusal_of(error: Exception) -> str:
    """What an automation run records for a refused playbook: the configuration's reason
    code (FT-031, ``playbook_config_missing`` and the like), else the error's class name."""
    if isinstance(error, PlaybookConfigError):
        return error.reason.value
    return type(error).__name__


DRY_RUN_PREFIX: Final = "dry_run: "
WOULD_START: Final = "would_start"
NOT_READY: Final = "not_ready"


async def _dry_run(
    engine: PlaybookStarter,
    rule: db.AutomationRule,
    ticket_id: str,
    inputs: dict[str, JsonValue],
    starter: str,
) -> str:
    """What the firing would do, without doing it: a preview when the engine has one."""
    if not isinstance(engine, PlaybookPreviewer):
        return WOULD_START
    try:
        plan = await engine.preview(rule.playbook_id, ticket_id, inputs, requested_by=starter)
    except (PlaybookError, PlaybookInputError, ValidationError) as error:
        return f"playbook_refused: {refusal_of(error)}"
    return WOULD_START if plan.ready else NOT_READY


@dataclass(frozen=True)
class Firing:
    rule_id: str
    trigger_ref: str
    status: AutomationRunStatus
    message: str | None = None


DISABLED_EVENT = "automation_rule.disabled"


async def _disable_if_enabler_lost(
    sessions: async_sessionmaker[AsyncSession], rule_id: str, now: datetime
) -> bool:
    """Whoever switched the rule on must still be an active ``soc_lead`` whenever it fires
    (review M4); otherwise the rule is switched off, audited, and does not fire.

    The roles are the directory's, which every validated ID token of the person updates
    (LV-040 RR-3); a role the IdP has not confirmed for
    ``vibesoar_policy.roles.STANDING_ROLES_MAX_UNCONFIRMED`` no longer counts
    (``standing_roles``), so a removal KNOTS never saw cannot keep the rule running."""
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        rule = await session.get(db.AutomationRule, rule_id, with_for_update=True)
        if rule is None or not rule.enabled:
            return True
        enabler = await session.get(db.User, rule.enabled_by) if rule.enabled_by else None
        if (
            enabler is not None
            and enabler.active
            and Role.SOC_LEAD.value in standing_roles(enabler.roles, enabler.roles_synced_at, now)
        ):
            return False
        lost = rule.enabled_by
        rule.enabled, rule.enabled_by, rule.enabled_at = False, None, None
        rule.enable_requested_by, rule.enable_requested_at = None, None
        rule.updated_at = now
        payload: dict[str, JsonValue] = {
            "ruleId": rule.id,
            "wasEnabled": True,
            "cancelledRequest": False,
            "reason": "the person who switched the rule on is no longer an active SOC lead",
            "enabledBy": lost,
        }
        session.add(
            db.OutboxEvent(
                event_type=DISABLED_EVENT,
                aggregate_type="automation_rule",
                aggregate_id=rule.id,
                actor_id=None,
                payload=payload,
            )
        )
    log.warning("automation rule switched off", rule=rule_id, reason="enabler_not_allowed")
    return True


async def evaluate(
    sessions: async_sessionmaker[AsyncSession],
    engine: PlaybookStarter,
    library: PlaybookLibrary,
    now: datetime,
    settings: AutomationSettings | None = None,
) -> list[Firing]:
    """Evaluate every enabled rule once against the events it has not seen yet."""
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        rules = list(
            await session.scalars(
                select(db.AutomationRule)
                .where(db.AutomationRule.enabled.is_(True))
                .order_by(db.AutomationRule.id)
            )
        )
    fired: list[Firing] = []
    for rule in rules:
        try:
            trigger = AutomationTrigger.model_validate(rule.trigger)
            conditions = [AutomationCondition.model_validate(c) for c in rule.conditions]
        except ValidationError:
            log.warning("automation rule invalid", rule=rule.id)
            continue
        if await _disable_if_enabler_lost(sessions, rule.id, now):
            continue
        since = max(rule.enabled_at or now, now - WINDOW)
        async with sessions() as session, session.begin():
            await apply_system_scope(session)
            candidates = await triggers(session, trigger, since)
            seen = set(
                await session.scalars(
                    select(db.AutomationRun.trigger_ref).where(
                        db.AutomationRun.rule_id == rule.id,
                        db.AutomationRun.trigger_ref.in_([c.ref for c in candidates] or [""]),
                    )
                )
            )
        for candidate in candidates:
            if candidate.ref in seen:
                continue
            fired.append(
                await _fire(
                    sessions,
                    engine,
                    library,
                    rule,
                    conditions,
                    candidate,
                    now,
                    settings or AutomationSettings(),
                )
            )
    return fired


def _flow_origin_allowed(rule: db.AutomationRule, settings: AutomationSettings) -> bool:
    """A signal a flow produced may start only a low-risk playbook that is explicitly
    marked for it (review M4)."""
    low = rule.max_risk_class in (None, RiskClass.LOW)
    return low and rule.playbook_id in settings.flow_origin_playbooks


async def _fire(
    sessions: async_sessionmaker[AsyncSession],
    engine: PlaybookStarter,
    library: PlaybookLibrary,
    rule: db.AutomationRule,
    conditions: list[AutomationCondition],
    candidate: Trigger,
    now: datetime,
    settings: AutomationSettings,
) -> Firing:
    status, message, run_id = AutomationRunStatus.SKIPPED, None, None
    dry_run = candidate.mode is AutomationMode.DRY_RUN
    origin = (
        f"signal from flow {candidate.origin[0]} v{candidate.origin[1]}"
        if candidate.origin is not None
        else None
    )
    bindings = {k: str(v) for k, v in rule.input_bindings.items() if isinstance(v, str)}
    if not all(holds(c, candidate.fields) for c in conditions):
        message = "conditions_not_met"
    elif candidate.ticket_id is None:
        message = "no_work_item"
    elif rule.playbook_id not in library or rule.enabled_by is None:
        message = "unknown_playbook"
    elif candidate.origin is not None and not _flow_origin_allowed(rule, settings):
        message = "flow_origin_not_allowed"
    else:
        inputs = inputs_for(library.get(rule.playbook_id), candidate.entity_refs, bindings)
        if isinstance(inputs, str):
            message = inputs
        elif dry_run:
            message = await _dry_run(engine, rule, candidate.ticket_id, inputs, rule.enabled_by)
        else:
            try:
                run = await engine.start(
                    candidate.ticket_id,
                    PlaybookStart(
                        playbook_id=rule.playbook_id,
                        inputs=inputs,
                        idempotency_key=f"automation:{rule.id}:{candidate.ref}"[:128],
                    ),
                    started_by=rule.enabled_by,
                )
                status, run_id = AutomationRunStatus.STARTED, uuid.UUID(run.id)
                message = origin
            except (PlaybookError, PlaybookInputError, ValidationError) as error:
                message = f"playbook_refused: {refusal_of(error)}"[:500]
    if dry_run:
        message = f"{DRY_RUN_PREFIX}{message}"[:500]
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        session.add(
            db.AutomationRun(
                id=uuid.uuid4(),
                rule_id=rule.id,
                triggered_at=now,
                trigger_ref=candidate.ref[:128],
                ticket_id=candidate.ticket_id,
                playbook_run_id=run_id,
                status=status,
                message=message,
            )
        )
    if origin is not None and status is AutomationRunStatus.SKIPPED:
        message = f"{message} ({origin})"[:500]
    log.info("automation evaluated", rule=rule.id, status=status.value, reason=message)
    return Firing(rule.id, candidate.ref, status, message)
