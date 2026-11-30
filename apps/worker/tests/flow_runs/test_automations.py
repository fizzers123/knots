"""Automations run VS-022 response playbooks on events, once per event, with the person
who switched the rule on as the starter; risky rules require approval to switch on."""

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, text

from vibesoar_connector_sdk import ActionCatalog
from vibesoar_connector_sdk.catalog import ActionSpec
from vibesoar_contracts.automations import (
    AutomationRunStatus,
    AutomationTrigger,
    AutomationTriggerKind,
)
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.playbooks import (
    PlaybookMode,
    PlaybookRefusalReason,
    PlaybookRun,
    PlaybookRunStatus,
    PlaybookStart,
)
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db import models as db
from vibesoar_worker.flows import automations
from vibesoar_worker.playbooks.configuration import ConfigRefusal
from vibesoar_worker.playbooks.engine import PlaybookConfigError, PlaybookNotApplicableError
from vibesoar_worker.playbooks.loader import PlaybookLibrary

from .conftest import Repo, Sessions, register

NOW = datetime(2026, 10, 30, 12, tzinfo=UTC)
TICKET = "SEC-INC-0001"
LIBRARY = PlaybookLibrary.builtin()


def catalog(risk: RiskClass = RiskClass.MEDIUM) -> ActionCatalog:
    ids = ("mail.block_sender", "mail.purge", "entra.revoke_sessions")
    return ActionCatalog(
        ActionSpec(
            id=i,
            connector_id="mock",
            capability=Capability.ORCHESTRATION,
            title=i,
            risk_class=risk if i == "mail.purge" else RiskClass.LOW,
            supports_dry_run=True,
        )
        for i in ids
    )


@dataclass
class FakeEngine:
    started: list[tuple[str, PlaybookStart, str]] = field(default_factory=list)
    refuse: bool = False

    async def start(
        self, ticket_id: str, request: PlaybookStart, *, started_by: str
    ) -> PlaybookRun:
        if self.refuse:
            msg = "not an incident"
            raise PlaybookNotApplicableError(msg)
        self.started.append((ticket_id, request, started_by))
        return PlaybookRun(
            id=str(uuid.uuid5(uuid.NAMESPACE_URL, request.idempotency_key)),
            playbook_id=request.playbook_id,
            playbook_version=1,
            ticket_id=ticket_id,
            started_by=started_by,
            mode=PlaybookMode.BUILTIN,
            status=PlaybookRunStatus.RUNNING,
        )


async def rules_and_signals(
    owner: Sessions, *, enabled_at: datetime = NOW - timedelta(minutes=5)
) -> None:
    async with owner() as session, session.begin():
        await automations.install_builtin_rules(session, LIBRARY, catalog(), NOW)
        rule = await session.get(db.AutomationRule, "phishing-purge-reported")
        assert rule is not None
        rule.enable_requested_by, rule.enable_requested_at = "admin1", enabled_at
        rule.enabled, rule.enabled_by, rule.enabled_at = True, "lead1", enabled_at
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
        for index, (source, ticket, refs) in enumerate(
            [
                ("report-phishing", TICKET, ["mail:m1@phish.example", "domain:phish.example"]),
                ("report-phishing", None, ["mail:m2@phish.example", "domain:phish.example"]),
                ("defender-office", TICKET, ["mail:m3@phish.example", "domain:phish.example"]),
                ("report-phishing", TICKET, ["user:rkeller"]),
            ]
        ):
            session.add(
                db.Signal(
                    id=uuid.uuid4(),
                    source_id=source,
                    external_id=f"x-{index}",
                    kind=SignalKind.REPORTED_MAIL,
                    severity=SignalSeverity.MEDIUM,
                    title="Reported mail",
                    observed_at=NOW - timedelta(minutes=2),
                    received_at=NOW - timedelta(minutes=1),
                    entity_refs=refs,
                    ticket_id=ticket,
                    disposition=SignalDisposition.CORRELATED if ticket else SignalDisposition.NEW,
                )
            )


async def automation_runs(owner: Sessions) -> list[db.AutomationRun]:
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        return list(
            await session.scalars(select(db.AutomationRun).order_by(db.AutomationRun.message))
        )


async def test_builtin_rules_are_off_and_risky_ones_require_approval(owner: Sessions) -> None:
    """``endpoint.isolate`` is not in this catalog: an unknown action counts as critical."""
    async with owner() as session, session.begin():
        added = await automations.install_builtin_rules(session, LIBRARY, catalog(), NOW)
        again = await automations.install_builtin_rules(session, LIBRARY, catalog(), NOW)
        rules = {r.id: r for r in await session.scalars(select(db.AutomationRule))}
    assert sorted(added) == ["isolate-critical-edr", "phishing-purge-reported"]
    assert again == []
    phishing, isolate = rules["phishing-purge-reported"], rules["isolate-critical-edr"]
    assert (phishing.enabled, phishing.max_risk_class, phishing.requires_approval) == (
        False,
        RiskClass.MEDIUM,
        True,
    )
    assert (isolate.max_risk_class, isolate.requires_approval) == (RiskClass.CRITICAL, True)


def test_low_risk_playbooks_do_not_require_approval() -> None:
    definition = LIBRARY.get("phishing-purge")
    assert automations.max_risk(definition, catalog(RiskClass.LOW)) is RiskClass.LOW


async def test_each_event_fires_a_rule_once(sessions: Sessions, owner: Sessions) -> None:
    await rules_and_signals(owner)
    engine = FakeEngine()
    fired = await automations.evaluate(sessions, engine, LIBRARY, NOW)
    by_reason = sorted((f.status.value, f.message) for f in fired)
    assert by_reason == [
        ("skipped", "conditions_not_met"),
        ("skipped", "inputs_missing"),
        ("skipped", "no_work_item"),
        ("started", None),
    ]
    [(ticket, request, starter)] = engine.started
    assert (ticket, starter, request.playbook_id) == (TICKET, "lead1", "phishing-purge")
    assert request.inputs == {"sender": "phish.example", "messageIds": ["mail:m1@phish.example"]}
    runs = await automation_runs(owner)
    assert len(runs) == 4
    started = next(r for r in runs if r.status is AutomationRunStatus.STARTED)
    assert started.ticket_id == TICKET
    assert started.playbook_run_id is not None

    assert await automations.evaluate(sessions, engine, LIBRARY, NOW) == []
    assert len(engine.started) == 1


async def test_events_before_the_rule_was_switched_on_do_not_fire(
    sessions: Sessions, owner: Sessions
) -> None:
    await rules_and_signals(owner, enabled_at=NOW)
    assert await automations.evaluate(sessions, FakeEngine(), LIBRARY, NOW) == []


async def test_a_refused_playbook_is_a_skipped_run(sessions: Sessions, owner: Sessions) -> None:
    await rules_and_signals(owner)
    fired = await automations.evaluate(sessions, FakeEngine(refuse=True), LIBRARY, NOW)
    assert ("skipped", "playbook_refused: PlaybookNotApplicableError") in {
        (f.status.value, f.message) for f in fired
    }


async def test_a_single_entity_input_with_two_candidates_is_refused(
    sessions: Sessions, owner: Sessions
) -> None:
    """Review L1: explicit bindings, and no guessing between candidates."""
    await rules_and_signals(owner)
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
        await session.execute(
            text(
                "UPDATE signals SET entity_refs = "
                '\'["mail:m1@phish.example", "domain:a.example", "domain:b.example"]\''
                " WHERE external_id = 'x-0'"
            )
        )
    fired = await automations.evaluate(sessions, FakeEngine(), LIBRARY, NOW)
    assert ("skipped", "ambiguous_input") in {(f.status.value, f.message) for f in fired}


async def test_a_rule_whose_enabler_is_no_longer_a_soc_lead_switches_itself_off(
    sessions: Sessions, owner: Sessions
) -> None:
    """Review M4."""
    await rules_and_signals(owner)
    async with owner() as session, session.begin():
        await session.execute(text("UPDATE users SET roles = '{analyst_l2}' WHERE id = 'lead1'"))
    try:
        engine = FakeEngine()
        assert await automations.evaluate(sessions, engine, LIBRARY, NOW) == []
        assert engine.started == []
        async with owner() as session:
            rule = await session.get(db.AutomationRule, "phishing-purge-reported")
            events = list(await session.scalars(select(db.OutboxEvent)))
        assert rule is not None
        assert (rule.enabled, rule.enabled_by, rule.enable_requested_by) == (False, None, None)
        [event] = events
        assert (event.event_type, event.aggregate_id, event.actor_id) == (
            "automation_rule.disabled",
            "phishing-purge-reported",
            None,
        )
    finally:
        async with owner() as session, session.begin():
            await session.execute(text("UPDATE users SET roles = '{soc_lead}' WHERE id = 'lead1'"))


async def test_a_soc_lead_role_the_idp_stopped_confirming_switches_the_rule_off(
    sessions: Sessions, owner: Sessions
) -> None:
    """LV-040 RR-3: ``users.roles`` last confirmed by an ID token more than 30 days ago
    no longer carries the enabler's authority (a removal KNOTS never saw); a recent
    confirmation does."""
    await rules_and_signals(owner)
    set_synced = "UPDATE users SET roles_synced_at = :at WHERE id = 'lead1'"
    try:
        async with owner() as session, session.begin():
            await session.execute(text(set_synced), {"at": NOW - timedelta(days=1)})
        engine = FakeEngine()
        assert await automations.evaluate(sessions, engine, LIBRARY, NOW) != []
        assert engine.started != []

        async with owner() as session, session.begin():
            await session.execute(text(set_synced), {"at": NOW - timedelta(days=31)})
        later = NOW + timedelta(minutes=1)
        assert await automations.evaluate(sessions, FakeEngine(), LIBRARY, later) == []
        async with owner() as session:
            rule = await session.get(db.AutomationRule, "phishing-purge-reported")
        assert rule is not None
        assert (rule.enabled, rule.enabled_by) == (False, None)
    finally:
        async with owner() as session, session.begin():
            await session.execute(text(set_synced), {"at": None})


async def test_a_signal_from_a_flow_starts_only_a_marked_low_risk_playbook(
    sessions: Sessions, owner: Sessions, repo: Repo
) -> None:
    """Review M4: the flow version is named, and a risky playbook does not start."""
    await rules_and_signals(owner)
    repo.copy_flow("report-phishing")
    commit = repo.commit("Reported phishing flow")
    await register(owner, repo, "report-phishing", commit, source_id="report-phishing")
    async with owner() as session, session.begin():
        run_id = await session.scalar(select(db.FlowRun.id))
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        signal = await session.scalar(select(db.Signal.id).where(db.Signal.external_id == "x-0"))
        session.add(
            db.SignalFlowOrigin(
                signal_id=signal, flow_id="report-phishing", version=1, run_id=run_id
            )
        )
    engine = FakeEngine()
    fired = await automations.evaluate(sessions, engine, LIBRARY, NOW)
    assert (
        "skipped",
        "flow_origin_not_allowed (signal from flow report-phishing v1)",
    ) in {(f.status.value, f.message) for f in fired}
    assert engine.started == []


def test_a_configuration_refusal_records_its_reason_code() -> None:
    """FT-031: a rule whose playbook has no valid configuration records why."""
    refusal = ConfigRefusal(PlaybookRefusalReason.PLAYBOOK_CONFIG_MISSING, "ioc-block")
    assert automations.refusal_of(PlaybookConfigError(refusal)) == "playbook_config_missing"
    not_applicable = PlaybookNotApplicableError("not an incident")
    assert automations.refusal_of(not_applicable) == "PlaybookNotApplicableError"


async def test_a_state_changed_trigger_sees_the_closing_of_a_breach(owner: Sessions) -> None:
    """AN-059: a breach's closing is recorded as ``breach.closed`` in place of
    ``ticket.transitioned``, with the same ``toState``; a ``state_changed`` rule still sees
    it. Other module events that move a state stay out, as before."""
    ids = {kind: uuid.uuid4() for kind in automations.STATE_CHANGE_EVENTS}
    async with owner() as session, session.begin():
        for kind, event_id in [*ids.items(), ("breach.signed_off", uuid.uuid4())]:
            session.add(
                db.OutboxEvent(
                    event_id=event_id,
                    event_type=kind,
                    aggregate_type="ticket",
                    aggregate_id=TICKET,
                    actor_id="lead1",
                    payload={"ticketId": TICKET, "fromState": "notifying", "toState": "closed"},
                    occurred_at=NOW - timedelta(minutes=1),
                )
            )
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
        closing = AutomationTrigger(kind=AutomationTriggerKind.STATE_CHANGED, to_state="closed")
        found = await automations.triggers(session, closing, NOW - timedelta(minutes=5))
        assert sorted(t.ref for t in found) == sorted(str(i) for i in ids.values())
        created = AutomationTrigger(kind=AutomationTriggerKind.TICKET_CREATED)
        assert await automations.triggers(session, created, NOW - timedelta(minutes=5)) == []
