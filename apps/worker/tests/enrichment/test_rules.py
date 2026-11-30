"""GP-001: one system note per ticket and effective rule with provenance (decision G1)."""

from collections.abc import Sequence

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all
from vibesoar_connectors_mock import FailureMode, demo
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextSectionKind
from vibesoar_db.models import ActivityEntry, AuditRecord, OutboxEvent
from vibesoar_worker.enrichment import EnrichmentService
from vibesoar_worker.enrichment.rules import MAX_NOTES_PER_RUN, RuleFinding, effective_rules
from vibesoar_worker.enrichment.store import RULE_EVENT_TYPE

from .conftest import INCIDENT, INCIDENT_TITLE, MakeTicket, World

NOTE = "SMB to FS-ZH01 allowed by rule #88, created by FW-REQ-31402"


def _rule(
    rule_id: str,
    policy_id: int,
    request: str | None,
    *,
    destinations: Sequence[str] = ("FS-ZH01",),
    action: str = "accept",
) -> dict[str, JsonValue]:
    link: JsonValue = (
        {"objectId": rule_id, "requestTicketId": request} if request is not None else None
    )
    return {
        "entityId": rule_id,
        "policyId": policy_id,
        "services": ["SMB"],
        "destinations": list(destinations),
        "action": action,
        "provenanceLink": link,
        "orphaned": link is None,
    }


def _path(rule_id: str | None, dst: str = "198.51.100.20") -> dict[str, JsonValue]:
    return {"deviceId": demo.LAPTOP, "dstIp": dst, "dstPort": 445, "ruleId": rule_id}


def test_the_effective_rule_with_a_request_ticket_is_found() -> None:
    data: dict[str, JsonValue] = {
        "paths": [_path(demo.RULE_88)],
        "rules": [_rule(demo.RULE_88, 88, demo.FIREWALL_REQUEST_ID)],
    }
    [finding] = effective_rules(data)
    assert finding == RuleFinding(
        rule_id=demo.RULE_88,
        request_ticket_id=demo.FIREWALL_REQUEST_ID,
        policy_id=88,
        services=("SMB",),
        destinations=("FS-ZH01",),
        allows=True,
    )
    assert finding.text() == NOTE


def test_orphaned_matching_only_and_malformed_rules_get_no_note() -> None:
    effective_but_orphaned = _rule(demo.RULE_12, 12, None)
    matches_but_not_effective = _rule("firewall_rule:fw-zh-01-90", 90, "FW-REQ-1")
    malformed_id = _rule("firewall_rule:bad id", 91, "FW-REQ-2")
    not_a_rule = _rule("device:fs-zh01", 92, "FW-REQ-3")
    data: dict[str, JsonValue] = {
        "paths": [_path(demo.RULE_12), _path(demo.RULE_88), _path("firewall_rule:bad id")],
        "rules": [
            effective_but_orphaned,
            matches_but_not_effective,
            malformed_id,
            not_a_rule,
            "not a rule",
            _rule(demo.RULE_88, 88, demo.FIREWALL_REQUEST_ID),
        ],
    }
    assert [f.rule_id for f in effective_rules(data)] == [demo.RULE_88]
    assert effective_rules({}) == []
    assert effective_rules({"paths": "x", "rules": 3}) == []


def test_a_rule_to_all_names_the_reached_addresses_and_a_deny_says_blocked() -> None:
    rule = "firewall_rule:fw-zh-01-7"
    data: dict[str, JsonValue] = {
        "paths": [_path(rule, f"198.51.100.{n}") for n in range(1, 6)],
        "rules": [_rule(rule, 7, "FW-REQ-2", destinations=("all",), action="deny")],
    }
    [finding] = effective_rules(data)
    assert finding.text() == (
        "SMB to 198.51.100.1, 198.51.100.2, 198.51.100.3 and 2 more blocked by rule #7, "
        "created by FW-REQ-2"
    )


def test_at_most_ten_notes_per_run() -> None:
    rules = [f"firewall_rule:fw-zh-01-{n}" for n in range(100, 120)]
    data: dict[str, JsonValue] = {
        "paths": [_path(r) for r in rules],
        "rules": [_rule(r, n, "FW-REQ-1") for n, r in enumerate(rules)],
    }
    assert len(effective_rules(data)) == MAX_NOTES_PER_RUN


async def _rule_events(
    sessions: async_sessionmaker[AsyncSession], ticket_id: str
) -> list[OutboxEvent]:
    async with sessions() as session:
        rows = await session.scalars(
            select(OutboxEvent)
            .where(OutboxEvent.aggregate_id == ticket_id, OutboxEvent.event_type == RULE_EVENT_TYPE)
            .order_by(OutboxEvent.id)
        )
        return list(rows)


async def _drain_activity(sessions: async_sessionmaker[AsyncSession]) -> None:
    while True:
        async with sessions() as session, session.begin():
            if await process_pending(session) == 0:
                return


async def _rule_notes(sessions: async_sessionmaker[AsyncSession], ticket_id: str) -> list[str]:
    async with sessions() as session:
        rows = await session.scalars(
            select(ActivityEntry.text_md).where(
                ActivityEntry.ticket_id == ticket_id, ActivityEntry.entity_ref == demo.RULE_88
            )
        )
        return list(rows)


async def test_one_note_per_ticket_and_rule_across_repeated_enrichments(
    service: EnrichmentService,
    make_ticket: MakeTicket,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    """Enriched again before the activity writer ran (the event is pending), after it ran
    (the event is a note), then a refresh of the network section only and one where the
    section changed: one note.

    The refreshes pass no entity ids: they find the laptop as a refresh of a detected
    incident does, through the activity entry of the alert's primary entity (detection's
    ``entityRef``). Without it the title's hostname counts only if the entity graph knows its
    alias, which this database has only after another test wrote it."""
    incident = await make_ticket(
        INCIDENT, title=INCIDENT_TITLE, state="contained", entity_refs=(demo.LAPTOP,)
    )
    first = await service.enrich(incident, entity_ids=world.alert_entity_ids)
    assert first is not None
    assert first.rules_noted == [demo.RULE_88], "rule #12 is orphaned, #40 is the proxy's"

    again = await service.enrich(incident, entity_ids=world.alert_entity_ids)
    await _drain_activity(sessions)
    third = await service.enrich(incident, entity_ids=world.alert_entity_ids)
    world.suite.fortinac.inject_failure(FailureMode.UNREACHABLE)
    fourth = await service.enrich(incident, kinds=[ContextSectionKind.NETWORK])
    world.suite.fortinac.clear_failure()
    fifth = await service.enrich(incident, kinds=[ContextSectionKind.NETWORK])

    for report in (again, third, fourth, fifth):
        assert report is not None
        assert report.rules_noted == []
    assert fourth is not None
    assert fourth.sections[ContextSectionKind.NETWORK].data["rules"], "rules still found"

    [event] = await _rule_events(sessions, incident)
    assert event.aggregate_type == "ticket"
    assert event.actor_id is None
    assert event.payload == {
        "verb": "found",
        "object": NOTE,
        "via": "fortigate",
        "viaLabel": "FortiGate",
        "entityRef": demo.RULE_88,
        "requestTicketId": demo.FIREWALL_REQUEST_ID,
    }
    serialised = str(event.payload)
    assert "jmeier" not in serialised
    assert demo.LAPTOP_IP not in serialised

    await _drain_activity(sessions)
    assert await _rule_notes(sessions, incident) == [f"KNOTS found {NOTE} via FortiGate"]

    async with sessions() as session, session.begin():
        await session.run_sync(lambda s: append_all(s))
        audited = await session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .where(
                AuditRecord.action == RULE_EVENT_TYPE,
                AuditRecord.details["eventId"].astext == str(event.event_id),
            )
        )
    assert audited == 1, "one audit record per note"


async def test_a_comment_about_the_rule_does_not_replace_the_note(
    service: EnrichmentService,
    incident: str,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    """An analyst's comment carries no ``entityRef`` live, and other notes about the rule
    (an action on it, say) are not the provenance note: only our own events count."""
    async with sessions() as session, session.begin():
        session.add(
            ActivityEntry(
                ticket_id=incident,
                kind="system",
                text_md="R. Keller ran Narrow rule via FortiGate",
                entity_ref=demo.RULE_88,
                event_ref="not-a-uuid",
                classification="confidential",
            )
        )

    report = await service.enrich(incident, entity_ids=world.alert_entity_ids)

    assert report is not None
    assert report.rules_noted == [demo.RULE_88]
    assert len(await _rule_events(sessions, incident)) == 1


async def test_without_the_firewall_no_note_and_the_next_run_writes_it(
    service: EnrichmentService,
    incident: str,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    world.suite.fortigate.inject_failure(FailureMode.UNREACHABLE)
    down = await service.enrich(incident, entity_ids=world.alert_entity_ids)
    world.suite.fortigate.clear_failure()
    up = await service.enrich(incident, entity_ids=world.alert_entity_ids)

    assert down is not None
    assert down.rules_noted == []
    assert up is not None
    assert up.rules_noted == [demo.RULE_88]
    assert len(await _rule_events(sessions, incident)) == 1
