"""BD-006: the rules and zones a network section shows are nodes of the entity graph.

A rule on the firewall that the rulebase import has not seen yet (SEC-INC-48240's rule #61,
planted by its story) was on the work item, "Rule #61 · No request", but its link opened an
empty drawer: the graph did not know it.
"""

from datetime import UTC, datetime

from pydantic import JsonValue
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connectors_mock import FailureMode, demo
from vibesoar_contracts.enums import ContextSectionKind, EdgeKind, EntityKind
from vibesoar_contracts.firewall import RuleSnapshot
from vibesoar_db.models import Edge, Entity, EntityAlias, OutboxEvent, Provenance
from vibesoar_worker.enrichment import EnrichmentService
from vibesoar_worker.enrichment.graph import (
    AddressBook,
    network_objects,
    ports_for,
    rule_snapshot,
    zone_id,
)

from .conftest import World

RULE_61 = "firewall_rule:fw-zh-01-61"
C2 = "203.0.113.150"
NOW = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)


def _section_rule(**changes: JsonValue) -> dict[str, JsonValue]:
    """Rule #61 as the network section of SEC-INC-48240 holds it."""
    rule: dict[str, JsonValue] = {
        "entityId": RULE_61,
        "policyId": 61,
        "name": "Srv-Payments-Test-to-Internet",
        "firewall": "fw-zh-01",
        "srcZones": ["Srv-Payments-Test"],
        "dstZones": ["Internet"],
        "sources": ["PAY-ZH-T-APP01"],
        "destinations": ["all"],
        "services": ["HTTPS"],
        "action": "accept",
        "status": "enable",
        "hitCount": 2224,
        "lastHit": "2026-10-27T23:21:00Z",
        "comments": "Vendor updates during the 2025 migration",
        "provenance": {
            "requestTicketId": None,
            "businessOwnerId": None,
            "technicalOwnerGroupId": None,
            "reason": "Opened for vendor updates during the 2025 migration; no request on record.",
        },
        "provenanceLink": None,
        "orphaned": True,
    }
    rule.update(changes)
    return rule


BOOK = AddressBook(
    [
        {"name": "PAY-ZH-T-APP01", "type": "ipmask", "subnet": "198.51.100.203/32"},
        {"name": "all", "type": "ipmask", "subnet": "0.0.0.0/0"},
        {"name": "Vendor", "type": "fqdn", "subnet": None},
        {"name": "Srv-A", "type": "ipmask", "subnet": "198.51.100.40 255.255.255.255"},
        {"name": "Srv-B", "type": "ipmask", "subnet": "198.51.100.41/32", "memberOf": ["Srvs"]},
    ]
)


def test_zone_ids_follow_the_rulebase_import() -> None:
    assert zone_id("Srv-Payments-Test") == "zone:srv-payments-test"
    assert zone_id("Internet") == "zone:internet"
    assert zone_id("any") is None
    assert zone_id("  ") is None
    assert ports_for(["HTTPS", "HTTP"]) == [80, 443]
    assert ports_for(["HTTPS", "ALL"]) is None
    assert ports_for(["SOMETHING"]) is None


def test_the_rule_snapshot_of_rule_61() -> None:
    snapshot = rule_snapshot(_section_rule(), BOOK)
    assert snapshot is not None
    rule = RuleSnapshot.model_validate(snapshot)
    assert rule.policy_id == 61
    assert rule.source_zone_id == "zone:srv-payments-test"
    assert rule.destination_zone_id == "zone:internet"
    assert [(a.name, a.network) for a in rule.source_addresses] == [
        ("PAY-ZH-T-APP01", "198.51.100.203/32")
    ]
    assert [a.network for a in rule.destination_addresses] == ["0.0.0.0/0"]
    assert rule.ports == [443]
    assert rule.enabled is True


def test_no_snapshot_when_the_firewall_answer_is_incomplete() -> None:
    assert rule_snapshot(_section_rule(destinations=["Vendor"]), BOOK) is None, "FQDN object"
    assert rule_snapshot(_section_rule(sources=["Unknown"]), BOOK) is None
    assert rule_snapshot(_section_rule(srcZones=[]), BOOK) is None
    assert rule_snapshot(_section_rule(action="maybe"), BOOK) is None
    assert rule_snapshot(_section_rule(policyId="61"), BOOK) is None
    grouped = rule_snapshot(_section_rule(sources=["Srv-A", "Srvs"], status="disable"), BOOK)
    assert grouped is not None
    assert grouped["enabled"] is False
    assert grouped["sourceAddresses"] == [
        {"name": "Srv-A", "network": "198.51.100.40/32"},
        {"name": "Srv-B", "network": "198.51.100.41/32"},
    ]


def test_network_objects_names_rules_and_zones_and_drops_malformed_ones() -> None:
    seen = network_objects(
        {
            "rules": [
                _section_rule(policy={"policyId": 61}),
                _section_rule(entityId="firewall_rule:bad id"),
                _section_rule(entityId="device:pay-zh-t-app01"),
                _section_rule(entityId="firewall_rule:FW-ZH-01-62"),
                "not a rule",
            ],
            "nac": [
                {"deviceId": "device:pay-zh-t-app01", "zoneId": "zone:srv-payments-test"},
                {"deviceId": "device:pay-zh-t-leg01", "zoneId": "zone:quarantine"},
                {"deviceId": "device:x", "zoneId": "not a zone"},
            ],
        }
    )
    [rule] = seen.rules
    assert rule.entity_id == RULE_61
    assert rule.display_name == "Rule #61 Srv-Payments-Test-to-Internet"
    assert rule.source_zones == ("zone:srv-payments-test",)
    assert rule.destination_zones == ("zone:internet",)
    assert rule.attributes == {
        "classification": "internal",
        "policy": {"policyId": 61},
        "firewall": "fw-zh-01",
        "hitCount": 2224,
        "lastHit": "2026-10-27T23:21:00Z",
        "comments": "Vendor updates during the 2025 migration",
        "service": "HTTPS",
    }
    assert [(z.entity_id, z.display_name, z.source) for z in seen.zones] == [
        ("zone:srv-payments-test", "Srv-Payments-Test", "fortigate"),
        ("zone:internet", "Internet", "fortigate"),
        ("zone:quarantine", "quarantine", "fortinac"),
    ]
    assert network_objects({}).rules == []
    assert network_objects({"rules": 3, "nac": "x"}).zones == []


UNKNOWN_REQUEST = "FW-REQ-99999"
"""A request KNOTS does not know: its provenance is not recorded."""


def _plant_rule_61(world: World) -> None:
    """A rule on fw-zh-01 that the graph has never seen, and the laptop's beacon through it."""
    fortigate = world.suite.fortigate
    fortigate.add_policy(
        61,
        name="Office-Clients-to-Internet-Test",
        src_zone="Office-Clients",
        dst_zone="Internet",
        sources=["Office-Clients-Net"],
        destinations=["all"],
        services=["HTTPS"],
        action="accept",
        comments="Vendor updates",
        provenance={
            "requestTicketId": UNKNOWN_REQUEST,
            "businessOwnerId": "nobody",
            "technicalOwnerGroupId": None,
            "reason": "No request on record.",
        },
        hit_count=10,
    )
    fortigate.log_traffic(
        "bd6-beacon",
        NOW,
        RULE_61,
        (demo.LAPTOP, demo.LAPTOP_IP),
        (f"ip:{C2}", C2),
        443,
        "HTTPS",
        812,
    )


async def _forget(sessions: async_sessionmaker[AsyncSession], *entity_ids: str) -> None:
    """The session database is shared: start from a graph without these nodes."""
    async with sessions() as session, session.begin():
        await session.execute(
            delete(OutboxEvent).where(
                OutboxEvent.aggregate_type == "entity", OutboxEvent.aggregate_id.in_(entity_ids)
            )
        )
        await session.execute(delete(EntityAlias).where(EntityAlias.entity_id.in_(entity_ids)))
        await session.execute(delete(Entity).where(Entity.id.in_(entity_ids)))


async def _entity(sessions: async_sessionmaker[AsyncSession], entity_id: str) -> Entity | None:
    async with sessions() as session:
        return await session.scalar(select(Entity).where(Entity.id == entity_id))


async def test_a_rule_the_graph_does_not_know_becomes_a_node_with_zones_and_provenance(
    service: EnrichmentService,
    incident: str,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    _plant_rule_61(world)
    await _forget(sessions, RULE_61)
    assert await _entity(sessions, RULE_61) is None

    report = await service.enrich(incident, entity_ids=world.alert_entity_ids)

    assert report is not None
    rules = report.sections[ContextSectionKind.NETWORK].data["rules"]
    assert isinstance(rules, list)
    [shown] = [r for r in rules if isinstance(r, dict) and r["entityId"] == RULE_61]
    assert isinstance(shown["policy"], dict), "the section carries the normalized rule"
    assert RULE_61 in report.entities_resolved
    rule = await _entity(sessions, RULE_61)
    assert rule is not None
    assert rule.kind is EntityKind.FIREWALL_RULE
    assert rule.display_name == "Rule #61 Office-Clients-to-Internet-Test"
    assert rule.sources == ["fortigate"]
    assert rule.attributes["classification"] == "internal"
    assert rule.attributes["firewall"] == demo.FIREWALL_NAME
    assert rule.attributes["service"] == "HTTPS"
    assert rule.attributes["comments"] == "Vendor updates"
    snapshot = RuleSnapshot.model_validate(rule.attributes["policy"])
    assert (snapshot.source_zone_id, snapshot.destination_zone_id) == (
        demo.ZONE_OFFICE,
        demo.ZONE_INTERNET,
    )
    assert snapshot.ports == [443]

    async with sessions() as session:
        rows = await session.execute(select(Edge.to_id, Edge.kind).where(Edge.from_id == RULE_61))
        edges = {(to_id, kind) for to_id, kind in rows}
        zones = set(
            await session.scalars(
                select(Entity.id).where(Entity.id.in_([demo.ZONE_OFFICE, demo.ZONE_INTERNET]))
            )
        )
        provenance = await session.scalar(select(Provenance).where(Provenance.object_id == RULE_61))
        events = list(
            await session.scalars(
                select(OutboxEvent).where(
                    OutboxEvent.aggregate_type == "entity", OutboxEvent.aggregate_id == RULE_61
                )
            )
        )
    assert edges == {
        (demo.ZONE_OFFICE, EdgeKind.LOCATED_IN),
        (demo.ZONE_INTERNET, EdgeKind.ALLOWED_BY),
    }
    assert zones == {demo.ZONE_OFFICE, demo.ZONE_INTERNET}
    assert provenance is not None
    assert provenance.request_ticket_id is None, "an unknown request ticket is not recorded"
    assert provenance.business_owner_id is None, "an unknown owner is not recorded"
    assert provenance.reason == "No request on record."
    assert provenance.next_review_at is not None
    upserted = [e for e in events if e.event_type == "entity.upserted"]
    assert [e.payload for e in upserted] == [
        {"source": "fortigate", "created": True, "aliasesAdded": 1}
    ]
    assert "Vendor updates" not in str([e.payload for e in events]), "no attribute values"

    again = await service.enrich(incident, entity_ids=world.alert_entity_ids)
    assert again is not None
    assert again.entities_resolved == []
    async with sessions() as session:
        after = list(
            await session.scalars(
                select(OutboxEvent.id).where(
                    OutboxEvent.aggregate_type == "entity", OutboxEvent.aggregate_id == RULE_61
                )
            )
        )
    assert len(after) == len(events), "a second run changes nothing"


async def test_a_known_rule_keeps_what_the_import_wrote(
    service: EnrichmentService,
    incident: str,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    await _forget(sessions, demo.RULE_88)
    async with sessions() as session, session.begin():
        session.add(
            Entity(
                id=demo.RULE_88,
                kind=EntityKind.FIREWALL_RULE,
                display_name="Rule #88 Office-Clients to Srv-Finance",
                attributes={"classification": "confidential", "hitCount": 1, "hits90d": 7},
                sources=["fortigate"],
            )
        )
        await session.flush()
        await session.execute(delete(Provenance).where(Provenance.object_id == demo.RULE_88))
        session.add(Provenance(object_id=demo.RULE_88, reason="Owned by KNOTS"))

    report = await service.enrich(incident, entity_ids=world.alert_entity_ids)

    assert report is not None
    assert demo.RULE_88 not in report.entities_resolved
    rule = await _entity(sessions, demo.RULE_88)
    assert rule is not None
    assert rule.display_name == "Rule #88 Office-Clients to Srv-Finance"
    assert rule.attributes["classification"] == "confidential", "never lowered"
    assert rule.attributes["hitCount"] == 1, "the import's value stays"
    assert rule.attributes["hits90d"] == 7
    assert isinstance(rule.attributes["policy"], dict), "a missing key is added"
    async with sessions() as session:
        provenance = await session.scalar(
            select(Provenance).where(Provenance.object_id == demo.RULE_88)
        )
    assert provenance is not None
    assert provenance.reason == "Owned by KNOTS", "KNOTS owns provenance after the first time"


async def test_a_firewall_outage_resolves_nothing_and_fails_nothing(
    service: EnrichmentService,
    incident: str,
    world: World,
) -> None:
    world.suite.fortigate.inject_failure(FailureMode.UNREACHABLE)
    try:
        report = await service.enrich(incident, entity_ids=world.alert_entity_ids)
    finally:
        world.suite.fortigate.clear_failure()
    assert report is not None
    assert all(not e.startswith("firewall_rule:") for e in report.entities_resolved)
