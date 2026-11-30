"""BD-006: a rule the network section shows opens in the drawer, over HTTP.

SEC-INC-48240's rule #61 was on the work item ("Rule #61 · No request") but not in the
entity graph, so ``getEntity`` answered 404 and the drawer said "This entity does not
exist". The worker now resolves the section's rules and zones into the graph
(``vibesoar_worker.enrichment.graph``); here the API reads what it wrote.
"""

from datetime import UTC, datetime

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.entities import Entity, Neighbourhood, Provenance
from vibesoar_contracts.enums import Classification, EntityKind, Role
from vibesoar_contracts.firewall import FirewallRule
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_worker.enrichment.graph import AddressBook, resolve_network, rule_snapshot

pytestmark = pytest.mark.usefixtures("demo")

RULE_61 = "firewall_rule:fw-zh-01-61"
NOW = datetime(2026, 10, 28, 9, tzinfo=UTC)


def url(path: str) -> str:
    return API_PREFIX + path


def _network_section() -> dict[str, JsonValue]:
    """The network section of SEC-INC-48240 as the worker builds it (shortened)."""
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
            "technicalOwnerGroupId": "network-security",
            "reason": "Opened for vendor updates during the 2025 migration; no request on record.",
        },
        "provenanceLink": None,
        "orphaned": True,
    }
    book = AddressBook(
        [
            {"name": "PAY-ZH-T-APP01", "type": "ipmask", "subnet": "198.51.100.203/32"},
            {"name": "all", "type": "ipmask", "subnet": "0.0.0.0/0"},
        ]
    )
    rule["policy"] = rule_snapshot(rule, book)
    return {
        "nac": [{"deviceId": "device:pay-zh-t-app01", "zoneId": "zone:srv-payments-test"}],
        "paths": [{"deviceId": "device:pay-zh-t-app01", "ruleId": RULE_61, "policyId": 61}],
        "rules": [rule],
    }


async def test_before_the_worker_resolved_it_the_rule_is_404(client: httpx.AsyncClient) -> None:
    """What the drawer showed: the rule the work item links is unknown to the graph."""
    response = await client.get(url(f"/entities/{RULE_61}"))
    assert response.status_code == 404


async def test_the_rule_opens_with_its_fields_provenance_and_zones(
    session: AsyncSession, client: httpx.AsyncClient
) -> None:
    report = await resolve_network(session, _network_section(), NOW)
    assert RULE_61 in report.created
    assert "zone:srv-payments-test" in report.created

    response = await client.get(url(f"/entities/{RULE_61}"))
    assert response.status_code == 200
    entity = Entity.model_validate(response.json())
    assert entity.kind is EntityKind.FIREWALL_RULE
    assert entity.display_name == "Rule #61 Srv-Payments-Test-to-Internet"
    assert entity.sources == ["fortigate"]
    assert entity.attributes["firewall"] == "fw-zh-01"
    assert entity.attributes["service"] == "HTTPS"
    assert entity.attributes["hitCount"] == 2224

    provenance = await client.get(url(f"/entities/{RULE_61}/provenance"))
    assert provenance.status_code == 200
    record = Provenance.model_validate(provenance.json())
    assert record.request_ticket_id is None, "No request: orphaned"
    assert record.technical_owner_group_id == "network-security"
    assert "no request on record" in record.reason
    assert record.next_review_at is not None

    around = await client.get(url(f"/entities/{RULE_61}/neighbourhood?depth=1"))
    assert around.status_code == 200
    nodes = {e.id for e in Neighbourhood.model_validate(around.json()).entities}
    assert {"zone:srv-payments-test", "zone:internet"} <= nodes

    zone = await client.get(url("/entities/zone:srv-payments-test"))
    assert zone.status_code == 200, "the NAC zone link opens too"
    assert zone.json()["displayName"] == "Srv-Payments-Test"


async def test_the_rule_is_a_firewall_rule_of_the_rule_list(
    session: AsyncSession, client: httpx.AsyncClient
) -> None:
    """The header's "Rule #61" link goes to /rules/61, which looks the number up in
    ``listFirewallRules``: the resolved rule carries a valid snapshot, so it is found."""
    await resolve_network(session, _network_section(), NOW)
    response = await client.get(url("/firewall/rules"))
    assert response.status_code == 200
    rules = [FirewallRule.model_validate(r) for r in response.json()]
    [rule] = [r for r in rules if r.id == RULE_61]
    assert rule.rule.policy_id == 61
    assert rule.rule.source_zone_id == "zone:srv-payments-test"
    assert rule.rule.ports == [443]


async def test_need_to_know_is_unchanged(
    session: AsyncSession, client: httpx.AsyncClient, app: FastAPI
) -> None:
    """The rule is internal staff data: a caller without a business role still gets 404."""
    await resolve_network(session, _network_section(), NOW)
    admin = Principal(
        user_id="admin1",
        display_name="Admin",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        group_ids=frozenset(),
        max_classification=Classification.INTERNAL,
        grants=frozenset(),
    )
    app.dependency_overrides[get_principal] = lambda: admin
    assert (await client.get(url(f"/entities/{RULE_61}"))).status_code == 404
    assert (await client.get(url(f"/entities/{RULE_61}/provenance"))).status_code == 404
