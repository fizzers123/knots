"""NB-032: ``silver-fortigate`` on the demo world equals today's reads and the gateway.

- ``silver.events`` and ``silver.inventory``: today's ``fetch_events`` and
  ``fetch_inventory`` output (``support.assert_generic``);
- ``silver.firewall_policies``: the policies the firewall gateway keeps
  (``vibesoar_api.firewall.gateway.FirewallGateway.inventory``, run on the same world:
  ``parse_policy`` per rule), field for field with their provenance; the Silver notebook
  rejects as many items as the gateway counts (``Inventory.rejected``: the rules
  ``parse_policy`` refuses and the zones ``FortiGateZone`` refuses), and the same ones.

Malformed items are added to the world's page (synthetic, fictional), so both sides read
the same bytes.
"""

import re
from pathlib import Path
from typing import Final

from pydantic import JsonValue

from vibesoar_api.firewall.fortigate import parse_policy
from vibesoar_api.firewall.gateway import FirewallGateway, Inventory, InventoryPolicy
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.silver import FirewallRuleRecord, RuleAction

from .support import (
    Extra,
    Silver,
    Today,
    assert_generic,
    assert_storable,
    consume,
    read_today,
    run_silver,
)

SOURCE: Final = "fortigate"
Json = dict[str, JsonValue]
SLUG: Final = re.compile(r"[^a-z0-9._-]+")


def _named(*names: str) -> list[JsonValue]:
    return [{"name": n} for n in names]


def _rule(policy_id: int, **fields: JsonValue) -> Json:
    attributes: Json = {
        "policyid": policy_id,
        "name": f"NB032-Rule-{policy_id}",
        "srcintf": _named("Office-Clients"),
        "dstintf": _named("Srv-Finance"),
        "srcaddr": _named("Office-Clients-Net"),
        "dstaddr": _named("FS-ZH01"),
        "service": _named("HTTPS"),
        "action": "accept",
        "status": "enable",
        "comments": "Synthetic NB-032 rule",
        "hitCount": 0,
        "lastHit": None,
        "firewall": "fw-zh-01",
        **fields,
    }
    return {
        **attributes,
        "@knots.entity": {
            "entityId": f"firewall_rule:fw-zh-01-{policy_id}",
            "kind": "firewall_rule",
            "displayName": f"fw-zh-01 #{policy_id}",
        },
    }


def _zone(key: str, network: JsonValue) -> Json:
    return {
        "network": network,
        "firewall": "fw-zh-01",
        "@knots.entity": {"entityId": f"zone:{key}", "kind": "zone", "displayName": key},
    }


POLICIES: Final = Extra(
    "/cmdb/firewall/policy",
    "results",
    after=(
        _rule(
            9001,
            status="disable",
            firewall="",
            provenance=None,
            srcintf=_named("any"),
            lastHit="2026-10-01T10:00:00Z",
            hitCount=7,
        ),
        _rule(
            9002,
            provenance={
                "requestTicketId": "FW-REQ-90020",
                "businessOwnerId": "rhuber",
                "technicalOwnerGroupId": "network-security",
                "reason": "Synthetic request",
            },
            service=_named("SMB", "RDP"),
        ),
        _rule(
            9008,
            provenance={
                "requestTicketId": "CHG0031408",
                "businessOwnerId": "R. Huber",
                "technicalOwnerGroupId": "Network Security",
            },
        ),
        _rule(9003, action="allow"),
        _rule(9004, srcintf=[]),
        _rule(9005, status="enabled"),
        _rule(9006, name="n" * 201),
        _rule(9007, policyid=-1),
        _zone("-edge", "192.0.2.0/24"),
        _zone("nb032-wide", "n" * 44),
        _zone("nb032-lab", "203.0.113.0/24"),
    ),
)


def _slug(kind: str, name: str) -> str:
    return f"{kind}:" + SLUG.sub("-", name.lower()).strip("-")


def project(found: InventoryPolicy) -> FirewallRuleRecord:
    """The contract's record of a policy the gateway keeps."""
    policy = found.policy
    provenance = policy.provenance
    return FirewallRuleRecord(
        source_id=SOURCE,
        rule_id=found.entity_id,
        policy_id=policy.policyid,
        name=policy.name,
        firewall_id=_slug("device", policy.firewall) if policy.firewall else None,
        source_zone_ids=[_slug("zone", n.name) for n in policy.srcintf],
        destination_zone_ids=[_slug("zone", n.name) for n in policy.dstintf],
        source_addresses=[n.name for n in policy.srcaddr],
        destination_addresses=[n.name for n in policy.dstaddr],
        services=[n.name for n in policy.service],
        action=RuleAction(policy.action.value),
        enabled=policy.status == "enable",
        comments=policy.comments,
        hit_count=policy.hit_count,
        last_hit_at=policy.last_hit,
        request_ticket_id=provenance.request_ticket_id if provenance else None,
        business_owner_id=provenance.business_owner_id if provenance else None,
        technical_owner_group_id=provenance.technical_owner_group_id if provenance else None,
        reason=provenance.reason if provenance else "",
    )


async def _inventory(registry: ConnectorRegistry) -> Inventory:
    return await FirewallGateway(registry, SOURCE).inventory()


async def _run(tmp_path: Path) -> tuple[Today, Silver, Inventory]:
    today = await read_today(SOURCE, tmp_path, [POLICIES])
    gateway = await consume(today, _inventory)
    return today, run_silver(SOURCE, today), gateway


async def test_events_and_inventory_are_todays_reads(tmp_path: Path) -> None:
    today, silver, _ = await _run(tmp_path)
    assert len(today.events) == 3
    assert len(today.inventory) == 19
    assert_generic(SOURCE, silver, today)
    assert_storable(SOURCE, silver)


async def test_policies_are_what_the_gateway_keeps(tmp_path: Path) -> None:
    _, silver, gateway = await _run(tmp_path)
    found = [FirewallRuleRecord.model_validate(r) for r in silver.records("firewall_policies")]
    assert found == [project(p) for p in gateway.policies]
    assert [r.policy_id for r in found] == [2, 12, 40, 88, 9001, 9002, 9008]
    held = found[6]
    assert (held.request_ticket_id, held.business_owner_id) == ("CHG0031408", "R. Huber")
    rule_88 = found[3]
    assert (rule_88.request_ticket_id, rule_88.business_owner_id) == ("FW-REQ-31402", "rhuber")
    assert rule_88.source_zone_ids == ["zone:office-clients"]
    assert rule_88.firewall_id == "device:fw-zh-01"
    orphan = found[4]
    assert (orphan.request_ticket_id, orphan.enabled, orphan.firewall_id) == (None, False, None)
    assert orphan.source_zone_ids == ["zone:any"]
    assert silver.items_of("firewall_policies") == [
        silver.by_entity[p.entity_id][0] for p in gateway.policies
    ]


async def test_the_rejects_are_the_gateways(tmp_path: Path) -> None:
    today, silver, gateway = await _run(tmp_path)
    assert gateway.rejected == 7
    assert len(silver.result.rejected) == gateway.rejected
    assert set(silver.result.rejected.values()) == {"schema"}
    refused: list[str] = []
    for item in today.inventory:
        if item.kind.value != "firewall_rule":
            continue
        try:
            parse_policy(item.attributes)
        except ValueError:
            refused.append(item.entity_id)
    zones = {z.entity_id for z in gateway.zones}
    refused += [
        i.entity_id for i in today.inventory if i.kind.value == "zone" and i.entity_id not in zones
    ]
    assert len(refused) == gateway.rejected
    assert set(silver.result.rejected) == silver.of_entities(refused)
    assert silver.result.ignored == []
