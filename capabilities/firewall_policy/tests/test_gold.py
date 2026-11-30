"""The test of `gold.ipynb` (NB-042): the newest inventory read of FortiGate becomes the
Gold rules, zones and the read with its rejected items, as the firewall gateway parses
them; NAC hosts follow their Silver records. Synthetic data only."""

from pathlib import Path
from typing import Final

from knots import Json, JsonObject
from knots.testing import Flow, FlowResult

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "gold.ipynb")
RULES: Final = "gold.firewall_policy.firewall_rules"
ZONES: Final = "gold.firewall_policy.zones"
READS: Final = "gold.firewall_policy.rulebase_reads"
HOSTS: Final = "gold.firewall_policy.nac_hosts"
READ: Final = "2026-10-28T09:00:00+00:00"
EARLIER: Final = "2026-10-28T08:45:00+00:00"


def named(*names: str) -> list[Json]:
    return [{"name": n} for n in names]


RULE_88: Final[JsonObject] = {
    "policyid": 88,
    "name": "Office-Clients-to-Srv-Finance-SMB",
    "srcintf": named("Office-Clients"),
    "dstintf": named("Srv-Finance"),
    "srcaddr": named("Office-Clients-Net"),
    "dstaddr": named("FS-ZH01"),
    "service": named("SMB"),
    "action": "accept",
    "status": "enable",
    "comments": "FW-REQ-31402: Finance only.",
    "provenance": {
        "requestTicketId": "FW-REQ-31402",
        "businessOwnerId": "rhuber",
        "technicalOwnerGroupId": "network-security",
        "reason": "Finance staff need SMB access to FS-ZH01.",
        "createdAt": "2022-03-14T09:12:00Z",
    },
    "hitCount": 48918,
    "lastHit": "2026-10-28T08:46:30Z",
    "firewall": "FW-ZH-01",
}
HOST: Final[JsonObject] = {
    "sourceId": "fortinac",
    "deviceId": "device:laptop-zh-0412",
    "ipId": "ip:192.0.2.45",
    "zoneId": "zone:office-clients",
    "vlan": 110,
    "quarantined": True,
    "switch": "sw-zh-03",
    "port": "Gi1/0/14",
    "posture": "non-compliant",
}


def item(
    entity_id: str,
    kind: str,
    attributes: Json,
    *,
    name: str = "fw-zh-01 #88",
    position: int = 0,
    observed: str = READ,
) -> JsonObject:
    return {
        "sourceId": "fortigate",
        "entityId": entity_id,
        "kind": kind,
        "displayName": name,
        "attributes": attributes,
        "observedAt": observed,
        "position": position,
    }


def read(observed: str = READ, items: int = 1) -> JsonObject:
    return {"sourceId": "fortigate", "observedAt": observed, "items": items}


def run(
    inventory: list[JsonObject] | None = None,
    hosts: list[JsonObject] | None = None,
    reads: list[JsonObject] | None = None,
) -> FlowResult:
    return FLOW.run(
        inputs={
            "silver.inventory@fortigate": list(inventory or []),
            "silver.inventory_reads@fortigate": list(reads or []),
            "silver.nac_observations@fortinac": list(hosts or []),
        }
    )


def test_a_rule_is_what_the_gateway_parses_with_its_provenance_and_place() -> None:
    result = run([item("firewall_rule:fw-zh-01-88", "firewall_rule", RULE_88, position=3)])
    assert result.records(RULES) == [
        {
            "sourceId": "fortigate",
            "ruleId": "firewall_rule:fw-zh-01-88",
            "policyId": 88,
            "name": "Office-Clients-to-Srv-Finance-SMB",
            "firewallId": "device:fw-zh-01",
            "sourceZoneIds": ["zone:office-clients"],
            "destinationZoneIds": ["zone:srv-finance"],
            "sourceAddresses": ["Office-Clients-Net"],
            "destinationAddresses": ["FS-ZH01"],
            "services": ["SMB"],
            "action": "accept",
            "enabled": True,
            "comments": "FW-REQ-31402: Finance only.",
            "hitCount": 48918,
            "lastHitAt": "2026-10-28T08:46:30+00:00",
            "requestTicketId": "FW-REQ-31402",
            "businessOwnerId": "rhuber",
            "technicalOwnerGroupId": "network-security",
            "reason": "Finance staff need SMB access to FS-ZH01.",
            "displayName": "fw-zh-01 #88",
            "sourceInterfaces": ["Office-Clients"],
            "destinationInterfaces": ["Srv-Finance"],
            "firewall": "FW-ZH-01",
            "provenanceReported": True,
            "createdAt": "2022-03-14T09:12:00+00:00",
            "position": 3,
            "seenAt": READ,
        }
    ]
    assert result.records(READS) == [{"sourceId": "fortigate", "observedAt": READ, "rejected": 0}]
    assert result.refused == []


def test_a_rule_without_provenance_says_so() -> None:
    bare = {**RULE_88, "provenance": None, "firewall": "", "lastHit": None, "srcintf": named("any")}
    [found] = run([item("firewall_rule:fw-zh-01-2", "firewall_rule", bare)]).records(RULES)
    assert (found["provenanceReported"], found["createdAt"], found["requestTicketId"]) == (
        False,
        None,
        None,
    )
    assert (found["firewallId"], found["firewall"], found["sourceZoneIds"]) == (
        None,
        "",
        ["zone:any"],
    )


def test_a_zone_is_what_the_gateway_reads() -> None:
    zone = item(
        "zone:office-clients",
        "zone",
        {"network": "192.0.2.0/24", "firewall": "fw-zh-01"},
        name="  Office-Clients ",
        position=4,
    )
    without = item("zone:internet", "zone", None, name="Internet", position=5)
    assert run([zone, without]).records(ZONES) == [
        {
            "sourceId": "fortigate",
            "zoneId": "zone:office-clients",
            "displayName": "Office-Clients",
            "network": "192.0.2.0/24",
            "position": 4,
            "seenAt": READ,
        },
        {
            "sourceId": "fortigate",
            "zoneId": "zone:internet",
            "displayName": "Internet",
            "network": None,
            "position": 5,
            "seenAt": READ,
        },
    ]


def test_the_items_the_gateway_refuses_are_the_reads_rejected_items() -> None:
    refused = [
        item("firewall_rule:a", "firewall_rule", {**RULE_88, "action": "allow"}),
        item("firewall_rule:b", "firewall_rule", {**RULE_88, "srcintf": []}),
        item("zone:-edge", "zone", {"network": "192.0.2.0/24"}),
        item("zone:wide", "zone", {"network": "n" * 44}),
        item("zone:lab", "zone", {"network": 24}),
    ]
    other = item("device:fw-zh-01", "device", {}, name="fw-zh-01")
    result = run([*refused, other])
    assert (result.records(RULES), result.records(ZONES)) == ([], [])
    assert result.records(READS) == [{"sourceId": "fortigate", "observedAt": READ, "rejected": 5}]


def test_only_the_newest_read_is_the_rulebase() -> None:
    removed = item("firewall_rule:fw-zh-01-40", "firewall_rule", {**RULE_88, "policyid": 40})
    result = run(
        [
            {**removed, "observedAt": EARLIER},
            item("firewall_rule:fw-zh-01-88", "firewall_rule", RULE_88, position=0),
            item(
                "firewall_rule:bad", "firewall_rule", {**RULE_88, "status": "on"}, observed=EARLIER
            ),
        ]
    )
    assert [r["ruleId"] for r in result.records(RULES)] == ["firewall_rule:fw-zh-01-88"]
    assert result.records(READS) == [{"sourceId": "fortigate", "observedAt": READ, "rejected": 0}]


def test_a_nac_host_is_where_it_is_connected() -> None:
    assert run(hosts=[HOST]).records(HOSTS) == [HOST]


def test_a_record_the_contract_refuses_is_counted_and_not_written() -> None:
    rule = item("firewall_rule:fw-zh-01-88", "firewall_rule", RULE_88)
    zone = item("zone:dmz", "zone", {"network": "198.51.100.0/28"}, name="DMZ", position=-1)
    result = run([rule, zone])
    assert result.records(ZONES) == []
    assert [r.dataset for r in result.refused] == [ZONES]
    assert len(result.records(RULES)) == 1


def test_nothing_read_is_nothing_written() -> None:
    assert run().written == []


def test_an_empty_read_after_a_full_one_is_an_empty_rulebase() -> None:
    """The rules of the earlier read stay in the window, but the newest read held none."""
    earlier = item("firewall_rule:fw-zh-01-88", "firewall_rule", RULE_88, observed=EARLIER)
    result = run([earlier], reads=[read(READ, items=0)])
    assert (result.records(RULES), result.records(ZONES)) == ([], [])
    assert result.records(READS) == [{"sourceId": "fortigate", "observedAt": READ, "rejected": 0}]


def test_an_empty_first_read_is_an_empty_rulebase() -> None:
    result = run(reads=[read(READ, items=0)])
    assert result.records(READS) == [{"sourceId": "fortigate", "observedAt": READ, "rejected": 0}]
    assert result.records(RULES) == []


def test_a_full_read_after_an_empty_one_is_the_rulebase_again() -> None:
    rule = item("firewall_rule:fw-zh-01-88", "firewall_rule", RULE_88)
    result = run([rule], reads=[read(READ, items=1)])
    assert [r["ruleId"] for r in result.records(RULES)] == ["firewall_rule:fw-zh-01-88"]
    assert result.records(READS) == [{"sourceId": "fortigate", "observedAt": READ, "rejected": 0}]
