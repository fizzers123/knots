"""Pure functions: FortiGate parsing, coverage, overlap, shadowing, path analysis, risk."""

import ipaddress
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from vibesoar_api.firewall.fortigate import (
    AddressBook,
    FortiGateAddress,
    parse_policy,
    ports_for,
    snapshot,
    zone_id,
)
from vibesoar_api.firewall.risk import Flow, assess, risk_class
from vibesoar_api.firewall.rulebase import Rule, analyse_path, covers, intersects
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.firewall import (
    AddressObject,
    FindingSeverity,
    FirewallChangeCreate,
    FirewallChangeKind,
    RiskFinding,
    RiskFindingKind,
    RuleAction,
    RuleSnapshot,
)

NOW = datetime(2026, 10, 30, 9, tzinfo=UTC)


def rule(
    policy_id: int,
    sources: list[str],
    destinations: list[str],
    ports: list[int] | None,
    *,
    action: RuleAction = RuleAction.ACCEPT,
    zones: tuple[str | None, str | None] = ("zone:office-clients", "zone:srv-finance"),
    enabled: bool = True,
) -> Rule:
    return Rule.of(
        f"firewall_rule:fw-zh-01-{policy_id}",
        RuleSnapshot(
            policy_id=policy_id,
            name=f"r{policy_id}",
            source_zone_id=zones[0],
            destination_zone_id=zones[1],
            source_addresses=[
                AddressObject(name=f"s{i}", network=n) for i, n in enumerate(sources)
            ],
            destination_addresses=[
                AddressObject(name=f"d{i}", network=n) for i, n in enumerate(destinations)
            ],
            services=["X"],
            ports=ports,
            action=action,
            enabled=enabled,
        ),
    )


OFFICE = "192.0.2.0/24"
FINANCE = "192.0.2.128/28"
SERVER = "198.51.100.20/32"


def test_zone_and_service_mapping() -> None:
    assert zone_id("Office-Clients") == "zone:office-clients"
    assert zone_id("any") is None
    assert ports_for(["SMB"]) == [445]
    assert ports_for(["HTTP", "HTTPS"]) == [80, 443]
    assert ports_for(["ALL"]) is None
    assert ports_for(["UNKNOWN-SVC"]) is None, "conservative: every port"


def test_fortigate_payload_is_validated() -> None:
    with pytest.raises(ValidationError):
        parse_policy({"policyid": 1, "name": "x"})
    book = AddressBook(
        [
            FortiGateAddress(name="A", type="ipmask", subnet="192.0.2.0 255.255.255.0"),
            FortiGateAddress(name="B", type="ipmask", subnet="198.51.100.20/32", member_of=["G"]),
            FortiGateAddress(name="C", type="fqdn"),
        ]
    )
    policy = parse_policy(
        {
            "policyid": 7,
            "name": "p",
            "srcintf": [{"name": "Office-Clients"}],
            "dstintf": [{"name": "any"}],
            "srcaddr": [{"name": "A"}, {"name": "C"}],
            "dstaddr": [{"name": "G"}],
            "service": [{"name": "SMB"}],
            "action": "accept",
            "status": "disable",
            "unknownField": True,
        }
    )
    result = snapshot(policy, book)
    assert [a.network for a in result.source_addresses] == ["192.0.2.0/24"], "FQDN left out"
    assert [a.name for a in result.destination_addresses] == ["B"], "group expanded"
    assert result.destination_zone_id is None
    assert result.enabled is False


def test_coverage_and_overlap() -> None:
    wide = rule(10, [OFFICE], [SERVER], [445])
    narrow = rule(20, [FINANCE], [SERVER], [445])
    other_port = rule(30, [OFFICE], [SERVER], [3389])
    assert covers(wide, narrow)
    assert not covers(narrow, wide)
    assert intersects(wide, narrow)
    assert not intersects(wide, other_port)
    assert not covers(rule(40, [OFFICE], [SERVER], [445], enabled=False), narrow)
    any_zone = rule(50, [OFFICE], [SERVER], None, zones=(None, None))
    assert covers(any_zone, narrow)


def test_path_analysis_first_match_and_implicit_deny() -> None:
    deny = rule(5, [FINANCE], [SERVER], [445], action=RuleAction.DENY)
    allow = rule(88, [OFFICE], [SERVER], [445])
    result = analyse_path(
        [allow, deny],
        "zone:office-clients",
        "zone:srv-finance",
        445,
        ipaddress.ip_address("192.0.2.130"),
    )
    assert result.decided_by == deny
    assert not result.reachable
    assert [r.policy_id for r in result.matching] == [5, 88]
    laptop = analyse_path(
        [allow, deny],
        "zone:office-clients",
        "zone:srv-finance",
        445,
        ipaddress.ip_address("192.0.2.45"),
    )
    assert laptop.reachable
    assert laptop.decided_by == allow
    none = analyse_path([allow], "zone:dmz-proxy", "zone:srv-finance", 445)
    assert none.decided_by is None
    assert not none.reachable


def test_risk_check_finds_shadowing_conflicts_and_overlap() -> None:
    current = rule(88, [OFFICE], [SERVER], [445])
    proposed = rule(88, [FINANCE], [SERVER], [445])
    covering = rule(10, ["192.0.2.128/25"], [SERVER], [445])
    covered = rule(90, ["192.0.2.130/32"], [SERVER], [445])
    later_denying_part_of_its_traffic = rule(
        95, ["192.0.2.0/25", FINANCE], [SERVER], [445], action=RuleAction.DENY
    )
    result = assess(
        FirewallChangeKind.NARROW,
        current,
        proposed,
        [covering, covered, later_denying_part_of_its_traffic],
        [],
        NOW,
    )
    kinds = {(f.kind, f.rule_id) for f in result.findings}
    assert (RiskFindingKind.SHADOWED_BY, covering.rule_id) in kinds
    assert (RiskFindingKind.SHADOWS, covered.rule_id) in kinds
    assert (RiskFindingKind.CONFLICT, later_denying_part_of_its_traffic.rule_id) in kinds
    assert result.risk_class is RiskClass.HIGH
    partial = rule(
        96, ["192.0.2.136/29", "192.0.2.200/32"], [SERVER], [445], action=RuleAction.DENY
    )
    again = assess(FirewallChangeKind.NARROW, current, proposed, [partial], [], NOW)
    assert [f.kind for f in again.findings][:1] == [RiskFindingKind.CONFLICT]
    assert again.risk_class is RiskClass.HIGH
    same = rule(97, ["192.0.2.136/29", "192.0.2.200/32"], [SERVER], [445])
    overlap = assess(FirewallChangeKind.NARROW, current, proposed, [same], [], NOW)
    assert overlap.findings[0].kind is RiskFindingKind.OVERLAP


def test_usage_over_90_days() -> None:
    current = rule(88, [OFFICE], [SERVER], [445])
    proposed = rule(88, [FINANCE], [SERVER], [445])
    server = ipaddress.ip_address("198.51.100.20")
    flows = [
        Flow(NOW - timedelta(days=1), ipaddress.ip_address("192.0.2.45"), server, 445, 88),
        Flow(NOW - timedelta(days=89), ipaddress.ip_address("192.0.2.130"), server, 445, 88),
        Flow(NOW - timedelta(days=91), ipaddress.ip_address("192.0.2.46"), server, 445, 88),
        Flow(NOW - timedelta(days=1), ipaddress.ip_address("192.0.2.47"), server, 445, 12),
    ]
    result = assess(FirewallChangeKind.NARROW, current, proposed, [], flows, NOW)
    assert (result.usage.hits, result.usage.affected_flows) == (2, 1)
    assert result.usage.affected_sources == ["192.0.2.45"]
    assert result.risk_class is RiskClass.MEDIUM
    unused = assess(FirewallChangeKind.DISABLE, current, current, [], [], NOW)
    assert [f.kind for f in unused.findings] == [RiskFindingKind.UNUSED]
    assert unused.risk_class is RiskClass.MEDIUM, "disabling starts at medium"
    unknown = assess(FirewallChangeKind.NARROW, current, proposed, [], None, NOW)
    assert unknown.risk_class is RiskClass.HIGH


def test_risk_class_is_the_highest_finding() -> None:
    info = RiskFinding(kind=RiskFindingKind.UNUSED, severity=FindingSeverity.INFO, message="x")
    assert risk_class(FirewallChangeKind.NARROW, []) is RiskClass.LOW
    assert risk_class(FirewallChangeKind.NARROW, [info]) is RiskClass.LOW


@pytest.mark.parametrize(
    "body",
    [
        {"kind": "narrow"},
        {"kind": "disable", "services": ["SMB"]},
        {
            "kind": "narrow",
            "sourceAddresses": [
                {"name": "A", "network": "192.0.2.0/28"},
                {"name": "A", "network": "192.0.2.16/28"},
            ],
        },
        {"kind": "narrow", "sourceAddresses": [{"name": "A", "network": "192.0.2.1/24"}]},
        {"kind": "narrow", "services": ["smb"]},
    ],
)
def test_invalid_change_requests_are_rejected(body: dict[str, object]) -> None:
    base = {
        "sourceTicketId": "SEC-INC-48213",
        "ruleId": "firewall_rule:fw-zh-01-88",
        "reasonMd": "x",
    }
    with pytest.raises(ValidationError):
        FirewallChangeCreate.model_validate({**base, **body})
