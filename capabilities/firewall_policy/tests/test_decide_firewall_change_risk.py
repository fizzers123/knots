"""KNOTS Simple Firewall Rule Management, change risk: synthetic rules only."""

import json
from collections.abc import Mapping
from pathlib import Path

from knots import JsonObject
from knots.testing import Flow, Lookups, decision_item

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "decide-firewall-change-risk.ipynb")
POINT = "firewall_change_risk"
SUBJECT = "ticket:FW-CHG-90001"
FIREWALL = "device:fw-test-01"
RULE = "firewall_rule:fw-test-01-88"

OFFICE = {"name": "Office-Clients-Net", "network": "192.0.2.0/24"}
FINANCE = {"name": "Finance-Clients-Net", "network": "192.0.2.128/28"}
SERVER = {"name": "FS-ZH01", "network": "198.51.100.20/32"}
ANY = {"name": "all", "network": "0.0.0.0/0"}
V6 = {"name": "Office-V6", "network": "2001:db8::/64"}

type Json = dict[str, object]
type Result = Mapping[str, object]


def plain(value: Json) -> JsonObject:
    """``value`` as the JSON a lookup answers."""
    loaded = json.loads(json.dumps(value))
    assert isinstance(loaded, dict)
    return loaded


def policy(policy_id: int = 88, **changes: object) -> Json:
    base: Json = {
        "policyId": policy_id,
        "name": f"Rule-{policy_id}",
        "sourceZoneId": "zone:office-clients",
        "destinationZoneId": "zone:srv-finance",
        "sourceAddresses": [OFFICE],
        "destinationAddresses": [SERVER],
        "services": ["SMB"],
        "ports": [445],
        "action": "accept",
        "enabled": True,
    }
    return {**base, **changes}


def usage(**changes: object) -> Json:
    return {
        "windowDays": 90,
        "complete": True,
        "hits": 12,
        "affectedFlows": 0,
        "affectedSources": 0,
        **changes,
    }


def context(**changes: object) -> Json:
    return {
        "ruleId": RULE,
        "firewallId": FIREWALL,
        "kind": "narrow",
        "current": policy(),
        "proposed": policy(sourceAddresses=[FINANCE]),
        "usage": usage(),
        **changes,
    }


def rulebase(*others: Json) -> Lookups:
    rules: list[Json] = [{"id": RULE, "policy": policy()}, *others]
    return Lookups(rulebase={FIREWALL: [plain(r) for r in rules]})


def rule(policy_id: int, **changes: object) -> Json:
    return {"id": f"firewall_rule:fw-test-01-{policy_id}", "policy": policy(policy_id, **changes)}


def assess(ctx: Json, lookups: Lookups | None = None, **parameters: object) -> Result:
    item = decision_item(SUBJECT, ctx, point=POINT)
    result = FLOW.run([item], lookups=lookups or rulebase(), parameters=parameters or None)
    found = result.decision_for(SUBJECT)
    assert found is not None
    return found


def kinds(assessment: Result) -> list[str]:
    findings = assessment["findings"]
    assert isinstance(findings, list)
    return [str(f["kind"]) for f in findings if isinstance(f, dict)]


def fields(assessment: Result) -> list[dict[str, object]]:
    findings = assessment["findings"]
    assert isinstance(findings, list)
    return [dict(f["fields"]) for f in findings if isinstance(f, dict)]


def test_narrowing_the_sources_is_low_and_acceptable() -> None:
    found = assess(context())
    assert (found["verdict"], found["riskClass"]) == ("acceptable", "low")
    assert kinds(found) == []


def test_widening_rule_88_to_all_office_clients_is_high_with_the_reason() -> None:
    ctx = context(
        kind="widen",
        current=policy(sourceAddresses=[FINANCE]),
        proposed=policy(sourceAddresses=[OFFICE]),
    )
    found = assess(ctx)
    assert (found["verdict"], found["riskClass"]) == ("review", "high")
    assert kinds(found) == ["widens"]
    findings = found["findings"]
    assert isinstance(findings, list)
    assert findings[0] == {
        "kind": "widens",
        "severity": "high",
        "messageKey": "firewall.change.widens",
        "fields": {"dimension": "sources"},
    }


def test_a_narrowing_that_widens_anything_else_is_still_high() -> None:
    ctx = context(
        current=policy(enabled=False, action="deny"),
        proposed=policy(
            sourceZoneId="zone:other",
            destinationZoneId=None,
            destinationAddresses=[ANY],
            ports=None,
            services=["ALL"],
        ),
    )
    found = assess(ctx)
    assert found["riskClass"] == "high"
    assert [f["dimension"] for f in fields(found)] == [
        "enabled",
        "sourceZone",
        "destinationZone",
        "destinations",
        "services",
        "action",
    ]


def test_disabling_is_medium_and_a_proposal_that_matches_nothing_widens_nothing() -> None:
    found = assess(context(kind="disable", proposed=policy(enabled=False)))
    assert (found["verdict"], found["riskClass"]) == ("review", "medium")
    assert kinds(found) == []


def test_traffic_the_change_would_deny_raises_to_medium() -> None:
    found = assess(context(usage=usage(hits=2, affectedFlows=1, affectedSources=1)))
    assert (found["verdict"], found["riskClass"]) == ("review", "medium")
    assert kinds(found) == ["blocks_traffic"]


def test_an_unused_rule_is_noted_but_stays_low() -> None:
    found = assess(context(usage=usage(hits=0)))
    assert (found["verdict"], found["riskClass"]) == ("acceptable", "low")
    assert kinds(found) == ["unused"]


def test_an_unreadable_traffic_log_fails_closed() -> None:
    for broken in (usage(complete=False, hits=None), usage(hits="12"), "no usage"):
        found = assess(context(usage=broken))
        assert (found["verdict"], found["riskClass"]) == ("unknown", "high")
        assert kinds(found) == ["usage_unknown"]


def test_a_rule_base_without_the_rule_fails_closed() -> None:
    found = assess(context(), Lookups())
    assert (found["verdict"], found["riskClass"]) == ("unknown", "high")
    assert kinds(found) == ["rulebase_unknown"]
    found = assess(context(firewallId=None), Lookups())
    assert kinds(found) == ["rulebase_unknown"]


def test_a_context_knots_could_not_fill_fails_closed() -> None:
    broken = [
        context(current=None),
        context(proposed={**policy(), "policyId": True}),
        context(proposed={**policy(), "sourceZoneId": 7}),
        context(proposed={**policy(), "action": "drop"}),
        context(proposed={**policy(), "enabled": "yes"}),
        context(proposed={**policy(), "sourceAddresses": "Office"}),
        context(proposed={**policy(), "sourceAddresses": [{"name": "x"}]}),
        context(proposed={**policy(), "sourceAddresses": [{"network": "not-an-ip"}]}),
        context(proposed={**policy(), "ports": "445"}),
        context(proposed={**policy(), "ports": [-1]}),
        context(ruleId=None),
    ]
    for ctx in broken:
        found = assess(ctx)
        assert (found["verdict"], found["riskClass"]) == ("unknown", "high")
        assert kinds(found) == ["input_incomplete"]
    item = {**decision_item(SUBJECT, point=POINT), "context": "not an object"}
    result = FLOW.run([item])
    assert kinds(result.assessments[0]) == ["input_incomplete"]


def test_an_earlier_rule_that_covers_the_proposal_shadows_it() -> None:
    found = assess(context(), rulebase(rule(10, sourceAddresses=[OFFICE]), rule(11, action="deny")))
    assert kinds(found) == ["shadowed_by", "shadowed_by"]
    assert fields(found) == [
        {"ruleId": "firewall_rule:fw-test-01-10", "policyId": 10, "sameAction": True},
        {"ruleId": "firewall_rule:fw-test-01-11", "policyId": 11, "sameAction": False},
    ]
    assert found["riskClass"] == "medium"


def test_a_later_rule_inside_the_proposal_is_shadowed_by_it() -> None:
    later = rule(120, sourceAddresses=[{"name": "One", "network": "192.0.2.130/32"}])
    found = assess(context(), rulebase(later))
    assert kinds(found) == ["shadows"]


def test_overlap_is_low_and_a_conflict_is_high() -> None:
    wide = [{"name": "Wide", "network": "192.0.2.0/25"}, FINANCE]
    other_ports = {"ports": [445, 139], "services": ["SMB", "NETBIOS"]}
    found = assess(context(), rulebase(rule(120, sourceAddresses=wide, **other_ports)))
    assert (kinds(found), found["riskClass"]) == (["overlap"], "low")
    found = assess(
        context(), rulebase(rule(121, sourceAddresses=wide, action="deny", **other_ports))
    )
    assert (kinds(found), found["riskClass"], found["verdict"]) == (["conflict"], "high", "review")


def test_rules_that_match_nothing_or_elsewhere_are_ignored() -> None:
    others = rulebase(
        rule(5, enabled=False),
        rule(6, destinationAddresses=[]),
        rule(7, ports=[]),
        rule(8, destinationZoneId="zone:internet"),
        rule(9, sourceAddresses=[V6]),
        rule(130, ports=[22]),
        {"id": "firewall_rule:fw-test-01-broken", "policy": "not a policy"},
    )
    found = assess(context(), others)
    assert kinds(found) == []
    found = assess(context(proposed=policy(sourceAddresses=[])), others)
    assert kinds(found) == []


def test_wildcards_cover_and_meet_everything() -> None:
    wildcard = rule(
        10, sourceZoneId=None, destinationZoneId=None, sourceAddresses=[ANY], ports=None
    )
    found = assess(context(), rulebase(wildcard))
    assert kinds(found) == ["shadowed_by"]
    found = assess(context(proposed=policy(sourceAddresses=[FINANCE], ports=None)), rulebase())
    assert {"dimension": "services"} in fields(found)


def test_ipv6_rules_are_compared_by_version() -> None:
    ctx = context(
        current=policy(sourceAddresses=[OFFICE, V6]),
        proposed=policy(sourceAddresses=[V6]),
    )
    found = assess(ctx, rulebase(rule(130, sourceAddresses=[V6])))
    assert kinds(found) == ["shadows"]


def test_an_unknown_kind_starts_high() -> None:
    found = assess(context(kind="replace"))
    assert found["riskClass"] == "high"
    found = assess(context(kind=None))
    assert found["riskClass"] == "high"


def test_thresholds_severities_and_verdicts_are_parameters() -> None:
    found = assess(context(usage=usage(hits=3)), unused_hits_max=5)
    assert kinds(found) == ["unused"]
    found = assess(
        context(usage=usage(affectedFlows=1)),
        blocks_traffic_min_flows=10,
    )
    assert kinds(found) == []
    found = assess(
        context(kind="disable", proposed=policy(enabled=False)),
        verdict_for_risk={"low": "acceptable", "medium": "reject", "high": "reject"},
    )
    assert found["verdict"] == "reject"
    many = [
        rule(200 + n, sourceAddresses=[{"name": f"H{n}", "network": f"192.0.2.{130 + n}/32"}])
        for n in range(5)
    ]
    found = assess(context(), rulebase(*many), max_rule_findings=2)
    assert kinds(found) == ["shadows", "shadows"]
