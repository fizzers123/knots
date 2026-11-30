"""Enrichment against the planted world fills every section a story declares."""

import pytest

from vibesoar_contracts.enums import ContextStatus
from vibesoar_contracts.firewall import RuleSnapshot
from vibesoar_demo_stories import Story, get_story, load_stories

from .support import Planted, enrich, has_data, subjects_of

STORIES = load_stories()
RULE_61 = "firewall_rule:fw-zh-01-61"


@pytest.mark.parametrize("story", STORIES, ids=lambda s: s.id)
async def test_declared_sections_are_ok_and_filled(story: Story) -> None:
    assert story.sections, f"{story.id} declares no context section"
    planted = Planted(story)
    subjects = await subjects_of(planted)
    sections = await enrich(await planted.registry(), subjects)
    for kind in story.sections:
        section = sections[kind.value]
        assert section.status is ContextStatus.OK, (story.id, kind.value, section.message)
        assert has_data(section), f"{story.id}: {kind.value} is ok but empty ({subjects})"
    for section in sections.values():
        assert section.status is not ContextStatus.DEGRADED, (story.id, section.kind.value)


async def test_sec_inc_48240_shows_network_endpoint_and_legacy_vulnerabilities() -> None:
    """BD-006: the planted rule #61 carries its normalized rule, for the entity graph."""
    planted = Planted(get_story("sec-inc-48240"))
    sections = await enrich(await planted.registry(), await subjects_of(planted))
    network = sections["network"].data
    paths = network["paths"]
    assert isinstance(paths, list)
    assert any(isinstance(p, dict) and p["dstIp"] == "203.0.113.150" for p in paths)
    rules = network["rules"]
    assert isinstance(rules, list)
    [rule] = [r for r in rules if isinstance(r, dict) and r["entityId"] == RULE_61]
    policy = RuleSnapshot.model_validate(rule["policy"])
    assert (policy.source_zone_id, policy.destination_zone_id, policy.ports) == (
        "zone:srv-payments-test",
        "zone:internet",
        [443],
    )
    assert [a.network for a in policy.source_addresses] == ["198.51.100.203/32"]
    nac = network["nac"]
    assert isinstance(nac, list)
    assert {h["deviceId"] for h in nac if isinstance(h, dict)} == {
        "device:pay-zh-t-app01",
        "device:pay-zh-t-leg01",
    }
    devices = sections["vulnerabilities"].data["devices"]
    assert isinstance(devices, list)
    legacy = next(
        d for d in devices if isinstance(d, dict) and d["deviceId"] == "device:pay-zh-t-leg01"
    )
    findings = legacy["findings"]
    assert isinstance(findings, list)
    assert any(isinstance(f, dict) and "2012 R2" in str(f["pluginName"]) for f in findings)
    endpoint = sections["endpoint"].data["devices"]
    assert isinstance(endpoint, list)
    timeline = next(
        d for d in endpoint if isinstance(d, dict) and d["deviceId"] == "device:pay-zh-t-app01"
    )["timeline"]
    assert isinstance(timeline, list)
    assert any(isinstance(t, dict) and t.get("actionType") == "ConnectionFailed" for t in timeline)
