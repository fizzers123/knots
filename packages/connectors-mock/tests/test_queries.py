from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_connector_sdk import ConnectorRegistry, PermanentConnectorError
from vibesoar_connectors_mock import MockSuite, demo
from vibesoar_connectors_mock.examples import EXAMPLE_QUERIES
from vibesoar_contracts.base import JsonValue

EMPTY_BEFORE_ACTIONS = {
    ("defender-endpoint", "indicators"),
    ("entra-pim", "active_assignments"),
    ("cyberark", "sessions"),
}


async def test_every_query_answers(registry: ConnectorRegistry) -> None:
    for (connector_id, kind), params in EXAMPLE_QUERIES.items():
        result = await registry.runner(connector_id).query(kind, params)
        assert result.kind == kind
        empty = (connector_id, kind) in EMPTY_BEFORE_ACTIONS
        assert bool(result.items) is not empty, f"{connector_id}/{kind}"
        assert result.truncated is False


async def test_rule_88_matches_laptop_to_file_server_with_provenance(
    registry: ConnectorRegistry,
) -> None:
    result = await registry.runner("fortigate").query(
        "policies_matching", EXAMPLE_QUERIES[("fortigate", "policies_matching")]
    )
    assert [item["entityId"] for item in result.items] == [demo.RULE_88]
    rule = result.items[0]
    provenance = rule["provenance"]
    assert isinstance(provenance, dict)
    assert provenance["requestTicketId"] == "FW-REQ-31402"
    assert provenance["createdAt"] == "2022-03-14T09:12:00Z"
    assert "until FSSO is live" in str(provenance["reason"])
    assert isinstance(rule["hitCount"], int)
    hit_count_before_the_replayed_smb_connection = 48_917
    assert rule["hitCount"] > hit_count_before_the_replayed_smb_connection


async def test_no_rule_matches_an_unrelated_port(registry: ConnectorRegistry) -> None:
    result = await registry.runner("fortigate").query(
        "policies_matching",
        {"srcIp": demo.LAPTOP_IP, "dstIp": demo.FILE_SERVER_IP, "port": 3389},
    )
    assert result.items == []


async def test_device_timeline_tells_the_story(registry: ConnectorRegistry) -> None:
    result = await registry.runner("defender-endpoint").query(
        "device_timeline", {"deviceId": demo.LAPTOP}
    )
    actions = [item["actionType"] for item in result.items]
    assert actions == ["FileCreated", "ProcessCreated", "SensitiveFileRead", "ConnectionSuccess"]
    assert result.items[0]["initiatingProcessVersionInfoProductVersion"] == "24.07"


async def test_vulnerable_7zip_is_known_to_tenable(registry: ConnectorRegistry) -> None:
    result = await registry.runner("tenable").query(
        "asset_vulnerabilities", {"deviceId": demo.LAPTOP}
    )
    assert result.items[0]["cve"] == ["CVE-2025-0411"]
    assert result.items[0]["installedVersion"] == "24.07"


async def test_threat_intel_knows_the_c2_and_not_others(registry: ConnectorRegistry) -> None:
    runner = registry.runner("threat-intel")
    known = await runner.query("indicator", {"value": demo.C2_IP})
    assert known.items[0]["labels"] == ["c2", "stealer"]
    unknown = await runner.query("indicator", {"value": "198.51.100.200"})
    assert unknown.items[0]["confidence"] == 0


@pytest.mark.parametrize(
    ("connector_id", "kind", "params"),
    [
        ("defender-endpoint", "device", {}),
        ("defender-endpoint", "device", {"deviceId": "no spaces allowed"}),
        ("defender-endpoint", "device_timeline", {"deviceId": demo.LAPTOP, "limit": 0}),
        ("fortigate", "policies_matching", {"srcIp": "not-an-ip", "dstIp": demo.C2_IP}),
        ("fortinac", "host", {"deviceId": demo.LAPTOP, "ip": demo.LAPTOP_IP}),
        ("anyrun", "analysis", {}),
        ("active-directory", "user", {"userId": "jmeier", "extra": 1}),
    ],
)
async def test_invalid_query_params_are_400(
    registry: ConnectorRegistry, connector_id: str, kind: str, params: dict[str, JsonValue]
) -> None:
    with pytest.raises(PermanentConnectorError, match="400"):
        await registry.runner(connector_id).query(kind, params)


async def test_unknown_query_kind_and_entity_are_404(registry: ConnectorRegistry) -> None:
    with pytest.raises(PermanentConnectorError, match="404"):
        await registry.runner("tenable").query("everything", {})
    with pytest.raises(PermanentConnectorError, match="404"):
        await registry.runner("defender-endpoint").query(
            "device", {"deviceId": "device:unknown-host"}
        )


async def test_fetch_events_filters_by_since(replayed: MockSuite) -> None:
    events = await replayed.defender_endpoint.fetch_events(datetime(2000, 1, 1, tzinfo=UTC))
    assert len(events) == 6
    later = await replayed.defender_endpoint.fetch_events(
        events[-1].occurred_at - timedelta(seconds=1)
    )
    assert [e.id for e in later] == [events[-1].id]
    times = [e.occurred_at for e in events]
    assert times == sorted(times)


async def test_fetch_events_requires_a_time_zone(replayed: MockSuite) -> None:
    with pytest.raises(PermanentConnectorError, match="time zone"):
        await replayed.defender_endpoint.fetch_events(datetime(2026, 10, 27))


def test_duplicate_event_ids_are_refused(replayed: MockSuite) -> None:
    with pytest.raises(ValueError, match="already exists"):
        replayed.anyrun.complete_demo_analysis("anyrun-evt-00001", datetime.now(UTC))


async def test_query_results_are_copies(replayed: MockSuite) -> None:
    result = await replayed.fortigate.query("policy", {"ruleId": demo.RULE_88})
    result.items[0]["action"] = "deny"
    again = await replayed.fortigate.query("policy", {"ruleId": demo.RULE_88})
    assert again.items[0]["action"] == "accept"


async def test_traffic_log_filters_by_destination(replayed: MockSuite) -> None:
    """Who talked to the C2: only the proxy, through rule #40 (FortiOS filter ``dstip``)."""
    result = await replayed.fortigate.query("traffic_log", {"dstIp": demo.C2_IP})
    assert [(r["srcip"], r["policyid"]) for r in result.items] == [(demo.PROXY_IP, 40)]
