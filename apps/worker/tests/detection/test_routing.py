from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from vibesoar_contracts.enums import Capability, Classification, Priority
from vibesoar_worker.detection import Alert, AlertSeverity, default_routing, load_routing

AT = datetime(2026, 10, 27, 7, 39, tzinfo=UTC)


def alert(
    severity: AlertSeverity = AlertSeverity.HIGH,
    entities: tuple[str, ...] = ("device:laptop-zh-0412",),
    capability: Capability = Capability.DETECTION,
) -> Alert:
    return Alert(
        provider="defender-endpoint",
        external_id="a",
        via="defender-endpoint",
        capability=capability,
        title="t",
        severity=severity,
        occurred_at=AT,
        entity_ids=list(entities),
        primary_entity_id=entities[0] if entities else None,
    )


def test_demo_defender_alert_routes_to_soc_l1() -> None:
    route = default_routing().route(alert())
    assert route.group_id == "soc-l1"
    assert route.priority is Priority.HIGH
    assert route.classification is Classification.CONFIDENTIAL
    assert route.rule_index == 1


def test_critical_goes_to_soc_l2_and_user_alerts_to_soc_l1() -> None:
    table = default_routing()
    assert table.route(alert(AlertSeverity.CRITICAL)).group_id == "soc-l2"
    identity = alert(entities=("user:jmeier",), capability=Capability.IDENTITY)
    assert table.route(identity).group_id == "soc-l1"
    assert table.route(identity).rule_index == 2


def test_unmatched_alerts_use_the_default() -> None:
    route = default_routing().route(alert(AlertSeverity.LOW, entities=("ip:203.0.113.47",)))
    assert route.group_id == "soc-l1"
    assert route.rule_index is None
    assert route.priority is Priority.LOW
    no_entity = default_routing().route(alert(entities=()))
    assert no_entity.rule_index is None


TABLE = """
groups:
  - {id: soc-l1, name: SOC L1, capability: detection, topic: detection_response}
  - {id: iam-ops, name: IAM Operations, capability: identity, topic: identity}
defaultGroupId: soc-l1
rules:
  - {capabilities: [identity], entityKinds: [user], groupId: iam-ops, priority: critical,
     classification: cid}
  - {severities: [low, informational], groupId: soc-l1, priority: low}
"""


def test_first_matching_rule_wins_with_overrides() -> None:
    table = load_routing(TABLE)
    route = table.route(alert(entities=("user:jmeier",), capability=Capability.IDENTITY))
    assert (route.group_id, route.priority, route.classification) == (
        "iam-ops",
        Priority.CRITICAL,
        Classification.CID,
    )
    detection_user = table.route(alert(entities=("user:jmeier",)))
    assert detection_user.group_id == "soc-l1"
    assert detection_user.rule_index is None


@pytest.mark.parametrize(
    "text",
    [
        "groups: [{id: soc-l1, name: SOC L1, capability: detection, topic: detection_response}]"
        "\ndefaultGroupId: nope\n",
        TABLE.replace(", topic: identity}", "}"),
        TABLE.replace("topic: identity", "topic: cloud"),
        "groups: []\ndefaultGroupId: soc-l1\n",
        TABLE.replace("groupId: iam-ops", "groupId: unknown-group"),
        TABLE.replace("entityKinds: [user]", "entityKinds: [spaceship]"),
        TABLE + "unexpected: true\n",
    ],
)
def test_invalid_tables_are_rejected(text: str) -> None:
    with pytest.raises(ValidationError):
        load_routing(text)
