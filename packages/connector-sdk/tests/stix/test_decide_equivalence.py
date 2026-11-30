"""The CTI rule in ``detection/decide-detection-rules`` decides as
``vibesoar_connector_sdk.stix.rule`` does (AN-032): the notebook may import only the SDK, so
it carries the rule's steps itself; this test keeps the two equal on the same events and
graph answers. Synthetic data only."""

from typing import Final

import pytest
from knots.testing import Flow, Lookups, decision_item

from vibesoar_connector_sdk.stix import DEFAULT_RULE, IndicatorHit, detect, entity_of, hits_of
from vibesoar_contracts.base import JsonValue

from .taxii_world import ROOT

DECIDE: Final = ROOT / "capabilities" / "detection" / "decide" / "decide-detection-rules.ipynb"
FLOW: Final = Flow.load(DECIDE)
RULE: Final = DEFAULT_RULE.model_copy(update={"enabled": True})


def graph(entity_id: str, *, active: bool, confidence: int | None) -> dict[str, JsonValue]:
    entry: dict[str, JsonValue] = {"stixId": "indicator--627a5ee1-7fc1-50f5-831c-256a269ef95a"}
    entry.update(active=active, confidence=confidence)
    return {
        "id": entity_id,
        "kind": entity_id.partition(":")[0],
        "displayName": entity_id.partition(":")[2],
        "attributes": {"cti.cti-mock": {"active": active, "indicators": [entry]}},
    }


CASES: Final[list[tuple[dict[str, JsonValue], list[dict[str, JsonValue]]]]] = [
    (
        {
            "sourceId": "defender-endpoint",
            "kind": "device_event",
            "entityRefs": ["device:laptop-zh-0412", "ip:203.0.113.47"],
            "payload": {"actionType": "ConnectionSuccess", "remoteIP": "203.0.113.47"},
        },
        [graph("ip:203.0.113.47", active=True, confidence=85)],
    ),
    (
        {
            "sourceId": "defender-endpoint",
            "kind": "device_event",
            "entityRefs": [],
            "payload": {
                "actionType": "DnsQueryResponse",
                "remoteUrl": "https://Update-Check.example./gate",
            },
        },
        [graph("domain:update-check.example", active=True, confidence=60)],
    ),
    (
        {
            "sourceId": "fortigate",
            "kind": "traffic",
            "entityRefs": ["ip:203.0.113.47"],
            "payload": {"dstip": "203.0.113.47"},
        },
        [graph("ip:203.0.113.47", active=False, confidence=85)],
    ),
    (
        {
            "sourceId": "fortigate",
            "kind": "traffic",
            "entityRefs": None,
            "payload": {"dstip": "https://[2001:db8::47]:443/x"},
        },
        [graph("ip:2001:db8::47", active=True, confidence=None)],
    ),
    (
        {
            "sourceId": "defender-endpoint",
            "kind": "device_event",
            "entityRefs": [],
            "payload": {"actionType": "FileCreated", "remoteIP": "203.0.113.47"},
        },
        [graph("ip:203.0.113.47", active=True, confidence=85)],
    ),
]


@pytest.mark.parametrize(("context", "entities"), CASES)
def test_the_notebook_decides_as_the_sdk(
    context: dict[str, JsonValue], entities: list[dict[str, JsonValue]]
) -> None:
    by_id = {str(e["id"]): e for e in entities}

    def active(entity_id: str) -> list[IndicatorHit]:
        found = by_id.get(entity_id)
        attributes = found.get("attributes") if found is not None else None
        return hits_of(entity_id, attributes if isinstance(attributes, dict) else {})

    expected = detect(RULE, context, active)
    item = decision_item("signal:test:evt-1", context, point="detection_rules", number=1)
    result = FLOW.run(
        [item],
        parameters={"cti_rule": {"enabled": True, "highFromConfidence": 80}},
        lookups=Lookups(entities=dict(by_id)),
    )
    got = [d for d in result.detections if d["ruleId"] == "vs-cti-0001"]
    if expected is None:
        assert got == []
        return
    (only,) = got
    assert only["severity"] == expected.severity
    assert only["title"] == expected.title
    assert only["entityRefs"] == list(expected.entity_refs)
    assert only["techniques"] == list(expected.techniques)


@pytest.mark.parametrize(
    "value",
    [
        "203.0.113.47",
        "https://203.0.113.47:8443/x",
        "https://[2001:db8::47]/x",
        "Update-Check.example.",
        "not a host",
        "http://[::1",
    ],
)
def test_destinations_name_the_same_entity(value: str) -> None:
    item = decision_item(
        "signal:test:evt-1",
        {"sourceId": "fortigate", "kind": "traffic", "entityRefs": [], "payload": {"dstip": value}},
        point="detection_rules",
        number=1,
    )
    entity = entity_of(value)
    entities = {} if entity is None else {entity: graph(entity, active=True, confidence=85)}
    result = FLOW.run(
        [item], parameters={"cti_rule": {"enabled": True}}, lookups=Lookups(entities=entities)
    )
    fired = [d for d in result.detections if d["ruleId"] == "vs-cti-0001"]
    assert (len(fired) == 1) == (entity is not None)
