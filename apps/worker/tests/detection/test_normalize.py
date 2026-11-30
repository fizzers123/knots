from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connectors_mock.scenario import DEFENDER_ALERT_ID, run_scenario
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability, Priority
from vibesoar_worker.detection import Alert, AlertRejectedError, AlertSeverity, normalize
from vibesoar_worker.detection.normalize import known_entities, primary_entity, slug, techniques

AT = datetime(2026, 10, 27, 7, 39, tzinfo=UTC)
PAYLOAD_TITLE = "Do not echo this title value"


def event(
    kind: str = "alert",
    payload: dict[str, JsonValue] | None = None,
    entity_ids: list[str] | None = None,
) -> ConnectorEvent:
    return ConnectorEvent(
        id="evt-1",
        kind=kind,
        occurred_at=AT,
        entity_ids=entity_ids if entity_ids is not None else ["device:laptop-zh-0412"],
        payload=payload
        if payload is not None
        else {"id": "da-1", "title": "Suspicious", "severity": "High"},
    )


async def test_scenario_defender_alert_is_normalised() -> None:
    result = await run_scenario("sec-inc-48213")
    assert result.alert is not None
    alert = normalize(result.alert, "defender-endpoint")
    assert alert is not None
    assert alert.provider == "defender-endpoint"
    assert alert.external_id == DEFENDER_ALERT_ID
    assert alert.key == f"defender-endpoint:{DEFENDER_ALERT_ID}"
    assert alert.severity is AlertSeverity.HIGH
    assert alert.priority is Priority.HIGH
    assert alert.capability is Capability.DETECTION
    assert alert.title.endswith(" on LAPTOP-ZH-0412")
    assert alert.primary_entity_id == "device:laptop-zh-0412"
    assert "user:jmeier" in alert.entity_ids
    assert alert.techniques == ["T1071.001", "T1553.005", "T1555.003", "T1566.001"]
    assert alert.category == "credentialaccess"
    assert alert.occurred_at == result.alert.occurred_at


@pytest.mark.parametrize("kind", ["device_event", "machine_action", "traffic", "indicator"])
def test_other_events_are_not_alerts(kind: str) -> None:
    assert normalize(event(kind=kind), "defender-endpoint") is None
    assert normalize(event(kind=kind), "fortigate") is None


@pytest.mark.parametrize(
    "payload",
    [
        {"id": "da-1", "title": PAYLOAD_TITLE, "severity": "Bogus"},
        {"id": "da-1", "severity": "High"},
        {"id": "", "title": PAYLOAD_TITLE, "severity": "High"},
        {"id": "has space", "title": PAYLOAD_TITLE, "severity": "High"},
        {"id": "da-1", "title": PAYLOAD_TITLE, "severity": "High", "mitreTechniques": "T1"},
    ],
)
def test_malformed_defender_alerts_are_rejected_without_echoing_values(
    payload: dict[str, JsonValue],
) -> None:
    with pytest.raises(AlertRejectedError) as raised:
        normalize(event(payload=payload), "defender-endpoint")
    assert PAYLOAD_TITLE not in str(raised.value)
    assert "Bogus" not in str(raised.value)


def test_generic_alerts_from_other_connectors() -> None:
    alert = normalize(
        event(payload={"title": "Mail clicked", "severity": "medium", "category": "Phish"}),
        "defender-office",
    )
    assert alert is not None
    assert alert.provider == "defender-office"
    assert alert.external_id == "evt-1"
    assert alert.severity is AlertSeverity.MEDIUM
    with pytest.raises(AlertRejectedError):
        normalize(event(payload={"title": "x"}), "defender-office")


def test_unknown_entity_kinds_are_dropped_and_ids_lowered() -> None:
    assert known_entities(["Device:LAPTOP-ZH-0412", "url:https://x", "ip:203.0.113.47"]) == [
        "device:laptop-zh-0412",
        "ip:203.0.113.47",
    ]
    assert known_entities(["device:a", "device:a"]) == ["device:a"]


def test_primary_entity_prefers_devices_then_users() -> None:
    assert primary_entity(["ip:203.0.113.47", "user:jmeier", "device:x"]) == "device:x"
    assert primary_entity(["ip:203.0.113.47", "user:jmeier"]) == "user:jmeier"
    assert primary_entity(["process:p"]) == "process:p"
    assert primary_entity([]) is None


def test_helpers() -> None:
    assert slug("Credential Access") == "credential-access"
    assert slug("!!") is None
    assert slug(None) is None
    assert techniques(["t1566.001", "T1566.001", "nonsense", "T15"]) == ["T1566.001"]


def test_alert_model_rejects_inconsistent_data() -> None:
    with pytest.raises(ValidationError):
        Alert(
            provider="defender-endpoint",
            external_id="x",
            via="defender-endpoint",
            title="t",
            severity=AlertSeverity.LOW,
            occurred_at=AT,
            entity_ids=["device:a"],
            primary_entity_id="device:b",
        )
    with pytest.raises(ValidationError):
        Alert.model_validate(
            {
                "provider": "defender-endpoint",
                "externalId": "x",
                "via": "defender-endpoint",
                "title": "t",
                "severity": "low",
                "occurredAt": "2026-10-27T07:39:00",
            }
        )
