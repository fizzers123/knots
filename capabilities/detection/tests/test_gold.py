"""The test of `gold.ipynb` (NB-040): Silver endpoint alerts become the alerts correlation
reads, Silver events and indicators are Detection's Gold unchanged, the values of matchable
CTI indicators become Gold indicators of `taxii-cti` (AN-032), every record is valid
against its Gold contract. Synthetic data only (`.example` names, documentation addresses)."""

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from knots import Json, JsonObject
from knots.testing import Flow, FlowResult

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "gold.ipynb")
MDE: Final = "defender-endpoint"
TI: Final = "threat-intel"
ENTRA: Final = "entra-id"
CTI: Final = "taxii-cti"


def silver_alert(
    external_id: str,
    entity_ids: list[str],
    *,
    category: str | None = "credentialaccess",
    techniques: tuple[str, ...] = ("T1555.003",),
) -> JsonObject:
    return {
        "sourceId": MDE,
        "externalId": external_id,
        "title": "Credential theft on LAPTOP-ZH-0412",
        "severity": "high",
        "occurredAt": "2026-10-28T08:47:00+00:00",
        "entityIds": list(entity_ids),
        "category": category,
        "techniques": list(techniques),
    }


def event(source: str, event_id: str, kind: str = "device_event") -> JsonObject:
    return {
        "sourceId": source,
        "kind": kind,
        "eventId": event_id,
        "occurredAt": "2026-10-28T08:46:00+00:00",
        "entityRefs": ["device:laptop-zh-0412"],
        "payload": {"actionType": "FileCreated", "fileName": "invoice.zip"},
    }


INDICATOR: Final[JsonObject] = {
    "sourceId": TI,
    "entityId": "ip:203.0.113.47",
    "indicatorType": "ip",
    "value": "203.0.113.47",
    "labels": ["c2"],
    "malwareFamily": "Stealer",
    "confidence": 90,
    "tlp": "amber",
}


def run(
    alerts: Sequence[JsonObject] = (),
    events: Mapping[str, Sequence[JsonObject]] | None = None,
    indicators: Sequence[JsonObject] = (),
    stored: Sequence[JsonObject] = (),
    cti: Sequence[JsonObject] = (),
) -> FlowResult:
    given = events or {}
    return FLOW.run(
        gold={"gold.detection.alerts": list(stored)},
        inputs={
            f"silver.endpoint_alerts@{MDE}": list(alerts),
            f"silver.events@{MDE}": list(given.get(MDE, [])),
            f"silver.events@{TI}": list(given.get(TI, [])),
            f"silver.events@{ENTRA}": list(given.get(ENTRA, [])),
            f"silver.intel_indicators@{TI}": list(indicators),
            f"silver.cti_indicators@{CTI}": list(cti),
        },
    )


def test_an_endpoint_alert_is_the_alert_correlation_reads() -> None:
    entities = ["user:jmeier", "ip:203.0.113.47", "device:laptop-zh-0412"]
    result = run([silver_alert("da-0001", entities)])
    assert result.refused == []
    assert result.records("gold.detection.alerts") == [
        {
            "provider": MDE,
            "externalId": "da-0001",
            "via": MDE,
            "capability": "detection",
            "title": "Credential theft on LAPTOP-ZH-0412",
            "severity": "high",
            "occurredAt": "2026-10-28T08:47:00+00:00",
            "entityIds": entities,
            "primaryEntityId": "device:laptop-zh-0412",
            "category": "credentialaccess",
            "techniques": ["T1555.003"],
        }
    ]


def test_the_primary_entity_follows_the_poll_s_order() -> None:
    result = run(
        [
            silver_alert("da-user", ["ip:198.51.100.7", "user:jmeier"]),
            silver_alert("da-process", ["process:p-1", "process:p-2"]),
            silver_alert("da-none", [], category=None, techniques=()),
        ]
    )
    assert result.refused == []
    found = {r["externalId"]: r for r in result.records("gold.detection.alerts")}
    assert found["da-user"]["primaryEntityId"] == "user:jmeier"
    assert found["da-process"]["primaryEntityId"] == "process:p-1"
    assert found["da-none"]["primaryEntityId"] is None
    assert found["da-none"]["category"] is None
    assert found["da-none"]["techniques"] == []


def test_events_and_indicators_are_detection_s_gold_unchanged() -> None:
    events = {
        MDE: [event(MDE, "mde-1"), event(MDE, "da-1", "alert")],
        TI: [event(TI, "feed-1")],
        ENTRA: [event(ENTRA, "risk-1", "risk_detection")],
    }
    result = run(events=events, indicators=[INDICATOR])
    assert result.refused == []
    assert result.records("gold.detection.detection_events") == [
        *events[MDE],
        *events[TI],
        *events[ENTRA],
    ], "Identity's Entra ID events too: the rules' sign-in risk source"
    assert result.records("gold.detection.indicators") == [INDICATOR]
    assert result.records("gold.detection.alerts") == []


def test_nothing_in_nothing_out() -> None:
    result = run()
    assert result.written == []
    assert result.refused == []


def test_a_stored_alert_keeps_its_first_record() -> None:
    """The poll keeps the first alert of a key and calls a later one a duplicate: a later
    Silver observation of the same provider and id never overwrites Gold's first."""
    first = run([silver_alert("da-0001", ["device:laptop-zh-0412"])])
    [stored] = first.records("gold.detection.alerts")
    changed = silver_alert("da-0001", ["device:laptop-zh-0412"], category="execution")
    other = silver_alert("da-0002", ["device:laptop-zh-0412"])
    result = run([changed, other], stored=[stored])
    assert result.refused == []
    assert [r["externalId"] for r in result.records("gold.detection.alerts")] == ["da-0002"]


def test_many_alerts_are_looked_up_in_chunks() -> None:
    alerts = [silver_alert(f"da-{n:04d}", []) for n in range(501)]
    stored = run(alerts[:1]).records("gold.detection.alerts")
    result = run(alerts, stored=stored)
    assert len(result.records("gold.detection.alerts")) == 500


def cti_indicator(
    version: str = "2026-10-28T06:00:00+00:00", *, revoked: bool = False, **fields: Json
) -> JsonObject:
    found: JsonObject = {
        "sourceId": CTI,
        "instanceId": "cti-mock",
        "collectionId": "ebc76be2-9180-5b2d-810d-269de39a3b17",
        "stixId": "indicator--627a5ee1-7fc1-50f5-831c-256a269ef95a",
        "originalIds": [],
        "version": version,
        "pattern": "[ipv4-addr:value = '203.0.113.47' OR url:value = 'https://a.example/x']",
        "patternType": "stix",
        "matchable": True,
        "values": [
            {"kind": "ipv4-addr", "value": "203.0.113.47", "entityId": "ip:203.0.113.47"},
            {"kind": "url", "value": "https://a.example/x", "entityId": "domain:a.example"},
            {
                "kind": "md5",
                "value": "d41d8cd98f00b204e9800998ecf8427e",
                "entityId": "file:d41d8cd98f00b204e9800998ecf8427e",
            },
        ],
        "indicatorTypes": ["malicious-activity", "x.y"],
        "tlp": "amber",
        "classification": "confidential",
        "confidence": 85,
        "validFrom": "2026-10-28T06:00:00+00:00",
        "validUntil": "2027-07-30T06:00:00+00:00",
        "revoked": revoked,
    }
    found.update(fields)
    return found


def test_cti_values_become_gold_indicators_with_their_source() -> None:
    result = run(cti=[cti_indicator()])
    assert result.refused == []
    assert result.records("gold.detection.indicators") == [
        {
            "sourceId": CTI,
            "entityId": "ip:203.0.113.47",
            "indicatorType": "ip",
            "value": "203.0.113.47",
            "labels": ["malicious-activity"],
            "confidence": 85,
            "tlp": "amber",
            "firstSeen": "2026-10-28T06:00:00+00:00",
            "expiresAt": "2027-07-30T06:00:00+00:00",
        },
        {
            "sourceId": CTI,
            "entityId": "domain:a.example",
            "indicatorType": "domain",
            "value": "a.example",
            "labels": ["malicious-activity"],
            "confidence": 85,
            "tlp": "amber",
            "firstSeen": "2026-10-28T06:00:00+00:00",
            "expiresAt": "2027-07-30T06:00:00+00:00",
        },
    ]


def test_the_newest_cti_version_wins_and_a_revoked_one_expires() -> None:
    revoked = cti_indicator("2026-11-12T09:00:00+00:00", revoked=True)
    unmatchable = cti_indicator(
        matchable=False, notMatchableReason="operator_not_supported", values=[]
    )
    result = run(cti=[revoked, cti_indicator(), unmatchable])
    expires = [r["expiresAt"] for r in result.records("gold.detection.indicators")]
    assert expires == [
        "2027-07-30T06:00:00+00:00",
        "2027-07-30T06:00:00+00:00",
        "2026-11-12T09:00:00+00:00",
        "2026-11-12T09:00:00+00:00",
    ]
