"""The detection rule "traffic or DNS to an active CTI indicator" (AN-032, ADR 0030 CT3):
disabled by default, the event's destination looked up as an entity, severity from the
indicator's confidence, never a match on a revoked indicator. Synthetic events only, as
the mock world's SEC-INC-48213 story sends them."""

from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Final

import pytest

from vibesoar_connector_sdk.stix import (
    DEFAULT_RULE,
    IndicatorBook,
    IndicatorHit,
    attribute_name,
    cti_attribute,
    destination_entities,
    detect,
    entity_of,
    hits_of,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.silver import CtiIndicatorRecord

from .test_book import NOW, row

ENABLED: Final = DEFAULT_RULE.model_copy(update={"enabled": True})
C2: Final = "ip:203.0.113.47"
DEFENDER: Final[dict[str, JsonValue]] = {
    "sourceId": "defender-endpoint",
    "kind": "device_event",
    "eventId": "mde-evt-00004",
    "entityRefs": ["device:laptop-zh-0412", "process:stealer", C2, "domain:update-check.example"],
    "payload": {
        "actionType": "ConnectionSuccess",
        "remoteUrl": "https://update-check.example/api/v2/gate",
        "remoteIP": "203.0.113.47",
        "remotePort": 443,
    },
}
FORTIGATE: Final[dict[str, JsonValue]] = {
    "sourceId": "fortigate",
    "kind": "traffic",
    "eventId": "fgt-evt-00002",
    "entityRefs": ["ip:192.0.2.10", C2, "firewall_rule:fw-zh-01:40"],
    "payload": {"type": "traffic", "srcip": "192.0.2.10", "dstip": "203.0.113.47", "dstport": 443},
}


def lookup(
    records: Sequence[CtiIndicatorRecord], now: datetime = NOW
) -> Callable[[str], list[IndicatorHit]]:
    """The decision's lookup: each entity's ``cti.<instance>`` attribute, as the graph
    holds it after the worker wrote the book."""
    book = IndicatorBook.build("cti-mock", records)
    attributes: dict[str, dict[str, JsonValue]] = {
        entity: {attribute_name("cti-mock"): cti_attribute(found, now)}
        for entity, found in book.by_entity().items()
    }

    def active(entity_id: str) -> list[IndicatorHit]:
        return hits_of(entity_id, attributes.get(entity_id, {}))

    return active


@pytest.mark.parametrize(
    ("value", "entity"),
    [
        ("203.0.113.47", C2),
        ("2001:DB8::47", "ip:2001:db8::47"),
        ("https://update-check.example/api", "domain:update-check.example"),
        ("https://203.0.113.47:8443/x", C2),
        ("Update-Check.example.", "domain:update-check.example"),
        ("http://[::1", None),
        ("not a host", None),
        ("", None),
        (443, None),
    ],
)
def test_a_destination_names_one_entity(value: JsonValue, entity: str | None) -> None:
    assert entity_of(value) == entity


def test_the_rule_ships_disabled() -> None:
    assert DEFAULT_RULE.enabled is False
    assert detect(DEFAULT_RULE, DEFENDER, lookup([row()])) is None


def test_a_defender_connection_to_the_active_c2_indicator_is_high() -> None:
    found = detect(ENABLED, DEFENDER, lookup([row()]))
    assert found is not None
    assert (found.rule_id, found.severity) == ("vs-cti-0001", "high")
    assert found.entity_refs[:3] == ("device:laptop-zh-0412", "process:stealer", C2)
    assert [h.stix_id for h in found.hits] == [row().stix_id]
    assert found.techniques == ("T1071",)


def test_fortigate_traffic_with_a_lower_confidence_is_medium() -> None:
    found = detect(ENABLED, FORTIGATE, lookup([row(confidence=60)]))
    assert found is not None
    assert found.severity == "medium"
    assert detect(ENABLED, FORTIGATE, lookup([row(confidence=None)])) is not None


def test_a_revoked_or_expired_indicator_never_matches_and_an_unrevoked_one_does() -> None:
    revoked = [row(), row(NOW - timedelta(hours=1), revoked=True)]
    assert detect(ENABLED, DEFENDER, lookup(revoked)) is None
    expired = [row(valid_until=NOW - timedelta(minutes=1))]
    assert detect(ENABLED, DEFENDER, lookup(expired)) is None
    unrevoked = [*revoked, row(NOW - timedelta(minutes=5), revoked=False)]
    assert detect(ENABLED, DEFENDER, lookup(unrevoked)) is not None


def test_other_events_and_other_actions_are_not_the_rules() -> None:
    other_action: dict[str, JsonValue] = {
        **DEFENDER,
        "payload": {"actionType": "FileCreated", "remoteIP": "203.0.113.47"},
    }
    assert destination_entities(ENABLED, other_action) == []
    assert destination_entities(ENABLED, {**DEFENDER, "sourceId": "sentinel"}) == []
    assert destination_entities(ENABLED, {**DEFENDER, "payload": "x"}) == []
    assert destination_entities(ENABLED, DEFENDER) == [C2, "domain:update-check.example"]
    no_refs = {**FORTIGATE, "entityRefs": None}
    found = detect(ENABLED, no_refs, lookup([row()]))
    assert found is not None
    assert found.entity_refs == (C2,)
    assert detect(ENABLED, FORTIGATE, lookup([])) is None


def test_hits_read_only_active_entries_of_cti_attributes() -> None:
    attributes: dict[str, JsonValue] = {
        "cti.cti-mock": {
            "active": True,
            "indicators": [
                {"stixId": "indicator--a", "active": True, "confidence": 90},
                {"stixId": "indicator--b", "active": False, "confidence": 90},
                "x",
            ],
        },
        "cti.other": {"active": False, "indicators": []},
        "cti.broken": {"active": True, "indicators": "x"},
        "uebaExternal": {"active": True},
        "cti.text": "x",
    }
    hits = hits_of(C2, attributes)
    assert [(h.instance_id, h.stix_id, h.confidence) for h in hits] == [
        ("cti-mock", "indicator--a", 90)
    ]


def test_the_attribute_orders_active_and_newest_first() -> None:
    now = datetime(2026, 11, 16, tzinfo=UTC)
    book = IndicatorBook.build(
        "cti-mock",
        [
            row(stix_id="indicator--0b6f1c2d-3e4f-5a6b-8c7d-9e0f1a2b3c4d", revoked=True),
            row(),
        ],
    )
    entries = cti_attribute(book.by_entity()[C2], now)["indicators"]
    assert isinstance(entries, list)
    assert [e["active"] for e in entries if isinstance(e, dict)] == [True, False]
