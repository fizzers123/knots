"""The test of `silver-threat-intel.ipynb` (NB-031): sealed items of the two intake reads
become `silver.events`, `silver.inventory` and `silver.intel_indicators`, rejects are
reported with field names. Synthetic data only."""

from pathlib import Path
from typing import Final

import pytest
from knots import Json, JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-threat-intel.ipynb")
SOURCE: Final = "threat-intel"
NOW: Final = "2026-10-28T09:00:00+00:00"
SHA256: Final = "e" * 64


def feed(event_id: str) -> SealedItem:
    record: JsonObject = {
        "id": event_id,
        "kind": "feed.updated",
        "occurredAt": "2026-10-28T08:00:00+00:00",
        "entityIds": ["ip:203.0.113.47"],
        "payload": {"feed": "CH-CERT (simulated)"},
    }
    return sealed_item({"n": event_id}, request="feeds", record=record, source=SOURCE)


def indicator(entity_id: str, **attributes: Json) -> SealedItem:
    kind, _, key = entity_id.partition(":")
    found: JsonObject = {
        "value": key,
        "type": "ipv4",
        "labels": ["c2"],
        "malwareFamily": "VaultLeech",
        "confidence": 90,
        "tlp": "amber",
        "firstSeen": "2026-09-18T00:00:00Z",
        "lastSeen": "2026-10-26T18:00:00Z",
    }
    for name, value in attributes.items():
        if value is None:
            del found[name]
        else:
            found[name] = value
    record: JsonObject = {
        "entityId": entity_id,
        "kind": kind,
        "displayName": key,
        "attributes": found,
    }
    return sealed_item(found, request="indicators", record=record, source=SOURCE)


def run(*items: SealedItem) -> FlowResult:
    return FLOW.run(inputs={f"bronze.{SOURCE}": list(items)}, parameters={"observed_at": NOW})


def test_an_indicator_is_inventory_and_an_intel_indicator() -> None:
    item = indicator("ip:203.0.113.47")
    result = run(item)
    [inventory] = result.records("silver.inventory")
    assert (inventory["entityId"], inventory["observedAt"]) == ("ip:203.0.113.47", NOW)
    assert result.records("silver.intel_indicators") == [
        {
            "sourceId": SOURCE,
            "entityId": "ip:203.0.113.47",
            "indicatorType": "ip",
            "value": "203.0.113.47",
            "labels": ["c2"],
            "malwareFamily": "VaultLeech",
            "confidence": 90,
            "tlp": "amber",
            "firstSeen": "2026-09-18T00:00:00+00:00",
            "lastSeen": "2026-10-26T18:00:00+00:00",
        }
    ]
    assert {w.item for w in result.written} == {item.id}


def test_domains_hashes_and_tlp_labels_are_mapped() -> None:
    result = run(
        indicator("domain:update-check.example", type="domain", tlp="AMBER+STRICT"),
        indicator(f"file:{SHA256}", value=SHA256, type="sha256", tlp="white"),
        indicator("ip:2001:db8::1", type="ipv6", tlp=None, firstSeen=None, lastSeen=None),
    )
    found = result.records("silver.intel_indicators")
    assert [(r["indicatorType"], r["tlp"]) for r in found] == [
        ("domain", "amber_strict"),
        ("file_sha256", "clear"),
        ("ip", None),
    ]
    assert found[2]["firstSeen"] is None


@pytest.mark.parametrize(
    ("attributes", "fields"),
    [
        ({"type": "url"}, ("type",)),
        ({"confidence": 150}, ("confidence",)),
        ({"labels": ["Not A Slug"]}, ("labels.0",)),
        ({"type": "domain"}, ("entityId",)),
        ({"tlp": "purple"}, ("tlp",)),
        ({"firstSeen": "2026-10-27T00:00:00Z"}, ("lastSeen",)),
    ],
)
def test_a_broken_indicator_is_rejected_and_stays_inventory(
    attributes: dict[str, Json], fields: tuple[str, ...]
) -> None:
    item = indicator("ip:192.0.2.10", **attributes)
    result = run(item)
    assert result.rejected == {item.id: "schema"}
    assert result.skipped[0].fields == fields
    assert len(result.records("silver.inventory")) == 1


def test_a_feed_event_is_an_event() -> None:
    item = feed("ti-1")
    assert run(item).records("silver.events") == [
        {
            "sourceId": SOURCE,
            "kind": "feed.updated",
            "eventId": "ti-1",
            "occurredAt": "2026-10-28T08:00:00+00:00",
            "entityRefs": ["ip:203.0.113.47"],
            "payload": {"feed": "CH-CERT (simulated)"},
        }
    ]


def test_wide_or_unreadable_items_are_rejected() -> None:
    record: JsonObject = {
        "entityId": "ip:192.0.2.11",
        "kind": "ip",
        "displayName": "192.0.2.11",
        "attributes": {f"a{n}": n for n in range(65)},
    }
    wide = sealed_item({"n": 1}, request="indicators", record=record, source=SOURCE)
    late = sealed_item(
        {"n": 2},
        request="feeds",
        record={"id": "x", "kind": "k", "occurredAt": 5, "entityIds": [], "payload": {}},
        source=SOURCE,
    )
    result = run(wide, late)
    assert result.rejected == {wide.id: "schema", late.id: "normaliser_error"}


@pytest.mark.parametrize("observed_at", ["", "2026-10-28T09:00:00"])
def test_inventory_needs_the_time_of_its_read(observed_at: str) -> None:
    with pytest.raises(RuntimeError, match="observed_at"):
        FLOW.run(
            inputs={f"bronze.{SOURCE}": [indicator("ip:192.0.2.12")]},
            parameters={"observed_at": observed_at},
        )


def test_items_of_other_requests_yield_nothing() -> None:
    other = sealed_item({"n": 1}, request="query", source=SOURCE)
    result = run(other)
    assert (result.written, result.ignored) == ([], [other.id])
