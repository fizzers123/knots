"""The test of `silver-defender-endpoint.ipynb` (NB-031): sealed items of the two intake
reads become `silver.events`, `silver.endpoint_alerts`, `silver.inventory` and
`silver.endpoint_devices`, rejects are reported with field names. Synthetic data only."""

from pathlib import Path
from typing import Final

import pytest
from knots import JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-defender-endpoint.ipynb")
SOURCE: Final = "defender-endpoint"
NOW: Final = "2026-10-28T09:00:00+00:00"


def event(event_id: str, kind: str, payload: JsonObject, refs: list[str]) -> SealedItem:
    record: JsonObject = {
        "id": event_id,
        "kind": kind,
        "occurredAt": "2026-10-28T08:47:00Z",
        "entityIds": list(refs),
        "payload": payload,
    }
    return sealed_item({"n": event_id}, request="alerts", record=record, source=SOURCE)


def machine(name: str, attributes: JsonObject, kind: str = "device") -> SealedItem:
    record: JsonObject = {
        "entityId": f"{kind}:{name.lower()}",
        "kind": kind,
        "displayName": name,
        "attributes": attributes,
    }
    return sealed_item({"n": name}, request="machines", record=record, source=SOURCE)


def run(*items: SealedItem, observed_at: str = NOW) -> FlowResult:
    return FLOW.run(
        inputs={f"bronze.{SOURCE}": list(items)}, parameters={"observed_at": observed_at}
    )


ALERT: Final[JsonObject] = {
    "id": "da-0001",
    "title": " Credential theft ",
    "severity": "High",
    "category": "CredentialAccess",
    "computerDnsName": "laptop-zh-0412.corp.privatbank.example",
    "mitreTechniques": ["t1555.003", "T1555.003", "bogus"],
}


def test_an_alert_is_an_event_and_an_endpoint_alert() -> None:
    refs = ["device:LAPTOP-ZH-0412", "user:jmeier", "user:jmeier", "unknown:x"]
    item = event("da-0001", "alert", ALERT, refs)
    result = run(item)
    assert result.records("silver.events") == [
        {
            "sourceId": SOURCE,
            "kind": "alert",
            "eventId": "da-0001",
            "occurredAt": "2026-10-28T08:47:00+00:00",
            "entityRefs": ["device:laptop-zh-0412", "user:jmeier"],
            "payload": ALERT,
        }
    ]
    assert result.records("silver.endpoint_alerts") == [
        {
            "sourceId": SOURCE,
            "externalId": "da-0001",
            "title": "Credential theft on LAPTOP-ZH-0412",
            "severity": "high",
            "occurredAt": "2026-10-28T08:47:00+00:00",
            "entityIds": ["device:laptop-zh-0412", "user:jmeier"],
            "category": "credentialaccess",
            "techniques": ["T1555.003"],
        }
    ]
    assert {w.item for w in result.written} == {item.id}


def test_an_alert_without_a_host_or_category_keeps_its_title() -> None:
    payload: JsonObject = {"id": "da-0002", "title": "Odd", "severity": "low", "category": "1"}
    [found] = run(event("da-0002", "alert", payload, [])).records("silver.endpoint_alerts")
    assert (found["title"], found["category"]) == ("Odd", None)
    payload = {"id": "da-0003", "title": "Plain", "severity": "low"}
    [found] = run(event("da-0003", "alert", payload, [])).records("silver.endpoint_alerts")
    assert found["category"] is None


def test_other_events_are_events_only() -> None:
    result = run(event("mde-1", "device_event", {"actionType": "FileCreated"}, ["device:a"]))
    assert len(result.records("silver.events")) == 1
    assert result.records("silver.endpoint_alerts") == []


def test_a_broken_alert_is_rejected_with_its_fields_and_stays_an_event() -> None:
    bad = event("da-bad", "alert", {"id": "da-bad", "title": "x", "severity": "Severe"}, [])
    many = event("da-many", "alert", ALERT, [f"ip:192.0.2.{n}" for n in range(101)])
    result = run(bad, many)
    assert result.rejected == {bad.id: "schema", many.id: "schema"}
    assert [s.fields for s in result.skipped] == [("severity",), ("entityIds",)]
    assert len(result.records("silver.events")) == 2


def test_an_event_with_an_unreadable_time_is_a_normaliser_error() -> None:
    record: JsonObject = {
        "id": "e",
        "kind": "device_event",
        "occurredAt": "not a time",
        "entityIds": "not a list",
        "payload": {},
    }
    item = sealed_item({"n": 1}, request="alerts", record=record, source=SOURCE)
    assert run(item).rejected == {item.id: "normaliser_error"}


MACHINE: Final[JsonObject] = {
    "id": "4f1c9e7a2b6d8035",
    "computerDnsName": "laptop-zh-0412.corp.privatbank.example",
    "osPlatform": "Windows11",
    "healthStatus": "Active",
    "riskScore": "High",
    "isolationState": "Isolated",
    "lastIpAddress": "192.0.2.45",
    "loggedOnUsers": [{"accountName": "JMeier"}, {"accountName": "jmeier"}, {"accountName": "x"}],
    "lastSeen": "2026-10-28T08:40:00Z",
}


def test_a_machine_is_inventory_and_a_device() -> None:
    item = machine("LAPTOP-ZH-0412", MACHINE)
    result = run(item)
    assert result.records("silver.inventory") == [
        {
            "sourceId": SOURCE,
            "entityId": "device:laptop-zh-0412",
            "kind": "device",
            "displayName": "LAPTOP-ZH-0412",
            "attributes": MACHINE,
            "observedAt": NOW,
        }
    ]
    assert result.records("silver.endpoint_devices") == [
        {
            "sourceId": SOURCE,
            "deviceId": "device:laptop-zh-0412",
            "machineId": "4f1c9e7a2b6d8035",
            "displayName": "LAPTOP-ZH-0412",
            "osPlatform": "Windows11",
            "healthStatus": "Active",
            "riskScore": "High",
            "isolated": True,
            "lastIpId": "ip:192.0.2.45",
            "loggedOnUserIds": ["user:jmeier"],
            "lastSeenAt": "2026-10-28T08:40:00+00:00",
        }
    ]


def test_a_machine_without_state_has_no_isolation_and_other_kinds_no_device() -> None:
    minimal: JsonObject = {"id": "m-2", "computerDnsName": "fs-zh01.corp.privatbank.example"}
    result = run(machine("FS-ZH01", minimal), machine("7-zip", {}, kind="application"))
    [device] = result.records("silver.endpoint_devices")
    assert (device["isolated"], device["lastIpId"], device["lastSeenAt"]) == (None, None, None)
    assert len(result.records("silver.inventory")) == 2


def test_a_broken_machine_is_rejected_and_stays_inventory() -> None:
    item = machine("NO-DNS", {"id": "m-3"})
    wide = machine("WIDE", {f"a{n}": n for n in range(65)})
    result = run(item, wide)
    assert result.rejected == {item.id: "schema", wide.id: "schema"}
    assert len(result.records("silver.inventory")) == 1


@pytest.mark.parametrize("observed_at", ["", "2026-10-28T09:00:00"])
def test_inventory_needs_the_time_of_its_read(observed_at: str) -> None:
    with pytest.raises(RuntimeError, match="observed_at"):
        run(machine("A", MACHINE), observed_at=observed_at)


def test_items_of_other_requests_yield_nothing() -> None:
    other = sealed_item({"n": 1}, request="health", source=SOURCE)
    unmapped = sealed_item({"n": 2}, request="alerts", source=SOURCE)
    result = run(other, unmapped)
    assert result.written == []
    assert result.ignored == [other.id, unmapped.id]


# --- NB-041: what UEBA's own-device check reads of an alert -----------------------------

THREAT_ALERT: Final[JsonObject] = {
    **ALERT,
    "machineId": "4f1c9e7a2b6d8035",
    "alertCreationTime": "2026-10-28T08:47:00Z",
    "threatFamilyName": "VaultLeech",
    "classification": "TruePositive",
}


def test_an_alert_ueba_can_read_is_also_a_threat() -> None:
    item = event("da-0001", "alert", THREAT_ALERT, ["device:laptop-zh-0412"])
    result = run(item)
    assert result.records("silver.endpoint_threats") == [
        {
            "sourceId": SOURCE,
            "externalId": "da-0001",
            "machineId": "4f1c9e7a2b6d8035",
            "at": "2026-10-28T08:47:00+00:00",
            "category": "CredentialAccess",
            "threatFamilyName": "VaultLeech",
            "classification": "TruePositive",
            "position": 0,
            "seenAt": NOW,
        }
    ]
    assert len(result.records("silver.endpoint_alerts")) == 1
    assert result.rejected == {}


@pytest.mark.parametrize(
    "change",
    [
        {"machineId": None},  # UEBA's reader refuses it
        {"alertCreationTime": "yesterday"},
        {"threatFamilyName": "x" * 101},
        {"machineId": ""},  # read, but no machine to own it
        {"id": "da 0001"},  # an id the detection poll refuses too
    ],
)
def test_an_alert_ueba_cannot_read_has_no_threat_and_no_rejection_for_it(
    change: JsonObject,
) -> None:
    payload: JsonObject = {k: v for k, v in {**THREAT_ALERT, **change}.items() if v is not None}
    result = run(event("da-0001", "alert", payload, []))
    assert result.records("silver.endpoint_threats") == []
    assert set(result.rejected.values()) <= {"schema"}
    assert len(result.records("silver.events")) == 1


def test_a_machine_ueba_can_read_is_also_a_machine_with_its_logons() -> None:
    attributes: JsonObject = {
        "id": "4f1c9e7a2b6d8035",
        "computerDnsName": "laptop-zh-0412.corp.privatbank.example",
        "loggedOnUsers": [{"accountName": "JMeier"}],
    }
    result = run(machine("LAPTOP-ZH-0412", attributes))
    assert result.records("silver.endpoint_machines") == [
        {
            "sourceId": SOURCE,
            "machineId": "4f1c9e7a2b6d8035",
            "deviceId": "device:laptop-zh-0412",
            "computerDnsName": "laptop-zh-0412.corp.privatbank.example",
            "loggedOnUsers": ["JMeier"],
            "seenAt": NOW,
        }
    ]


@pytest.mark.parametrize(
    "attributes",
    [
        {"id": "m-1"},  # UEBA's reader refuses it: no DNS name
        {"id": "m-1", "computerDnsName": "a", "loggedOnUsers": [{"accountName": "u"}] * 101},
    ],
)
def test_a_machine_ueba_cannot_read_has_no_machine_record(attributes: JsonObject) -> None:
    assert run(machine("M-1", attributes)).records("silver.endpoint_machines") == []


def test_threats_keep_the_products_order_among_the_alerts_of_the_read() -> None:
    newer = {**THREAT_ALERT, "id": "da-0002"}
    broken = {k: v for k, v in THREAT_ALERT.items() if k != "machineId"}
    result = run(
        event("da-0002", "alert", newer, []),
        event("mde-1", "device_event", {"actionType": "FileCreated"}, ["device:a"]),
        event("da-0000", "alert", {**broken, "id": "da-0000"}, []),
        event("da-0001", "alert", THREAT_ALERT, []),
    )
    found = [(r["externalId"], r["position"]) for r in result.records("silver.endpoint_threats")]
    assert found == [("da-0002", 0), ("da-0001", 2)]


def alert_at(event_id: str, at: str, title: str) -> SealedItem:
    """An alert ``da-0001`` (one id) in an event of its own, at ``at``."""
    record: JsonObject = {
        "id": event_id,
        "kind": "alert",
        "occurredAt": at,
        "entityIds": ["device:laptop-zh-0412"],
        "payload": {**ALERT, "title": title},
    }
    return sealed_item({"n": event_id}, request="alerts", record=record, source=SOURCE)


def test_one_alert_id_keeps_the_alert_the_poll_ingests() -> None:
    """The detection poll ingests the earliest alert of an id (it sorts by time) and calls
    a later one a duplicate: Silver keeps that one, the other is an event only."""
    later = alert_at("evt-later", "2026-10-28T08:50:00Z", "Later")
    earlier = alert_at("evt-earlier", "2026-10-28T08:47:00Z", "Earlier")
    result = run(later, earlier)
    [kept] = result.records("silver.endpoint_alerts")
    assert str(kept["title"]).startswith("Earlier")
    assert [w.item for w in result.written if w.dataset == "silver.endpoint_alerts"] == [earlier.id]
    assert result.rejected == {}, "a second alert of an id is no rejection"
    assert len(result.records("silver.events")) == 2


def test_on_a_tie_the_earlier_item_stays() -> None:
    first = alert_at("evt-first", "2026-10-28T08:47:00Z", "First")
    second = alert_at("evt-second", "2026-10-28T08:47:00Z", "Second")
    [kept] = run(first, second).records("silver.endpoint_alerts")
    assert str(kept["title"]).startswith("First")


def test_a_rejected_alert_leaves_the_valid_one_of_its_id() -> None:
    broken = event("evt-broken", "alert", {**ALERT, "severity": "Severe"}, [])
    valid = alert_at("evt-valid", "2026-10-28T08:50:00Z", "Valid")
    result = run(broken, valid)
    [kept] = result.records("silver.endpoint_alerts")
    assert str(kept["title"]).startswith("Valid")
    assert result.rejected == {broken.id: "schema"}


def test_an_alert_with_an_unreadable_time_is_a_normaliser_error() -> None:
    record: JsonObject = {
        "id": "evt-odd",
        "kind": "alert",
        "occurredAt": "not a time",
        "entityIds": [],
        "payload": dict(ALERT),
    }
    item = sealed_item({"n": "odd"}, request="alerts", record=record, source=SOURCE)
    result = run(item)
    assert result.rejected == {item.id: "normaliser_error"}
    assert result.records("silver.endpoint_alerts") == []
