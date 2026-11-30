"""The test of `silver-tenable.ipynb` (NB-031): sealed items of the two intake reads become
`silver.events`, `silver.inventory` and `silver.vulnerability_findings` (each finding on the
device listed before it), rejects are reported with field names. Synthetic data only."""

from pathlib import Path
from typing import Final

import pytest
from knots import JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-tenable.ipynb")
SOURCE: Final = "tenable"
NOW: Final = "2026-10-28T09:00:00+00:00"


def asset(entity_id: str, kind: str, attributes: JsonObject) -> SealedItem:
    record: JsonObject = {
        "entityId": entity_id,
        "kind": kind,
        "displayName": entity_id.partition(":")[2].upper(),
        "attributes": attributes,
    }
    return sealed_item(
        {"entity": entity_id, **attributes}, request="assets", record=record, source=SOURCE
    )


def device(name: str) -> SealedItem:
    return asset(f"device:{name}", "device", {"hostname": name.upper()})


def finding(cve: str = "CVE-2025-0411", fields: JsonObject | None = None) -> SealedItem:
    attributes: JsonObject = {
        "pluginId": 214185,
        "pluginName": "7-Zip < 24.09 Mark-of-the-Web Bypass (CVE-2025-0411)",
        "cve": [cve],
        "applicationId": "application:7-zip",
        "installedVersion": "24.07",
        "fixedVersion": "24.09",
        "severity": "high",
        "cvssV3BaseScore": 7.0,
        "vpr": 8.4,
        "exploitAvailable": True,
        "state": "ACTIVE",
        "firstFound": "2026-02-11T03:20:00Z",
        "lastFound": "2026-10-20T02:14:00Z",
    }
    for name, value in (fields or {}).items():
        if value is None:
            del attributes[name]
        else:
            attributes[name] = value
    return asset(f"vulnerability:{cve.lower()}", "vulnerability", attributes)


def run(*items: SealedItem, observed_at: str = NOW) -> FlowResult:
    return FLOW.run(
        inputs={f"bronze.{SOURCE}": list(items)}, parameters={"observed_at": observed_at}
    )


def test_a_finding_is_on_the_device_listed_before_it() -> None:
    item = finding()
    result = run(device("laptop-zh-0412"), item, asset("application:7-zip", "application", {}))
    assert len(result.records("silver.inventory")) == 3
    assert result.records("silver.vulnerability_findings") == [
        {
            "sourceId": SOURCE,
            "deviceId": "device:laptop-zh-0412",
            "vulnerabilityId": "vulnerability:cve-2025-0411",
            "applicationId": "application:7-zip",
            "pluginId": 214185,
            "name": "7-Zip < 24.09 Mark-of-the-Web Bypass (CVE-2025-0411)",
            "cves": ["CVE-2025-0411"],
            "severity": "high",
            "cvssV3": 7.0,
            "vpr": 8.4,
            "exploitAvailable": True,
            "installedVersion": "24.07",
            "fixedVersion": "24.09",
            "state": "ACTIVE",
            "firstFound": "2026-02-11T03:20:00+00:00",
            "lastFound": "2026-10-20T02:14:00+00:00",
            "path": None,
            "cisaKnownExploited": None,
        }
    ]
    assert result.written[-2].item == item.id


def test_a_finding_keeps_its_path_and_its_kev_flag() -> None:
    """What the vulnerabilities section shows and the priority reads (NB-092)."""
    item = finding(
        fields={"path": "C:\\Program Files\\7-Zip\\7zFM.exe", "cisaKnownExploited": True}
    )
    [found] = run(device("laptop-zh-0412"), item).records("silver.vulnerability_findings")
    assert (found["path"], found["cisaKnownExploited"]) == (
        "C:\\Program Files\\7-Zip\\7zFM.exe",
        True,
    )


def test_each_device_gets_its_own_findings() -> None:
    result = run(
        device("laptop-zh-0412"),
        finding(),
        device("fs-zh01"),
        finding("CVE-2026-0001", {"firstFound": None, "lastFound": None, "applicationId": None}),
    )
    found = result.records("silver.vulnerability_findings")
    assert [(f["deviceId"], f["firstFound"]) for f in found] == [
        ("device:laptop-zh-0412", "2026-02-11T03:20:00+00:00"),
        ("device:fs-zh01", None),
    ]


def test_a_finding_before_any_device_is_rejected() -> None:
    item = finding()
    result = run(item, device("laptop-zh-0412"))
    assert result.rejected == {item.id: "no_device"}
    assert result.skipped[0].fields == ("deviceId",)


@pytest.mark.parametrize(
    ("fields", "rejected"),
    [
        ({"severity": "urgent"}, ("severity",)),
        ({"pluginId": 0}, ("pluginId",)),
        ({"applicationId": "7-zip"}, ("applicationId",)),
        ({"firstFound": "2026-10-21T00:00:00Z"}, ("lastFound",)),
    ],
)
def test_a_broken_finding_is_rejected_and_stays_inventory(
    fields: JsonObject, rejected: tuple[str, ...]
) -> None:
    item = finding(fields=fields)
    result = run(device("laptop-zh-0412"), item)
    assert result.rejected == {item.id: "schema"}
    assert result.skipped[0].fields == rejected
    assert len(result.records("silver.inventory")) == 2


def test_an_audit_event_is_an_event() -> None:
    record: JsonObject = {
        "id": "tenable-audit-1",
        "kind": "scan.completed",
        "occurredAt": "2026-10-20T02:14:00Z",
        "entityIds": ["device:LAPTOP-ZH-0412"],
        "payload": {"scan": "weekly"},
    }
    item = sealed_item({"n": 1}, request="audit_log_v1_events", record=record, source=SOURCE)
    [event] = run(item).records("silver.events")
    assert event["entityRefs"] == ["device:laptop-zh-0412"]


def test_wide_or_unreadable_items_are_rejected() -> None:
    wide = asset("device:wide", "device", {f"a{n}": n for n in range(65)})
    late = sealed_item(
        {"n": 2},
        request="audit_log_v1_events",
        record={"id": "x", "kind": "k", "occurredAt": "never", "entityIds": [], "payload": {}},
        source=SOURCE,
    )
    assert run(wide, late).rejected == {wide.id: "schema", late.id: "normaliser_error"}


@pytest.mark.parametrize("observed_at", ["", "2026-10-28T09:00:00"])
def test_inventory_needs_the_time_of_its_read(observed_at: str) -> None:
    with pytest.raises(RuntimeError, match="observed_at"):
        run(device("laptop-zh-0412"), observed_at=observed_at)


def test_items_of_other_requests_yield_nothing() -> None:
    other = sealed_item({"n": 1}, request="query", source=SOURCE)
    unmapped = sealed_item({"n": 2}, request="assets", source=SOURCE)
    result = run(other, unmapped)
    assert (result.written, result.ignored) == ([], [other.id, unmapped.id])
