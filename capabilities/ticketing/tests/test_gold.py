"""The test of `gold.ipynb` of ticketing (NB-043): the Silver CMDB services and Tenable
findings become `gold.ticketing.services` and `gold.ticketing.vulnerabilities` as they are,
each read from its own source; a record the contract refuses is counted, never written.
Synthetic data only."""

from pathlib import Path
from typing import Final

from knots import JsonObject
from knots.testing import Flow, FlowResult

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "gold.ipynb")
SERVICES: Final = "silver.cmdb_services@servicenow-cmdb"
FINDINGS: Final = "silver.vulnerability_findings@tenable"


def service(number: str = "AA-1107", **fields: object) -> JsonObject:
    record: JsonObject = {
        "sourceId": "servicenow-cmdb",
        "serviceId": number,
        "entityId": f"service:{number.lower()}",
        "name": "Finance File Services",
        "description": "File shares of Finance.",
        "criticality": "tier1",
        "dataClassification": "confidential",
        "ownerId": "rhuber",
        "ownerName": "R. Huber",
        "businessUnit": "Finance",
    }
    record.update({k: v for k, v in fields.items() if isinstance(v, str | int)})
    return record


def finding(plugin: int = 214185, device: str = "device:laptop-zh-0412") -> JsonObject:
    return {
        "sourceId": "tenable",
        "deviceId": device,
        "vulnerabilityId": "vulnerability:cve-2025-0411",
        "applicationId": "application:7-zip",
        "pluginId": plugin,
        "name": "7-Zip < 24.09 Mark-of-the-Web Bypass",
        "cves": ["CVE-2025-0411"],
        "severity": "high",
        "cvssV3": 7.0,
        "vpr": 6.7,
        "exploitAvailable": True,
        "installedVersion": "23.01",
        "fixedVersion": "24.09",
        "state": "ACTIVE",
        "firstFound": "2026-09-01T00:00:00Z",
        "lastFound": "2026-10-27T06:00:00Z",
    }


def run(
    services: list[JsonObject] | None = None, findings: list[JsonObject] | None = None
) -> FlowResult:
    return FLOW.run(inputs={SERVICES: services or [], FINDINGS: findings or []})


def test_a_service_is_its_silver_record() -> None:
    record = service()
    result = run([record])
    assert result.records("gold.ticketing.services") == [record]
    assert result.records("gold.ticketing.vulnerabilities") == []


def test_a_finding_is_its_silver_record() -> None:
    first, second = finding(), finding(57608, "device:fs-zh01")
    result = run(findings=[first, second])
    assert result.records("gold.ticketing.vulnerabilities") == [first, second]
    assert result.records("gold.ticketing.services") == []


def test_both_inputs_in_one_tick_and_in_order() -> None:
    records = [service("AA-1042", name="Client Workplace"), service("AA-1107")]
    result = run(records, [finding()])
    assert [w.dataset for w in result.written] == [
        "gold.ticketing.services",
        "gold.ticketing.services",
        "gold.ticketing.vulnerabilities",
    ]
    assert [r["serviceId"] for r in result.records("gold.ticketing.services")] == [
        "AA-1042",
        "AA-1107",
    ]


def test_each_input_is_read_from_its_own_source() -> None:
    result = FLOW.run(
        inputs={
            "silver.cmdb_services@another-cmdb": [service("AA-9001")],
            SERVICES: [service()],
        }
    )
    assert [r["serviceId"] for r in result.records("gold.ticketing.services")] == ["AA-1107"]


def test_a_record_the_contract_refuses_is_counted_and_not_written() -> None:
    broken = service("AA-1160", criticality="tier9")
    result = run([broken, service()])
    assert [r["serviceId"] for r in result.records("gold.ticketing.services")] == ["AA-1107"]
    assert [r.dataset for r in result.refused] == ["gold.ticketing.services"]


def test_nothing_in_is_nothing_out() -> None:
    assert run().written == []
