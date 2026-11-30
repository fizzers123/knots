"""NB-031: ``silver-tenable`` on the demo world equals today's reads and the per-device answer.

- ``silver.events`` and ``silver.inventory``: today's ``fetch_events`` and
  ``fetch_inventory`` output (``support.assert_generic``);
- ``silver.vulnerability_findings``: each finding of the assets read on the device listed
  before it, as the contract's ``VulnerabilityRecord`` accepts it, the others rejected; per
  device the same findings (plugin, severity, exploit, CVEs: what the enrichment's
  vulnerability section reads through ``kinds.vuln.Finding``) as today's
  ``asset_vulnerabilities`` answer for that device.

Malformed items are added to the world's page (synthetic, fictional).
"""

from pathlib import Path
from typing import Final

from pydantic import JsonValue, ValidationError

from vibesoar_connector_sdk.kinds.vuln import Finding
from vibesoar_contracts.silver import VulnerabilityRecord

from .support import Extra, Silver, Today, assert_generic, assert_storable, read_today, run_silver

SOURCE: Final = "tenable"
Json = dict[str, JsonValue]
DEVICES: Final = ("device:laptop-zh-0412", "device:laptop-zh-0388", "device:fs-zh01")
SYNTHETIC: Final = 900_000
"""Plugin ids from here on are this test's own findings."""


def _finding(plugin: int, cve: str, **fields: JsonValue) -> Json:
    entity = f"vulnerability:{cve.lower()}"
    return {
        "pluginId": plugin,
        "pluginName": f"NB-031 synthetic finding {plugin}",
        "cve": [cve],
        "entityId": entity,
        "severity": "medium",
        "exploitAvailable": False,
        "state": "ACTIVE",
        "firstFound": "2026-09-01T00:00:00Z",
        "lastFound": "2026-10-20T00:00:00Z",
        **fields,
        "@knots.entity": {
            "entityId": entity,
            "kind": "vulnerability",
            "displayName": f"NB-031 synthetic finding {plugin}",
        },
    }


ASSETS: Final = Extra(
    "/assets",
    "assets",
    before=(_finding(SYNTHETIC + 1, "CVE-2026-90001"),),
    after=(
        _finding(SYNTHETIC + 2, "CVE-2026-90002", severity="urgent"),
        _finding(SYNTHETIC + 3, "CVE-2026-90003", cvssV3BaseScore=5.5, vpr=4.2),
        _finding(
            SYNTHETIC + 4,
            "CVE-2026-90004",
            firstFound="2026-10-20T00:00:00Z",
            lastFound="2026-09-01T00:00:00Z",
        ),
    ),
)


def expected(today: Today, silver: Silver) -> tuple[list[VulnerabilityRecord], dict[str, str]]:
    """The contract's findings in the order listed, and the sealed items it refuses (with
    the reason code the notebook gives)."""
    records: list[VulnerabilityRecord] = []
    rejected: dict[str, str] = {}
    device: str | None = None
    positions: dict[str, int] = {}
    for item in today.inventory:
        index = positions.get(item.entity_id, 0)
        positions[item.entity_id] = index + 1
        if item.kind.value == "device":
            device = item.entity_id
            continue
        if item.kind.value != "vulnerability":
            continue
        sealed = silver.by_entity[item.entity_id][index]
        if device is None:
            rejected[sealed] = "no_device"
            continue
        a = item.attributes
        try:
            records.append(
                VulnerabilityRecord.model_validate(
                    {
                        "sourceId": SOURCE,
                        "deviceId": device,
                        "vulnerabilityId": item.entity_id,
                        "applicationId": a.get("applicationId"),
                        "pluginId": a.get("pluginId"),
                        "name": a.get("pluginName"),
                        "cves": a.get("cve", []),
                        "severity": a.get("severity"),
                        "cvssV3": a.get("cvssV3BaseScore"),
                        "vpr": a.get("vpr"),
                        "exploitAvailable": a.get("exploitAvailable"),
                        "installedVersion": a.get("installedVersion"),
                        "fixedVersion": a.get("fixedVersion"),
                        "state": a.get("state"),
                        "firstFound": a.get("firstFound"),
                        "lastFound": a.get("lastFound"),
                        "path": a.get("path"),
                        "cisaKnownExploited": a.get("cisaKnownExploited"),
                    }
                )
            )
        except ValidationError:
            rejected[sealed] = "schema"
    return records, rejected


async def _run(tmp_path: Path) -> tuple[Today, Silver]:
    queries: dict[str, tuple[str, Json]] = {
        d: ("asset_vulnerabilities", {"deviceId": d}) for d in DEVICES
    }
    today = await read_today(SOURCE, tmp_path, [ASSETS], queries)
    return today, run_silver(SOURCE, today)


async def test_events_and_inventory_are_todays_reads(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    assert len(today.inventory) == 10
    assert_generic(SOURCE, silver, today)
    assert_storable(SOURCE, silver)


async def test_findings_are_what_the_contract_accepts(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    records, rejected = expected(today, silver)
    found = [
        VulnerabilityRecord.model_validate(r) for r in silver.records("vulnerability_findings")
    ]
    assert found == records
    assert [(r.device_id, r.plugin_id) for r in records] == [
        ("device:laptop-zh-0412", 214185),
        ("device:fs-zh01", 57608),
        ("device:fs-zh01", SYNTHETIC + 3),
    ]
    assert silver.result.rejected == rejected
    assert sorted(rejected.values()) == ["no_device", "schema", "schema"]


async def test_each_device_has_todays_asset_vulnerabilities(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    found = [
        VulnerabilityRecord.model_validate(r) for r in silver.records("vulnerability_findings")
    ]
    for device in DEVICES:
        answer = [Finding.model_validate(i) for i in today.queries[device].items]
        mine = [r for r in found if r.device_id == device and r.plugin_id < SYNTHETIC]
        assert [(r.plugin_id, r.severity.value, r.exploit_available, r.cves) for r in mine] == [
            (
                i.model_extra["pluginId"] if i.model_extra else None,
                i.severity,
                i.exploit_available,
                i.cve,
            )
            for i in answer
        ]
