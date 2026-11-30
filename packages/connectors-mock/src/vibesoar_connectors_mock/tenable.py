"""Tenable Vulnerability Management: assets, findings and on-demand scans."""

import copy

from vibesoar_connector_sdk import InventoryItem, SecretsProvider
from vibesoar_connector_sdk.kinds import vuln
from vibesoar_connector_sdk.kinds.vuln import (
    AssetQuery,
    ScanQuery,
    StartScanParams,
)
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import (
    ActionOutcome,
    Clock,
    MockConnector,
    Payload,
    inventory_item,
    iso,
    utcnow,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability

ASSETS: dict[str, Payload] = {
    demo.LAPTOP: {
        "uuid": "b7e1c4a2-3f6d-4a9e-8b21-5c7d9e0f1a34",
        "hostname": demo.LAPTOP_NAME,
        "fqdn": demo.LAPTOP_FQDN,
        "ipv4": demo.LAPTOP_IP,
        "operatingSystem": "Microsoft Windows 11 Enterprise 23H2",
        "lastScanTime": "2026-10-20T02:14:00Z",
        "acr": 6,
        "aes": 742,
    },
    demo.LAPTOP_2: {
        "uuid": "c2a9d7f1-8e4b-4c3a-9d10-6f2e8a1b7c45",
        "hostname": demo.LAPTOP_2_NAME,
        "fqdn": f"laptop-zh-0388.{demo.AD_DOMAIN}",
        "ipv4": demo.LAPTOP_2_IP,
        "operatingSystem": "Microsoft Windows 11 Enterprise 23H2",
        "lastScanTime": "2026-10-20T02:31:00Z",
        "acr": 7,
        "aes": 410,
    },
    demo.FILE_SERVER: {
        "uuid": "d4f8b2e6-1a7c-4e5d-8f32-9b0c3d6e2a17",
        "hostname": demo.FILE_SERVER_NAME,
        "fqdn": demo.FILE_SERVER_FQDN,
        "ipv4": demo.FILE_SERVER_IP,
        "operatingSystem": "Microsoft Windows Server 2022 Standard",
        "lastScanTime": "2026-10-19T01:02:00Z",
        "acr": 9,
        "aes": 655,
    },
}

FINDINGS: dict[str, list[Payload]] = {
    demo.LAPTOP: [
        {
            "pluginId": 214185,
            "pluginName": "7-Zip < 24.09 Mark-of-the-Web Bypass (CVE-2025-0411)",
            "cve": ["CVE-2025-0411"],
            "entityId": demo.CVE_7ZIP,
            "applicationId": demo.APP_7ZIP,
            "installedVersion": "24.07",
            "fixedVersion": "24.09",
            "severity": "high",
            "cvssV3BaseScore": 7.0,
            "vpr": 8.4,
            "exploitAvailable": True,
            "state": "ACTIVE",
            "firstFound": "2026-02-11T03:20:00Z",
            "lastFound": "2026-10-20T02:14:00Z",
            "path": "C:\\Program Files\\7-Zip\\7zFM.exe",
        }
    ],
    demo.LAPTOP_2: [],
    demo.FILE_SERVER: [
        {
            "pluginId": 57608,
            "pluginName": "SMB Signing not required",
            "cve": [],
            "entityId": "vulnerability:tenable-57608",
            "applicationId": None,
            "severity": "medium",
            "cvssV3BaseScore": 5.3,
            "vpr": None,
            "exploitAvailable": False,
            "state": "ACTIVE",
            "firstFound": "2025-11-04T01:10:00Z",
            "lastFound": "2026-10-19T01:02:00Z",
        }
    ],
}


class TenableMock(MockConnector):
    connector_id = "tenable"
    product = "Tenable Vulnerability Management"
    capabilities = (Capability.DETECTION,)
    assets: dict[str, Payload]
    """Device entity id -> asset; the baseline plus what ``add_asset`` adds."""

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.scans: dict[int, Payload] = {}
        self.assets = copy.deepcopy(ASSETS)
        self.findings: dict[str, list[Payload]] = copy.deepcopy(FINDINGS)

        self._add_action(
            self._kind_spec(vuln.START_SCAN),
            StartScanParams,
            self._start_scan,
        )
        self._add_query("asset_vulnerabilities", AssetQuery, self._q_asset)
        self._add_query("scan", ScanQuery, self._q_scan)

    def _inventory(self) -> list[InventoryItem]:
        items: list[InventoryItem] = []
        for device, asset in self.assets.items():
            items.append(
                inventory_item(
                    device,
                    str(asset["hostname"]),
                    {**asset, "aliases": [str(asset["uuid"]), str(asset["fqdn"])]},
                )
            )
            for finding in self.findings[device]:
                items.append(
                    inventory_item(str(finding["entityId"]), str(finding["pluginName"]), finding)
                )
        items.append(
            inventory_item(
                demo.APP_7ZIP,
                "7-Zip",
                {"vendor": "Igor Pavlov", "installedVersions": ["24.07"], "fixedIn": "24.09"},
            )
        )
        return items

    def _state(self) -> Payload:
        return {"scans": {str(k): v for k, v in self.scans.items()}}

    def _start_scan(self, params: StartScanParams, dry_run: bool) -> ActionOutcome:
        for device in params.device_ids:
            if device not in self.assets:
                raise self._not_found(f"asset {device}")
        if dry_run:
            return ActionOutcome(f"would scan {len(params.device_ids)} asset(s)")
        scan_id = 1000 + len(self.scans) + 1
        targets: list[JsonValue] = [str(self.assets[d]["fqdn"]) for d in params.device_ids]
        scan: Payload = {
            "scanId": scan_id,
            "scanUuid": f"vs-scan-{scan_id}",
            "name": f"KNOTS on-demand {params.template}",
            "template": params.template,
            "targets": targets,
            "status": "running",
            "startedAt": iso(self._now()),
        }
        self.scans[scan_id] = scan
        return ActionOutcome(f"scan {scan_id} started on {len(targets)} asset(s)", scan)

    def _q_asset(self, params: AssetQuery) -> list[Payload]:
        if params.device_id not in self.assets:
            raise self._not_found(f"asset {params.device_id}")
        uuid = self.assets[params.device_id]["uuid"]
        return [{**f, "assetUuid": uuid} for f in self.findings[params.device_id]]

    def add_asset(self, device: str, asset: Payload) -> bool:
        """Add a scanned asset (a story's host). Returns ``False`` if it is already known."""
        if device in self.assets:
            return False
        self.assets[device] = copy.deepcopy(asset)
        self.findings[device] = []
        return True

    def add_finding(self, device: str, finding: Payload) -> bool:
        """Add a finding to a known asset; the same plugin twice is kept once (``False``)."""
        if device not in self.assets:
            raise self._not_found(f"asset {device}")
        existing = self.findings[device]
        if any(f.get("pluginId") == finding.get("pluginId") for f in existing):
            return False
        existing.append(copy.deepcopy(finding))
        return True

    def _q_scan(self, params: ScanQuery) -> list[Payload]:
        scan = self.scans.get(params.scan_id)
        if scan is None:
            raise self._not_found(f"scan {params.scan_id}")
        return [scan]
