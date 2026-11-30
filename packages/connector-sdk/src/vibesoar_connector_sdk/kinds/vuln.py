"""Vulnerability management kinds (today Tenable): start a scan; an asset's findings and a
scan. Params models moved verbatim from ``vibesoar_connectors_mock.tenable``.
"""

from typing import Literal

from pydantic import Field

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.base import ActionKind, QueryKind, QueryParams, ResultItem
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.ids import EntityId


class StartScanParams(ActionParams):
    device_ids: list[EntityId] = Field(min_length=1, max_length=200)
    template: Literal["basic", "credentialed_patch_audit"] = "credentialed_patch_audit"

    def targets(self) -> list[str]:
        return list(self.device_ids)


class AssetQuery(QueryParams):
    device_id: EntityId


class ScanQuery(QueryParams):
    scan_id: int = Field(ge=1)


class Finding(ResultItem):
    """``asset_vulnerabilities``: enrichment (vulnerability section)."""

    severity: str | None = None
    exploit_available: bool | None = None
    cve: list[str] = Field(default_factory=list)


START_SCAN = ActionKind(
    id="vuln.start_scan",
    capability=Capability.DETECTION,
    title="Start vulnerability scan",
    params_model=StartScanParams,
    risk_floor=RiskClass.LOW,
    blast_radius_ceiling=50,
)

ASSET_VULNERABILITIES = QueryKind(
    namespace="vuln", name="asset_vulnerabilities", params_model=AssetQuery, result_model=Finding
)
SCAN = QueryKind(namespace="vuln", name="scan", params_model=ScanQuery)

ACTIONS = (START_SCAN,)
QUERIES = (ASSET_VULNERABILITIES, SCAN)
