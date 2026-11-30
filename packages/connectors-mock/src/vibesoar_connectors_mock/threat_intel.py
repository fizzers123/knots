"""A threat intelligence platform: reputation of IPs, domains and file hashes (read only)."""

from vibesoar_connector_sdk import InventoryItem, SecretsProvider
from vibesoar_connector_sdk.kinds.intel import (
    IndicatorQuery,
)
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import (
    Clock,
    MockConnector,
    Payload,
    inventory_item,
    utcnow,
)
from vibesoar_contracts.enums import Capability


def _indicator(
    entity_id: str,
    value: str,
    indicator_type: str,
    labels: list[str],
    confidence: int,
    first_seen: str,
    description: str,
) -> tuple[str, Payload]:
    return entity_id, {
        "value": value,
        "type": indicator_type,
        "labels": list(labels),
        "malwareFamily": demo.MALWARE_FAMILY,
        "confidence": confidence,
        "tlp": "amber",
        "firstSeen": first_seen,
        "lastSeen": "2026-10-26T18:00:00Z",
        "description": description,
        "sources": ["CH-CERT feed (simulated)", "Industry ISAC (simulated)"],
    }


INDICATORS: dict[str, Payload] = dict(
    [
        _indicator(
            f"ip:{demo.C2_IP}",
            demo.C2_IP,
            "ipv4",
            ["c2", "stealer"],
            90,
            "2026-09-18T00:00:00Z",
            f"{demo.MALWARE_FAMILY} command and control",
        ),
        _indicator(
            f"domain:{demo.C2_DOMAIN}",
            demo.C2_DOMAIN,
            "domain",
            ["c2"],
            85,
            "2026-09-18T00:00:00Z",
            f"{demo.MALWARE_FAMILY} C2 domain",
        ),
        _indicator(
            f"domain:{demo.PHISH_DOMAIN}",
            demo.PHISH_DOMAIN,
            "domain",
            ["phishing"],
            75,
            "2026-10-25T00:00:00Z",
            "Invoice-themed phishing against Swiss banks",
        ),
        _indicator(
            demo.FILE_EXE,
            demo.EXE_SHA256,
            "sha256",
            ["stealer"],
            95,
            "2026-10-01T00:00:00Z",
            f"{demo.MALWARE_FAMILY} payload",
        ),
    ]
)


class ThreatIntelMock(MockConnector):
    connector_id = "threat-intel"
    product = "Threat Intelligence Platform"
    capabilities = (Capability.DETECTION,)

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self._add_query("indicator", IndicatorQuery, self._q_indicator)

    def _inventory(self) -> list[InventoryItem]:
        return [
            inventory_item(entity_id, str(indicator["value"]), indicator)
            for entity_id, indicator in INDICATORS.items()
        ]

    def _state(self) -> Payload:
        return {}

    def _q_indicator(self, params: IndicatorQuery) -> list[Payload]:
        found = [i for i in INDICATORS.values() if i["value"] == params.value.lower()]
        if found:
            return found
        return [{"value": params.value, "type": "unknown", "confidence": 0, "labels": []}]
