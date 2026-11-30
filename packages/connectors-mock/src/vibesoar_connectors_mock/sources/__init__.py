"""Signal sources (KN-013): Sentinel, Defender XDR, Defender for Office 365, Entra ID
Protection, FortiAnalyzer, a DLP gateway, the "Report phishing" mailbox and the staff
portal, each publishing raw items in its product's shape with a bank's daily rhythm.
See ``README.md`` in this folder.
"""

from vibesoar_connectors_mock.sources.catalog import (
    GENERATED,
    SOURCE_IDS,
    SOURCE_PRODUCTS,
    SOURCES,
    SourceSpec,
    spec_for,
)
from vibesoar_connectors_mock.sources.mock import (
    SOURCE_CLASSES,
    DefenderOfficeSource,
    DefenderXdrSource,
    DlpGatewaySource,
    EntraProtectionSource,
    FortiAnalyzerSource,
    PortalSource,
    ReportPhishingSource,
    SentinelSource,
    SignalSourceMock,
    SourceOutage,
)
from vibesoar_connectors_mock.sources.suite import SourceSuite, build_sources

__all__ = [
    "GENERATED",
    "SOURCES",
    "SOURCE_CLASSES",
    "SOURCE_IDS",
    "SOURCE_PRODUCTS",
    "DefenderOfficeSource",
    "DefenderXdrSource",
    "DlpGatewaySource",
    "EntraProtectionSource",
    "FortiAnalyzerSource",
    "PortalSource",
    "ReportPhishingSource",
    "SentinelSource",
    "SignalSourceMock",
    "SourceOutage",
    "SourceSpec",
    "SourceSuite",
    "build_sources",
    "spec_for",
]
