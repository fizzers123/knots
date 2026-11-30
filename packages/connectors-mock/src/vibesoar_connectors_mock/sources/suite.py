"""All signal sources of the demo, built together (the worker's intake and the backfill)."""

from dataclasses import dataclass

from vibesoar_connector_sdk import ConnectorRegistry, SecretsProvider
from vibesoar_connectors_mock.base import Clock, utcnow
from vibesoar_connectors_mock.rate_limits import enforce_from_environment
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
)


@dataclass
class SourceSuite:
    sentinel: SentinelSource
    defender_xdr: DefenderXdrSource
    defender_office: DefenderOfficeSource
    entra_protection: EntraProtectionSource
    fortianalyzer: FortiAnalyzerSource
    dlp_gateway: DlpGatewaySource
    report_phishing: ReportPhishingSource
    portal: PortalSource

    def all(self) -> list[SignalSourceMock]:
        return [
            self.sentinel,
            self.defender_xdr,
            self.defender_office,
            self.entra_protection,
            self.fortianalyzer,
            self.dlp_gateway,
            self.report_phishing,
            self.portal,
        ]

    def get(self, source_id: str) -> SignalSourceMock:
        for source in self.all():
            if source.connector_id == source_id:
                return source
        msg = f"unknown signal source {source_id!r}"
        raise KeyError(msg)

    def ids(self) -> list[str]:
        return [source.connector_id for source in self.all()]

    async def register(self, registry: ConnectorRegistry) -> None:
        """Register every source with a registry of its own: ``defender-office`` is also
        the id of the action mock in ``MockSuite``, so the two never share one."""
        for source in self.all():
            await registry.register(source)


def build_sources(
    *,
    secrets: SecretsProvider | None = None,
    now: Clock = utcnow,
    generate: bool = True,
    scheduled_outages: bool = True,
) -> SourceSuite:
    """A fresh set of the eight sources. ``generate=False``: only what is ``publish``ed.

    ``VIBESOAR_MOCK_WORLD_RATE_LIMITS=declared`` enforces the declared rate limits (NB-094)."""

    def make[S: SignalSourceMock](cls: type[S]) -> S:
        return cls(secrets=secrets, now=now, generate=generate, scheduled_outages=scheduled_outages)

    assert len(SOURCE_CLASSES) == 8  # noqa: S101 - keep the suite and the classes aligned
    suite = SourceSuite(
        sentinel=make(SentinelSource),
        defender_xdr=make(DefenderXdrSource),
        defender_office=make(DefenderOfficeSource),
        entra_protection=make(EntraProtectionSource),
        fortianalyzer=make(FortiAnalyzerSource),
        dlp_gateway=make(DlpGatewaySource),
        report_phishing=make(ReportPhishingSource),
        portal=make(PortalSource),
    )
    enforce_from_environment(suite.all(), role="source")
    return suite
