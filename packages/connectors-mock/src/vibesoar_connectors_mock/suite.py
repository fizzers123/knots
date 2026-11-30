"""All mocks of the demo, built together so the scenario engine and tests share one world."""

from dataclasses import dataclass

from vibesoar_connector_sdk import ConnectorRegistry, SecretsProvider
from vibesoar_connectors_mock.active_directory import ActiveDirectoryMock
from vibesoar_connectors_mock.anyrun import AnyRunMock
from vibesoar_connectors_mock.base import Clock, MockConnector, utcnow
from vibesoar_connectors_mock.citrix import CitrixMock
from vibesoar_connectors_mock.cyberark import CyberArkMock
from vibesoar_connectors_mock.defender_endpoint import DefenderEndpointMock
from vibesoar_connectors_mock.defender_office import DefenderOfficeMock
from vibesoar_connectors_mock.entra_id import EntraIdMock
from vibesoar_connectors_mock.entra_pim import EntraPimMock
from vibesoar_connectors_mock.fortigate import FortiGateMock
from vibesoar_connectors_mock.fortinac import FortiNacMock
from vibesoar_connectors_mock.rate_limits import enforce_from_environment
from vibesoar_connectors_mock.servicenow_cmdb import ServiceNowCmdbMock
from vibesoar_connectors_mock.tenable import TenableMock
from vibesoar_connectors_mock.threat_intel import ThreatIntelMock

MOCK_CLASSES: tuple[type[MockConnector], ...] = (
    DefenderEndpointMock,
    DefenderOfficeMock,
    FortiGateMock,
    FortiNacMock,
    ActiveDirectoryMock,
    EntraIdMock,
    EntraPimMock,
    CyberArkMock,
    TenableMock,
    AnyRunMock,
    ThreatIntelMock,
    CitrixMock,
    ServiceNowCmdbMock,
)


@dataclass
class MockSuite:
    defender_endpoint: DefenderEndpointMock
    defender_office: DefenderOfficeMock
    fortigate: FortiGateMock
    fortinac: FortiNacMock
    active_directory: ActiveDirectoryMock
    entra_id: EntraIdMock
    entra_pim: EntraPimMock
    cyberark: CyberArkMock
    tenable: TenableMock
    anyrun: AnyRunMock
    threat_intel: ThreatIntelMock
    citrix: CitrixMock
    servicenow_cmdb: ServiceNowCmdbMock

    def all(self) -> list[MockConnector]:
        return [
            self.defender_endpoint,
            self.defender_office,
            self.fortigate,
            self.fortinac,
            self.active_directory,
            self.entra_id,
            self.entra_pim,
            self.cyberark,
            self.tenable,
            self.anyrun,
            self.threat_intel,
            self.citrix,
            self.servicenow_cmdb,
        ]

    def get(self, connector_id: str) -> MockConnector:
        for mock in self.all():
            if mock.connector_id == connector_id:
                return mock
        msg = f"unknown mock connector {connector_id!r}"
        raise KeyError(msg)

    def ids(self) -> list[str]:
        return [mock.connector_id for mock in self.all()]

    async def register(self, registry: ConnectorRegistry) -> None:
        """Register every mock with an SDK registry (worker, tests, the simulator)."""
        for mock in self.all():
            await registry.register(mock)


def build_suite(*, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> MockSuite:
    """A fresh, independent set of all mocks with the demo baseline data. With
    ``VIBESOAR_MOCK_WORLD_RATE_LIMITS=declared`` they enforce the declared rate limits
    (``rate_limits``, NB-094)."""
    suite = MockSuite(
        defender_endpoint=DefenderEndpointMock(secrets=secrets, now=now),
        defender_office=DefenderOfficeMock(secrets=secrets, now=now),
        fortigate=FortiGateMock(secrets=secrets, now=now),
        fortinac=FortiNacMock(secrets=secrets, now=now),
        active_directory=ActiveDirectoryMock(secrets=secrets, now=now),
        entra_id=EntraIdMock(secrets=secrets, now=now),
        entra_pim=EntraPimMock(secrets=secrets, now=now),
        cyberark=CyberArkMock(secrets=secrets, now=now),
        tenable=TenableMock(secrets=secrets, now=now),
        anyrun=AnyRunMock(secrets=secrets, now=now),
        threat_intel=ThreatIntelMock(secrets=secrets, now=now),
        citrix=CitrixMock(secrets=secrets, now=now),
        servicenow_cmdb=ServiceNowCmdbMock(secrets=secrets, now=now),
    )
    enforce_from_environment(suite.all(), role="connector")
    return suite
