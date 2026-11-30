"""Simulated connectors and scenario simulator.

Twelve in-memory product mocks that implement the SDK ``Connector`` protocol, a scenario
engine that replays the SEC-INC-48213 timeline into them, and failure injection for
resilience tests. See ``packages/connectors-mock/README.md``.
"""

from vibesoar_connectors_mock.active_directory import ActiveDirectoryMock
from vibesoar_connectors_mock.anyrun import AnyRunMock
from vibesoar_connectors_mock.base import (
    ActionOutcome,
    FailureInjection,
    FailureMode,
    MockConnector,
)
from vibesoar_connectors_mock.citrix import CitrixMock
from vibesoar_connectors_mock.cyberark import CyberArkMock
from vibesoar_connectors_mock.defender_endpoint import DefenderEndpointMock
from vibesoar_connectors_mock.defender_office import DefenderOfficeMock
from vibesoar_connectors_mock.devsecrets import ensure_dev_secrets, mock_token_refs
from vibesoar_connectors_mock.entra_id import EntraIdMock
from vibesoar_connectors_mock.entra_pim import EntraPimMock
from vibesoar_connectors_mock.fortigate import FortiGateMock
from vibesoar_connectors_mock.fortinac import FortiNacMock
from vibesoar_connectors_mock.scenario import (
    SCENARIOS,
    SEEDED_ALERTS,
    SEEDED_STARTS,
    Scenario,
    ScenarioEngine,
    ScenarioResult,
    apply_scenario,
    build_demo_suite,
    run_scenario,
)
from vibesoar_connectors_mock.servicenow_cmdb import ServiceNowCmdbMock
from vibesoar_connectors_mock.suite import MOCK_CLASSES, MockSuite, build_suite
from vibesoar_connectors_mock.tenable import TenableMock
from vibesoar_connectors_mock.threat_intel import ThreatIntelMock

__all__ = [
    "MOCK_CLASSES",
    "SCENARIOS",
    "SEEDED_ALERTS",
    "SEEDED_STARTS",
    "ActionOutcome",
    "ActiveDirectoryMock",
    "AnyRunMock",
    "CitrixMock",
    "CyberArkMock",
    "DefenderEndpointMock",
    "DefenderOfficeMock",
    "EntraIdMock",
    "EntraPimMock",
    "FailureInjection",
    "FailureMode",
    "FortiGateMock",
    "FortiNacMock",
    "MockConnector",
    "MockSuite",
    "Scenario",
    "ScenarioEngine",
    "ScenarioResult",
    "ServiceNowCmdbMock",
    "TenableMock",
    "ThreatIntelMock",
    "apply_scenario",
    "build_demo_suite",
    "build_suite",
    "ensure_dev_secrets",
    "mock_token_refs",
    "run_scenario",
]
