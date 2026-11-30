import pytest

from vibesoar_connector_sdk import CircuitBreaker, ConnectorRegistry
from vibesoar_connectors_mock import MockSuite, ScenarioEngine, build_suite
from vibesoar_connectors_mock.scenario import SEC_INC_48213


@pytest.fixture
def suite() -> MockSuite:
    """The baseline: inventory only, no incident yet."""
    return build_suite()


@pytest.fixture
async def replayed() -> MockSuite:
    """A suite into which SEC-INC-48213 has been replayed."""
    suite = build_suite()
    await ScenarioEngine(suite).replay(SEC_INC_48213)
    return suite


@pytest.fixture
async def registry(replayed: MockSuite) -> ConnectorRegistry:
    registry = ConnectorRegistry(
        breaker_factory=lambda: CircuitBreaker(failure_threshold=3), call_timeout_seconds=0.5
    )
    await replayed.register(registry)
    return registry
