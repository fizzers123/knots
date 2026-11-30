"""Module actions (AN-034): decided with a module's spec, never offered to clients."""

import pytest

from vibesoar_api.actions_api import runtime
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connector_sdk.kinds.cti import PUBLISH_OBJECTS


def test_a_module_action_is_found_by_its_key_prefix_only() -> None:
    spec = PUBLISH_OBJECTS.spec("taxii-cti")
    runtime.add_module_actions("an034-test:", [spec])
    registry = ConnectorRegistry()

    assert runtime.run_spec(registry, "an034-test:1", spec.id) == spec
    assert runtime.run_spec(registry, "client-key-0001", spec.id) is None
    assert runtime.run_spec(registry, "an034-test:1", "fake.disable_account") is None
    assert spec.id not in registry.catalog


def test_a_module_prefix_holds_a_colon() -> None:
    with pytest.raises(ValueError, match="':'"):
        runtime.add_module_actions("client-like-", [])
