import pytest

from vibesoar_connector_sdk import (
    ActionCatalog,
    DuplicateRegistrationError,
    InvalidParamsError,
    UnknownActionError,
)
from vibesoar_connector_sdk.testing import DeviceTargets, fake_actions
from vibesoar_contracts.actions import ActionDefinition
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import RiskClass


def catalog() -> ActionCatalog:
    return ActionCatalog(fake_actions("fake-edr", "fake"))


def test_definition_maps_to_the_contract() -> None:
    spec = catalog().get("fake.isolate_device")
    definition = spec.definition()

    assert isinstance(definition, ActionDefinition)
    assert definition.risk_class is RiskClass.MEDIUM
    assert definition.supports_dry_run is True
    assert definition.blast_radius_limit == 5
    assert definition.connector_id == "fake-edr"
    properties = definition.params_schema["properties"]
    assert isinstance(properties, dict)
    camel_case_as_on_the_wire = {"deviceIds", "comment"}
    assert set(properties) == camel_case_as_on_the_wire
    wire = definition.model_dump(mode="json")
    assert wire["riskClass"] == "medium"
    assert "paramsSchema" in wire


def test_definitions_are_sorted_and_complete() -> None:
    ids = [d.id for d in catalog().definitions()]
    assert ids == sorted(ids)
    assert len(ids) == 4


def test_parse_params_accepts_camel_case() -> None:
    params = (
        catalog()
        .get("fake.isolate_device")
        .parse_params({"deviceIds": ["device:laptop-zh-0412"], "comment": "contain"})
    )
    assert isinstance(params, DeviceTargets)
    assert params.targets() == ["device:laptop-zh-0412"]


@pytest.mark.parametrize(
    "raw",
    [
        {},
        {"deviceIds": []},
        {"deviceIds": ["not an entity id"]},
        {"deviceIds": ["device:a"], "unexpected": 1},
    ],
)
def test_parse_params_rejects_invalid_input_without_echoing_it(
    raw: dict[str, JsonValue],
) -> None:
    spec = catalog().get("fake.isolate_device")
    with pytest.raises(InvalidParamsError) as info:
        spec.parse_params(raw)
    assert info.value.action_id == "fake.isolate_device"
    assert info.value.errors
    assert "not an entity id" not in str(info.value)


def test_unknown_action() -> None:
    with pytest.raises(UnknownActionError):
        catalog().get("fake.nope")
    assert "fake.nope" not in catalog()


def test_duplicate_action_ids_are_rejected() -> None:
    cat = catalog()
    with pytest.raises(DuplicateRegistrationError):
        cat.register(fake_actions("other", "fake")[0])


def test_blast_radius_counts_distinct_targets() -> None:
    spec = catalog().get("fake.isolate_device")
    five = DeviceTargets(device_ids=[f"device:d{i}" for i in range(5)])
    six = DeviceTargets(device_ids=[f"device:d{i}" for i in range(6)])
    repeated = DeviceTargets(device_ids=["device:d1"] * 6)
    assert not spec.exceeds_blast_radius(five)
    assert spec.exceeds_blast_radius(six)
    assert not spec.exceeds_blast_radius(repeated)
    no_limit = catalog().get("fake.collect_logs")
    assert not no_limit.exceeds_blast_radius(no_limit.parse_params({}))


def test_from_kind_is_the_kinds_spec_and_keeps_its_guardrails() -> None:
    from vibesoar_connector_sdk import ActionSpec
    from vibesoar_connector_sdk.kinds import KindViolationError, endpoint, pim
    from vibesoar_contracts.enums import ConnectorImplementation

    assert ActionSpec.from_kind(endpoint.ISOLATE, "edr") == endpoint.ISOLATE.spec("edr")
    with pytest.raises(KindViolationError):
        ActionSpec.from_kind(endpoint.ISOLATE, "edr", risk_class=RiskClass.LOW)
    with pytest.raises(KindViolationError):
        ActionSpec.from_kind(endpoint.ISOLATE, "edr", blast_radius_limit=6)
    with pytest.raises(KindViolationError):
        ActionSpec.from_kind(endpoint.ISOLATE, "edr", timeout_seconds=31)
    with pytest.raises(KindViolationError):
        ActionSpec.from_kind(
            pim.ACTIVATE_ROLE, "pim", implementation=ConnectorImplementation.DECLARATIVE
        )
