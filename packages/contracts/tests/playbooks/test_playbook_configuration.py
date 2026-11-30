"""FT-031: a playbook's configuration is a closed JSON Schema subset; ``config.``
placeholders and ``blastRadius`` name declared keys only."""

import pytest
from pydantic import ValidationError

from vibesoar_contracts.playbooks import (
    ActionStep,
    ConfigSchema,
    PlaybookConfigInForce,
    PlaybookDefinition,
    PlaybookRefusalReason,
)

ADR_EXAMPLE: dict[str, object] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["isolationType", "iocExpirationDays", "furtherDevicesLimit", "approvalFromRisk"],
    "properties": {
        "isolationType": {"enum": ["Full", "Selective"]},
        "iocExpirationDays": {"type": "integer", "minimum": 1, "maximum": 180},
        "furtherDevicesLimit": {"type": "integer", "minimum": 1, "maximum": 5},
        "approvalFromRisk": {"enum": ["medium", "high", "critical"]},
        "excludedServiceTiers": {
            "type": "array",
            "items": {"enum": ["tier0", "tier1"]},
            "maxItems": 2,
        },
    },
}


def _playbook(schema: object, **step: object) -> dict[str, object]:
    action: dict[str, object] = {
        "id": "isolate",
        "type": "action",
        "title": "Isolate",
        "actionId": "endpoint.isolate",
        "params": {"isolationType": "{{ config.isolationType }}"},
        **step,
    }
    return {
        "id": "configured",
        "version": 1,
        "title": "Configured",
        "appliesTo": ["incident"],
        "configuration": {"schema": schema},
        "steps": [action],
    }


def test_the_adr_example_is_a_valid_schema() -> None:
    schema = ConfigSchema.model_validate(ADR_EXAMPLE)
    assert schema.properties["isolationType"].scalar_type().value == "string"
    definition = PlaybookDefinition.model_validate(
        _playbook(ADR_EXAMPLE, blastRadius="{{ config.furtherDevicesLimit }}")
    )
    assert definition.configuration is not None
    step = definition.steps[0]
    assert isinstance(step, ActionStep)
    assert definition.blast_radius_key(step) == "furtherDevicesLimit"


@pytest.mark.parametrize(
    "bad",
    [
        {"type": "string", "pattern": "^a"},
        {"$ref": "#/defs/x"},
        {"type": "object"},
        {"type": "string", "minimum": 1},
        {"enum": ["a", 1]},
        {"enum": ["a", "a"]},
        {"type": "array"},
        {"type": "integer", "items": {"type": "integer"}},
        {},
    ],
)
def test_the_subset_refuses_what_it_does_not_name(bad: dict[str, object]) -> None:
    properties = ADR_EXAMPLE["properties"]
    assert isinstance(properties, dict)
    schema = {**ADR_EXAMPLE, "properties": {**properties, "other": bad}}
    with pytest.raises(ValidationError):
        ConfigSchema.model_validate(schema)


@pytest.mark.parametrize(
    ("name", "prop"),
    [
        ("devicesLimit", {"type": "integer"}),
        ("devicesLimit", {"type": "integer", "minimum": 0, "maximum": 5}),
        ("devicesLimit", {"type": "string"}),
        ("approvalFromRisk", {"enum": ["urgent"]}),
        ("excludedServiceTiers", {"type": "array", "items": {"enum": ["tier0"]}}),
        ("excludedServiceTiers", {"type": "array", "items": {"enum": ["gold"]}, "maxItems": 1}),
    ],
)
def test_the_names_with_a_meaning_in_code_have_their_shape(
    name: str, prop: dict[str, object]
) -> None:
    with pytest.raises(ValidationError):
        ConfigSchema.model_validate(
            {"type": "object", "additionalProperties": False, "properties": {name: prop}}
        )


def test_the_root_is_a_closed_object() -> None:
    with pytest.raises(ValidationError):
        ConfigSchema.model_validate({"type": "object", "properties": {}})
    with pytest.raises(ValidationError):
        ConfigSchema.model_validate(
            {"type": "object", "additionalProperties": False, "required": ["missing"]}
        )


def test_config_placeholders_and_blast_radius_name_declared_keys() -> None:
    with pytest.raises(ValidationError, match="undeclared configuration"):
        PlaybookDefinition.model_validate(
            _playbook(ADR_EXAMPLE, params={"isolationType": "{{ config.nothing }}"})
        )
    with pytest.raises(ValidationError, match="blastRadius"):
        PlaybookDefinition.model_validate(_playbook(ADR_EXAMPLE, blastRadius="5"))
    with pytest.raises(ValidationError, match="blastRadius"):
        PlaybookDefinition.model_validate(
            _playbook(ADR_EXAMPLE, blastRadius="{{ config.iocExpirationDays }}")
        )


def test_the_configuration_in_force_holds_hashes_and_the_reasons_are_closed() -> None:
    shown = PlaybookConfigInForce(
        response_version=None, response_sha256="a" * 64, config_sha256="b" * 64, values={}
    )
    assert shown.model_dump(by_alias=True)["responseVersion"] is None
    with pytest.raises(ValidationError):
        PlaybookConfigInForce(response_version=0, response_sha256="a" * 64, config_sha256="b" * 64)
    assert {r.value for r in PlaybookRefusalReason} == {
        "playbook_config_missing",
        "playbook_config_invalid",
        "playbook_config_outside_bounds",
        "playbook_config_version_mismatch",
        "response_config_unavailable",
        "playbook_bounds_above_ceiling",
    }
