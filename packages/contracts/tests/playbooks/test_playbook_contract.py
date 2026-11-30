import json

import pytest
from pydantic import ValidationError

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.playbooks import (
    ActionStep,
    ConditionStep,
    PlaybookDefinition,
    models,
    walk_steps,
)
from vibesoar_contracts.playbooks.fixtures import ACTION_STEP, DEFINITION, INVALID, VALID, Json


def playbook_models() -> list[type[ContractModel]]:
    return sorted(
        (
            value
            for value in vars(models).values()
            if isinstance(value, type)
            and issubclass(value, ContractModel)
            and value is not ContractModel
            and value.__module__ == models.__name__
        ),
        key=lambda m: m.__name__,
    )


def cases(table: dict[type[ContractModel], list[Json]]) -> list[tuple[type[ContractModel], Json]]:
    return [(model, example) for model, examples in table.items() for example in examples]


def case_id(case: object) -> str:
    return case.__name__ if isinstance(case, type) else ""


@pytest.mark.parametrize("model", playbook_models(), ids=lambda m: m.__name__)
def test_every_model_has_valid_and_invalid_examples(model: type[ContractModel]) -> None:
    assert VALID.get(model), f"{model.__name__} has no valid example"
    assert INVALID.get(model), f"{model.__name__} has no invalid example"


@pytest.mark.parametrize(("model", "example"), cases(VALID), ids=case_id)
def test_valid_example_parses_and_round_trips(model: type[ContractModel], example: Json) -> None:
    parsed = model.model_validate_json(json.dumps(example))
    dumped = parsed.model_dump(mode="json")
    assert model.model_validate_json(json.dumps(dumped)) == parsed
    for key in dumped:
        assert "_" not in key, f"{model.__name__}.{key} is not camelCase on the wire"


@pytest.mark.parametrize(("model", "example"), cases(INVALID), ids=case_id)
def test_invalid_example_is_rejected(model: type[ContractModel], example: Json) -> None:
    with pytest.raises(ValidationError):
        model.model_validate_json(json.dumps(example))


def test_steps_are_a_discriminated_union_walked_in_run_order() -> None:
    definition = PlaybookDefinition.model_validate(DEFINITION)
    assert isinstance(definition.steps[0], ActionStep)
    assert isinstance(definition.steps[1], ConditionStep)
    assert definition.step_ids() == [
        "isolate-device",
        "other-devices",
        "isolate-others",
        "patch-task",
        "approve-reimage",
    ]
    assert [depth for _, depth in walk_steps(definition.steps)] == [1, 1, 2, 1, 1]


def test_definitions_are_immutable() -> None:
    definition = PlaybookDefinition.model_validate(DEFINITION)
    with pytest.raises(ValidationError):
        setattr(definition, "version", 2)  # noqa: B010 a frozen field, so mypy refuses a direct write


def test_a_step_may_read_the_status_of_an_earlier_step() -> None:
    steps = [
        ACTION_STEP,
        {
            "type": "condition",
            "id": "isolated",
            "title": "Was the device isolated?",
            "when": {"var": "steps.isolate-device.status", "op": "equals", "value": "succeeded"},
            "otherwise": [{"type": "approval", "id": "escalate", "title": "Escalate"}],
        },
    ]
    PlaybookDefinition.model_validate({**DEFINITION, "steps": steps})


def test_conditions_nest_at_most_three_levels() -> None:
    leaf: Json = {"type": "approval", "id": "leaf", "title": "Leaf"}
    step: Json = leaf
    for level in range(4):
        step = {
            "type": "condition",
            "id": f"level-{level}",
            "title": "Nested",
            "when": {"var": "ticket.priority", "op": "equals", "value": "high"},
            "then": [step],
        }
    with pytest.raises(ValidationError, match="levels"):
        PlaybookDefinition.model_validate({**DEFINITION, "inputs": [], "steps": [step]})
