import json

import pytest
from pydantic import ValidationError

from vibesoar_contracts import (
    access,
    actions,
    activity,
    approvals,
    audit,
    automations,
    breaches,
    capability_data,
    common,
    compliance,
    config,
    connector_content,
    content_tests,
    context,
    cti,
    datasets,
    decisions,
    entities,
    firewall,
    flows,
    identity,
    inbox,
    insider,
    inventory,
    lakehouse_hunts,
    layers,
    legal_holds,
    notebooks,
    org,
    platform,
    portal,
    roles,
    shifts,
    signals,
    silver,
    suppressions,
    tags,
    ticket_details,
    tickets,
    topology,
    ueba,
    workflows,
)
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.fixtures import INVALID, VALID, Json

MODULES = (
    access,
    actions,
    activity,
    approvals,
    audit,
    automations,
    breaches,
    capability_data,
    common,
    compliance,
    config,
    connector_content,
    content_tests,
    context,
    cti,
    datasets,
    decisions,
    entities,
    firewall,
    flows,
    identity,
    inbox,
    insider,
    inventory,
    lakehouse_hunts,
    layers,
    legal_holds,
    notebooks,
    org,
    platform,
    portal,
    roles,
    shifts,
    signals,
    silver,
    suppressions,
    tags,
    ticket_details,
    tickets,
    topology,
    ueba,
    workflows,
)


def contract_models() -> list[type[ContractModel]]:
    """Every concrete model declared in the package (generic parametrizations excluded)."""
    found = []
    for module in MODULES:
        for value in vars(module).values():
            if (
                isinstance(value, type)
                and issubclass(value, ContractModel)
                and value is not ContractModel
                and value.__module__ == module.__name__
                and not value.__pydantic_generic_metadata__["parameters"]
            ):
                found.append(value)
    return sorted(found, key=lambda m: m.__name__)


def cases(table: dict[type[ContractModel], list[Json]]) -> list[tuple[type[ContractModel], Json]]:
    return [(model, example) for model, examples in table.items() for example in examples]


def case_id(case: object) -> str:
    return case.__name__ if isinstance(case, type) else ""


@pytest.mark.parametrize("model", contract_models(), ids=lambda m: m.__name__)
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


def test_models_are_immutable() -> None:
    ticket = tickets.Ticket.model_validate(VALID[tickets.Ticket][0])
    with pytest.raises(ValidationError):
        setattr(ticket, "title", "changed")  # noqa: B010 a frozen field, so mypy refuses a direct write


def test_python_names_are_accepted_too() -> None:
    entry = activity.CommentCreate(text_md="hello")
    assert entry.model_dump(mode="json") == {"textMd": "hello", "visibility": "internal"}


def test_operation_examples_carry_every_workflow_and_the_full_demo_context() -> None:
    from pydantic import TypeAdapter

    from vibesoar_contracts.enums import ContextSectionKind
    from vibesoar_contracts.fixtures import operation_examples

    examples = operation_examples()
    flows = TypeAdapter(list[workflows.WorkflowDefinition]).validate_python(
        examples["listWorkflows"]["response"]
    )
    assert {f.id for f in flows} == {
        "incident",
        "request",
        "task",
        "security_report",
        "threat_advisory",
        "finding",
        "security_exception",
        "breach",
        "insider_case",
    }
    sections = TypeAdapter(list[context.ContextSection]).validate_python(
        examples["getTicketContext"]["response"]
    )
    assert [s.kind for s in sections] == list(ContextSectionKind)
