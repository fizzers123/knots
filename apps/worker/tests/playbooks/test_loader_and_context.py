from pathlib import Path

import pytest

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import build_suite
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.playbooks import Condition, PlaybookMode, StepStatus
from vibesoar_worker.playbooks import (
    PlaybookInputError,
    PlaybookLibrary,
    PlaybookLoadError,
    TemplateError,
    load_playbook,
)
from vibesoar_worker.playbooks.context import Scope, TicketFacts, evaluate, render, validate_inputs
from vibesoar_worker.playbooks.loader import MAX_BYTES, parse_yaml

MINIMAL = """
id: minimal
version: 1
title: Minimal
appliesTo: [incident]
steps:
  - {id: gate, type: approval, title: Gate}
"""
TICKET = TicketFacts(
    id="SEC-INC-48213", type="incident", priority="high", classification="cid", state="contained"
)


def scope(inputs: dict[str, JsonValue] | None = None) -> Scope:
    return Scope(inputs=inputs or {}, ticket=TICKET, steps={"first": StepStatus.FAILED})


async def test_the_three_sample_playbooks_load_and_use_only_known_actions() -> None:
    library = PlaybookLibrary.builtin()
    assert [d.id for d in library] == [
        "credential-stealer-response",
        "ioc-block",
        "phishing-purge",
    ]
    assert all(d.mode is PlaybookMode.BUILTIN for d in library)
    registry = ConnectorRegistry()
    await build_suite().register(registry)
    assert library.check(registry.catalog) == {}
    assert "credential-stealer-response" in library


async def test_check_reports_actions_no_connector_offers() -> None:
    library = PlaybookLibrary(
        [
            load_playbook(
                MINIMAL.replace(
                    "{id: gate, type: approval, title: Gate}",
                    "{id: ab, type: action, title: A, actionId: nothing.here}",
                )
            )
        ]
    )
    assert library.check(ConnectorRegistry().catalog) == {"minimal": ["nothing.here"]}


def test_library_from_directory_and_duplicate_ids(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(MINIMAL, encoding="utf-8")
    assert [d.id for d in PlaybookLibrary.from_directory(tmp_path)] == ["minimal"]
    (tmp_path / "b.yaml").write_text(MINIMAL, encoding="utf-8")
    with pytest.raises(PlaybookLoadError, match="defined twice"):
        PlaybookLibrary.from_directory(tmp_path)
    with pytest.raises(LookupError):
        PlaybookLibrary().get("minimal")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("a: &x [1, 2]\nb: *x\n", "anchors and aliases"),
        ("id: one\nid: two\n", "duplicate key id"),
        ("- just\n- a list\n", "mapping"),
        ("a: !!python/object/apply:os.system ['id']\n", "not valid YAML"),
        ("a: [unclosed\n", "not valid YAML"),
        ("a: 2026-10-27\n", "mapping of JSON values"),
    ],
)
def test_unsafe_or_malformed_yaml_is_refused(text: str, message: str) -> None:
    with pytest.raises(PlaybookLoadError, match=message):
        parse_yaml(text)


def test_oversized_files_are_refused() -> None:
    with pytest.raises(PlaybookLoadError, match="larger than"):
        parse_yaml("a: " + "x" * MAX_BYTES)


def test_schema_errors_name_the_location_not_the_content() -> None:
    text = MINIMAL.replace("title: Gate", "title: Gate, approvals: 7")
    with pytest.raises(PlaybookLoadError) as caught:
        load_playbook(text)
    assert "steps.0.approval.approvals" in str(caught.value)
    assert "7" not in str(caught.value).replace("steps.0", "")


def test_unknown_placeholders_are_refused_at_load_time() -> None:
    text = MINIMAL.replace(
        "{id: gate, type: approval, title: Gate}",
        '{id: ab, type: action, title: A, actionId: x.y, params: {v: "{{ __class__ }}"}}',
    )
    with pytest.raises(PlaybookLoadError, match="unknown placeholder"):
        load_playbook(text)


def definition_with_inputs() -> str:
    return MINIMAL.replace(
        "steps:",
        "inputs:\n"
        "  - {name: count, title: Count, type: integer}\n"
        "  - {name: tags, title: Tags, type: string_list, required: false, default: [a]}\n"
        "  - {name: dryRun, title: Dry run, type: boolean, required: false}\n"
        "steps:",
    )


def test_inputs_are_typed_strictly_and_defaults_apply() -> None:
    definition = load_playbook(definition_with_inputs())
    assert validate_inputs(definition, {"count": 3}) == {"count": 3, "tags": ["a"], "dryRun": None}
    with pytest.raises(PlaybookInputError, match="count must be of type integer"):
        validate_inputs(definition, {"count": "3"})
    with pytest.raises(PlaybookInputError, match="count is required"):
        validate_inputs(definition, {})
    with pytest.raises(PlaybookInputError) as caught:
        validate_inputs(definition, {"count": 1, "tags": "secret-value"})
    assert "secret-value" not in str(caught.value)


def test_a_whole_placeholder_keeps_the_json_type() -> None:
    assert render("{{ inputs.ids }}", scope({"ids": ["device:a", "device:b"]})) == [
        "device:a",
        "device:b",
    ]
    assert render({"n": ["{{ inputs.ids }}"]}, scope({"ids": 1})) == {"n": [1]}


def test_placeholders_inside_text_are_inserted_as_text() -> None:
    assert render("{{ ticket.id }}: C2 {{ inputs.ip }}", scope({"ip": "203.0.113.47"})) == (
        "SEC-INC-48213: C2 203.0.113.47"
    )
    assert render("missing: {{ inputs.none }}", scope()) == "missing: "


def test_lists_and_step_status_cannot_be_inserted_into_params() -> None:
    with pytest.raises(TemplateError):
        render("ids: {{ inputs.ids }}", scope({"ids": ["a"]}))
    with pytest.raises(TemplateError):
        render("{{ steps.later.status }}", scope())


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ({"var": "ticket.priority", "op": "equals", "value": "high"}, True),
        ({"var": "ticket.priority", "op": "not_equals", "value": "high"}, False),
        ({"var": "ticket.classification", "op": "in", "value": ["confidential", "cid"]}, True),
        ({"var": "inputs.ids", "op": "not_empty"}, False),
        ({"var": "inputs.ids", "op": "empty"}, True),
        ({"var": "steps.first.status", "op": "equals", "value": "failed"}, True),
        ({"var": "steps.later.status", "op": "equals", "value": "failed"}, None),
    ],
)
def test_conditions(condition: dict[str, JsonValue], expected: bool | None) -> None:
    assert evaluate(Condition.model_validate(condition), scope({"ids": []})) is expected
