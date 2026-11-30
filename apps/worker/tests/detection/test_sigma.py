from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connectors_mock.scenario import run_scenario
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability
from vibesoar_worker.detection import BUILTIN, AlertSeverity, SigmaRunner, load_rules
from vibesoar_worker.detection.sigma import (
    RuleError,
    evaluate,
    packaged_rules,
    parse_condition,
)

AT = datetime(2026, 10, 27, 7, 31, tzinfo=UTC)


def rule(detection: str, *, product: str = "defender-endpoint", extra: str = "") -> str:
    return f"""
title: Test rule
id: test-rule
level: High
logsource: {{product: {product}, category: device_event}}
detection:
{detection}
{extra}
"""


def event(payload: dict[str, JsonValue], kind: str = "device_event") -> ConnectorEvent:
    return ConnectorEvent(
        id="e-1",
        kind=kind,
        occurred_at=AT,
        entity_ids=["device:laptop-zh-0412", "user:jmeier"],
        payload=payload,
    )


def matches(detection: str, payload: dict[str, JsonValue]) -> bool:
    runner = SigmaRunner(load_rules([rule(detection)]))
    return bool(runner.evaluate(event(payload), "defender-endpoint"))


@pytest.mark.parametrize(
    ("condition", "values", "expected"),
    [
        ("a", {"a": True}, True),
        ("not a", {"a": True}, False),
        ("a and b", {"a": True, "b": False}, False),
        ("a or b", {"a": False, "b": True}, True),
        ("a and not (b or c)", {"a": True, "b": False, "c": False}, True),
        ("a or b and c", {"a": True, "b": False, "c": False}, True),
        ("1 of sel*", {"sel1": False, "sel2": True, "a": False}, True),
        ("all of sel*", {"sel1": False, "sel2": True, "a": True}, False),
        ("all of them", {"sel1": True, "sel2": True, "a": True}, True),
    ],
)
def test_condition_grammar(condition: str, values: dict[str, bool], expected: bool) -> None:
    names = sorted(values)
    assert evaluate(parse_condition(condition, names), values.__getitem__) is expected


@pytest.mark.parametrize(
    "condition",
    ["", "a and", "(a", "a)", "b", "a xor a", "1 of nothing*", "a; DROP", "not"],
)
def test_bad_conditions_are_rejected(condition: str) -> None:
    with pytest.raises(RuleError):
        parse_condition(condition, ["a"])


def test_strings_compare_without_case_and_lists_mean_or() -> None:
    selection = "  sel:\n    fileName: [login data, cookies]\n  condition: sel"
    assert matches(selection, {"fileName": "Login Data"})
    assert not matches(selection, {"fileName": "History"})
    assert not matches(selection, {})


def test_modifiers() -> None:
    assert matches("  s:\n    path|contains: Temp\n  condition: s", {"path": "C:\\temp\\x"})
    assert matches("  s:\n    f|startswith: 7z\n  condition: s", {"f": "7zFM.exe"})
    assert matches("  s:\n    f|endswith: [.exe, .dll]\n  condition: s", {"f": "a.DLL"})
    assert not matches("  s:\n    f|endswith: .exe\n  condition: s", {"f": "a.exe.txt"})
    both = "  s:\n    cmd|contains|all: [-enc, hidden]\n  condition: s"
    assert matches(both, {"cmd": "powershell -w hidden -enc AAA"})
    assert not matches(both, {"cmd": "powershell -enc AAA"})


def test_typed_values_nested_fields_lists_and_null() -> None:
    assert matches("  s:\n    zone: false\n  condition: s", {"zone": False})
    assert not matches("  s:\n    zone: false\n  condition: s", {"zone": "false"})
    assert not matches("  s:\n    zone: false\n  condition: s", {"zone": 0})
    assert matches(
        "  s:\n    status.errorCode: 50126\n  condition: s", {"status": {"errorCode": 50126}}
    )
    assert not matches("  s:\n    port: 443\n  condition: s", {"port": True})
    assert matches("  s:\n    tags|contains: leak\n  condition: s", {"tags": ["x", "leakedCreds"]})
    assert matches("  s:\n    parent: null\n  condition: s", {})
    assert not matches("  s:\n    parent: null\n  condition: s", {"parent": "x"})


def test_list_of_maps_is_or_and_map_is_and() -> None:
    selection = "  s:\n    - {a: 1, b: 2}\n    - {c: 3}\n  condition: s"
    assert matches(selection, {"a": 1, "b": 2})
    assert matches(selection, {"c": 3})
    assert not matches(selection, {"a": 1})


def test_log_source_must_match() -> None:
    runner = SigmaRunner(load_rules([rule("  s:\n    a: 1\n  condition: s")]))
    assert runner.evaluate(event({"a": 1}), "defender-endpoint")
    assert not runner.evaluate(event({"a": 1}), "fortigate")
    assert not runner.evaluate(event({"a": 1}, kind="alert"), "defender-endpoint")


@pytest.mark.parametrize(
    "detection",
    [
        "  s:\n    a|re: '(a+)+$'\n  condition: s",
        "  s:\n    a|base64: x\n  condition: s",
        "  s:\n    a: 1\n  condition: t",
        "  s:\n    a: 1",
        "  s: {}\n  condition: s",
        "  s:\n    'bad field!': 1\n  condition: s",
        "  s:\n    a|contains: 5\n  condition: s",
        "  s:\n    a: []\n  condition: s",
        "  condition: s",
    ],
)
def test_invalid_rules_fail_at_load(detection: str) -> None:
    with pytest.raises((ValidationError, RuleError)):
        load_rules([rule(detection)])


def test_unknown_rule_keys_and_duplicate_ids_are_rejected() -> None:
    with pytest.raises(ValidationError):
        load_rules([rule("  s:\n    a: 1\n  condition: s", extra="script: rm -rf /")])
    good = rule("  s:\n    a: 1\n  condition: s")
    with pytest.raises(RuleError):
        load_rules([good, good])


async def test_packaged_rules_detect_the_scenario() -> None:
    result = await run_scenario("sec-inc-48213")
    runner = SigmaRunner(packaged_rules())
    assert runner.sources == ["defender-endpoint", "entra-id"]
    alerts = [
        alert
        for output in result.outputs
        for e in output.events
        for alert in runner.evaluate(e, output.connector_id)
    ]
    by_rule = {str(a.rule_id): a for a in alerts}
    assert sorted(by_rule) == ["vs-builtin-0001", "vs-builtin-0002", "vs-builtin-0003"]
    assert len(alerts) == 3
    motw = by_rule["vs-builtin-0001"]
    assert motw.provider == BUILTIN
    assert motw.via == "defender-endpoint"
    assert motw.severity is AlertSeverity.HIGH
    assert motw.techniques == ["T1553.005"]
    assert motw.primary_entity_id == "device:laptop-zh-0412"
    assert motw.external_id == "vs-builtin-0001:defender-endpoint:mde-evt-00001"
    sign_in = by_rule["vs-builtin-0003"]
    assert sign_in.capability is Capability.IDENTITY
    assert sign_in.primary_entity_id == "user:jmeier"


def test_long_event_ids_are_hashed_into_the_external_id() -> None:
    runner = SigmaRunner(load_rules([rule("  s:\n    a: 1\n  condition: s")]))
    long_event = event({"a": 1}).model_copy(update={"id": "x" * 250})
    (alert,) = runner.evaluate(long_event, "defender-endpoint")
    assert len(alert.external_id) <= 200
    assert alert.external_id.startswith("test-rule:")
