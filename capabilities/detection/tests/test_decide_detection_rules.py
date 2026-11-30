"""KNOTS Simple Detection: synthetic events only (shaped like the demo's products)."""

from collections.abc import Mapping
from pathlib import Path

import pytest
from knots import Json, JsonObject
from knots.testing import Flow, FlowResult, Lookups, decision_item

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "decide-detection-rules.ipynb")
POINT = "detection_rules"
LAPTOP = "device:ws-test-01"
USER = "user:test-user"


def event(
    source: str, kind: str, payload: Mapping[str, object], refs: list[object] | None = None
) -> dict[str, object]:
    return {
        "sourceId": source,
        "kind": kind,
        "eventId": "evt-1",
        "occurredAt": "2026-10-28T09:00:00+00:00",
        "entityRefs": [LAPTOP, USER] if refs is None else refs,
        "payload": payload,
    }


def device(payload: Mapping[str, object], refs: list[object] | None = None) -> dict[str, object]:
    return event("defender-endpoint", "device_event", payload, refs)


def run(*contexts: dict[str, object], parameters: dict[str, object] | None = None) -> FlowResult:
    items = [
        decision_item(f"signal:test:evt-{n}", c, point=POINT, number=n)
        for n, c in enumerate(contexts, start=1)
    ]
    return FLOW.run(items, parameters=parameters)


def fired(result: FlowResult) -> list[tuple[object, object]]:
    return [(d["subject"], d["ruleId"]) for d in result.detections]


MOTW = {
    "actionType": "FileCreated",
    "fileName": "Rechnung.exe",
    "initiatingProcessFileName": "7zFM.exe",
    "zoneIdentifierPropagated": False,
}


def rule(detection: Mapping[str, object], **extra: object) -> dict[str, object]:
    return {
        "id": "test-rule",
        "title": "Test rule",
        "level": "Low",
        "logsource": {"product": "defender-endpoint", "category": "device_event"},
        "detection": detection,
        **extra,
    }


def with_rule(detection: Mapping[str, object], *contexts: dict[str, object]) -> FlowResult:
    return run(*contexts, parameters={"rules": [rule(detection)]})


# --- the shipped rules ----------------------------------------------------------------------


def test_the_shipped_rules_fire_on_their_stories() -> None:
    sign_in = {"riskLevelDuringSignIn": "high", "riskEventTypes": ["leakedCredentials"]}
    result = run(
        device(MOTW),
        device({"actionType": "SensitiveFileRead", "fileName": "Login Data"}),
        event("entra-id", "risk_detection", sign_in, [USER, "ip:203.0.113.88"]),
    )
    assert fired(result) == [
        ("signal:test:evt-1", "vs-builtin-0001"),
        ("signal:test:evt-2", "vs-builtin-0002"),
        ("signal:test:evt-3", "vs-builtin-0003"),
    ]
    motw = result.detections[0]
    assert motw["severity"] == "high"
    assert motw["techniques"] == ["T1553.005"]
    assert motw["entityRefs"] == [LAPTOP, USER]
    assert motw["title"] == "Executable extracted from an archive without Mark-of-the-Web"
    assert result.detections[2]["severity"] == "medium"


def test_near_misses_stay_quiet() -> None:
    result = run(
        device({**MOTW, "zoneIdentifierPropagated": True}),
        device({**MOTW, "fileName": "invoice.pdf"}),
        device(
            {
                "actionType": "SensitiveFileRead",
                "fileName": "Login Data",
                "initiatingProcessFileName": "msedge.exe",
            }
        ),
        event("entra-id", "risk_detection", {"riskLevelDuringSignIn": "medium"}),
        event("entra-id", "sign_in", {"riskLevelDuringSignIn": "high"}),
        event("defender-xdr", "device_event", MOTW),
    )
    assert result.detections == []


def test_odd_items_are_read_safely() -> None:
    raw = {**decision_item("signal:test:raw", point=POINT, number=9), "context": "no object"}
    odd = device(MOTW, ["not an entity", 7, LAPTOP])
    no_payload = device({})
    no_payload["payload"] = "no object"
    no_refs = device(MOTW)
    no_refs["entityRefs"] = "no list"
    result = FLOW.run(
        [
            raw,
            decision_item("signal:test:odd", odd, point=POINT, number=1),
            decision_item("signal:test:none", no_payload, point=POINT, number=2),
            decision_item("signal:test:norefs", no_refs, point=POINT, number=3),
        ]
    )
    assert fired(result) == [
        ("signal:test:odd", "vs-builtin-0001"),
        ("signal:test:norefs", "vs-builtin-0001"),
    ]
    assert result.detections[0]["entityRefs"] == [LAPTOP]
    assert result.detections[1]["entityRefs"] == []


def test_rules_are_switched_off_and_capped_by_parameters() -> None:
    off = run(device(MOTW), parameters={"disabled_rules": ["vs-builtin-0001"]})
    assert off.detections == []
    twice = [
        rule({"s": {"actionType": "FileCreated"}, "condition": "s"}, id=f"r-{n}") for n in "ab"
    ]
    capped = run(device(MOTW), parameters={"rules": twice, "max_detections_per_item": 1})
    assert fired(capped) == [("signal:test:evt-1", "r-a")]


# --- the Sigma subset ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("condition", "fires"),
    [
        ("a and b", True),
        ("a and not c", True),
        ("c or a", True),
        ("(c or b) and a", True),
        ("1 of x*", True),
        ("all of x*", False),
        ("all of them", False),
        ("1 of them", True),
        ("not (a or c)", False),
    ],
)
def test_conditions(condition: str, fires: bool) -> None:
    detection = {
        "a": {"actionType": "FileCreated"},
        "b": {"fileName|endswith": ".EXE"},
        "c": {"fileName|startswith": "invoice"},
        "x1": {"actionType|contains": "create"},
        "x2": {"missing.field": "x"},
        "condition": condition,
    }
    assert bool(with_rule(detection, device(MOTW)).detections) is fires


@pytest.mark.parametrize(
    ("selection", "fires"),
    [
        ({"tags": "b"}, True),
        ({"tags|all": ["a", "b"]}, True),
        ({"tags|all": ["a", "z"]}, False),
        ({"absent": None}, True),
        ({"nested.flag": True}, True),
        ({"nested.flag": False}, False),
        ({"nested.count": 3}, True),
        ({"nested.count": 4}, False),
        ({"nested.flag": 1}, False),
        ({"nested.count": "3"}, False),
        ({"nested.count.deeper": "x"}, False),
        ([{"fileName": "other"}, {"fileName": "REPORT.DOCX"}], True),
    ],
)
def test_field_matching(selection: object, fires: bool) -> None:
    payload = {"fileName": "report.docx", "tags": ["a", "b"], "nested": {"flag": True, "count": 3}}
    result = with_rule({"s": selection, "condition": "s"}, device(payload))
    assert bool(result.detections) is fires


@pytest.mark.parametrize(
    ("broken", "problem"),
    [
        ("not a map", "a rule is a map"),
        ({"id": "Bad Id"}, "an id"),
        (rule({"s": {"a": 1}, "condition": "s"}, extra="x"), "unknown keys"),
        (rule({"s": {"a": 1}, "condition": "s"}, title=" "), "a title"),
        (rule({"s": {"a": 1}, "condition": "s"}, level="severe"), "a level"),
        (rule({"s": {"a": 1}, "condition": "s"}, logsource={"product": "x"}), "a logsource"),
        (rule({"s": {"a": 1}, "condition": "s"}, tags=[1]), "tags"),
        (rule({"s": {"a": 1}}), "a detection with a condition"),
        (rule({"s": [], "condition": "s"}), "selection 's'"),
        (rule({"condition": "s"}), "needs a selection"),
        (rule({"s": {"bad name!": 1}, "condition": "s"}), "invalid field name"),
        (rule({"s": {"a|re": "x"}, "condition": "s"}), "unsupported modifier"),
        (rule({"s": {"a": []}, "condition": "s"}), "has no values"),
        (rule({"s": {"a": {"b": 1}}, "condition": "s"}), "needs plain values"),
        (rule({"s": {"a|contains": 1}, "condition": "s"}), "need string values"),
        (rule({"s": {"a": 1}, "condition": "s & t"}), "unexpected character"),
        (rule({"s": {"a": 1}, "condition": "s and"}), "ends too early"),
        (rule({"s": {"a": 1}, "condition": "  "}), "empty condition"),
        (rule({"s": {"a": 1}, "condition": "s s"}), "unexpected 's'"),
        (rule({"s": {"a": 1}, "condition": "(s"}), "ends too early"),
        (rule({"s": {"a": 1}, "condition": "(s s"}), "missing '\\)'"),
        (rule({"s": {"a": 1}, "condition": "1 of x*"}), "matches no selection"),
        (rule({"s": {"a": 1}, "condition": "t"}), "unknown 't'"),
    ],
)
def test_broken_rules_fail_the_run(broken: object, problem: str) -> None:
    with pytest.raises(ValueError, match=problem):
        run(device(MOTW), parameters={"rules": [broken]})


def test_rule_ids_are_unique_and_disabled_ones_known() -> None:
    same = rule({"s": {"a": 1}, "condition": "s"})
    with pytest.raises(ValueError, match="unique"):
        run(device(MOTW), parameters={"rules": [same, same]})
    with pytest.raises(ValueError, match="disabled_rules"):
        run(device(MOTW), parameters={"disabled_rules": ["no-such-rule"]})


# --- the CTI rule vs-cti-0001 (AN-032) -------------------------------------------------------

C2 = "ip:203.0.113.47"
ON: JsonObject = {"cti_rule": {"enabled": True, "highFromConfidence": 80}}


def indicator_entity(
    entity_id: str = C2, *, active: bool = True, confidence: Json = 85
) -> JsonObject:
    entries: list[Json] = [
        {"stixId": "indicator--627a5ee1-7fc1-50f5-831c-256a269ef95a", "active": active},
        "not an entry",
    ]
    if confidence is not None:
        first = entries[0]
        assert isinstance(first, dict)
        first["confidence"] = confidence
    return {
        "id": entity_id,
        "kind": entity_id.partition(":")[0],
        "displayName": entity_id.partition(":")[2],
        "attributes": {
            "cti.cti-mock": {"active": active, "indicators": entries},
            "cti.broken": "not an attribute",
            "cti.other": {"active": True, "indicators": "not a list"},
            "uebaExternal": {"active": True},
        },
    }


def connection(**payload: Json) -> dict[str, object]:
    base: dict[str, object] = {"actionType": "ConnectionSuccess", "remoteIP": "203.0.113.47"}
    base.update(payload)
    return device(base, refs=[LAPTOP, C2])


def cti_run(
    *contexts: dict[str, object],
    entities: list[JsonObject] | None = None,
    parameters: JsonObject | None = None,
) -> list[tuple[object, object]]:
    items = [
        decision_item(f"signal:test:evt-{n}", c, point=POINT, number=n)
        for n, c in enumerate(contexts, start=1)
    ]
    found = entities if entities is not None else [indicator_entity()]
    lookups = Lookups(entities={str(e["id"]): e for e in found})
    result = FLOW.run(items, parameters=ON if parameters is None else parameters, lookups=lookups)
    return [(d["ruleId"], d["severity"]) for d in result.detections if d["ruleId"] == "vs-cti-0001"]


def test_the_cti_rule_is_off_unless_knots_passes_it_on() -> None:
    assert cti_run(connection(), parameters={}) == []
    assert cti_run(connection(), parameters={"cti_rule": {"enabled": False}}) == []
    assert cti_run(connection(), parameters={"cti_rule": {"enabled": "yes"}}) == []


def test_a_connection_to_an_active_indicator_fires_high_or_medium() -> None:
    assert cti_run(connection()) == [("vs-cti-0001", "high")]
    medium = [indicator_entity(confidence=60)]
    assert cti_run(connection(), entities=medium) == [("vs-cti-0001", "medium")]
    unknown = [indicator_entity(confidence="high")]
    assert cti_run(connection(), entities=unknown) == [("vs-cti-0001", "medium")]
    floor: JsonObject = {"cti_rule": {"enabled": True, "highFromConfidence": "x"}}
    assert cti_run(connection(), parameters=floor) == [("vs-cti-0001", "medium")]
    lower: JsonObject = {"cti_rule": {"enabled": True, "highFromConfidence": 50}}
    assert cti_run(connection(), entities=medium, parameters=lower) == [("vs-cti-0001", "high")]


def test_a_revoked_or_unknown_indicator_fires_nothing() -> None:
    assert cti_run(connection(), entities=[indicator_entity(active=False)]) == []
    assert cti_run(connection(), entities=[]) == []
    bare: JsonObject = {"id": C2, "kind": "ip", "displayName": "203.0.113.47"}
    assert cti_run(connection(), entities=[bare]) == []


def test_the_destinations_the_rule_reads() -> None:
    url = connection(remoteIP=None, remoteUrl="https://update-check.example/api/v2/gate")
    domain = [indicator_entity("domain:update-check.example")]
    assert cti_run(url, entities=domain) == [("vs-cti-0001", "high")]
    v6 = [indicator_entity("ip:2001:db8::47")]
    assert cti_run(connection(remoteIP="https://[2001:db8::47]/x"), entities=v6) != []
    traffic = event("fortigate", "traffic", {"dstip": "203.0.113.47"}, refs=None)
    assert cti_run(traffic) == [("vs-cti-0001", "high")]
    for quiet in (
        connection(actionType="FileCreated"),
        connection(remoteIP="not a host"),
        connection(remoteIP=443),
        connection(remoteIP=" "),
        event("fortigate", "traffic", {"srcip": "203.0.113.47"}),
        event("sentinel", "alert", {"remoteIP": "203.0.113.47"}),
        {**connection(), "payload": "not a payload"},
    ):
        assert cti_run(quiet) == [], quiet
    odd = decision_item("signal:test:odd", {}, point=POINT, number=1)
    assert FLOW.run([odd], parameters=ON).detections == []
