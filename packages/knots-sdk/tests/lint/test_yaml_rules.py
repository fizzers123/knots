"""AN-073: the playbook and detection rule lint. The bad and good example of every rule are
in ``test_rules.py`` (parametrised over the registry); here are the cases each check
decides, the YAML front end, the CLI on YAML and flow folders, the shipped content, and
that no finding quotes a value of the content."""

import json
import shutil
from pathlib import Path

import pytest
from knots._json import Json, JsonObject
from knots.lint import (
    KNOTS_RULES,
    ActionFacts,
    ContentKind,
    Finding,
    LintContext,
    detection_rule_content,
    lint,
    lint_notebook_bytes,
    notebook_bytes_content,
    playbook_content,
    with_context,
)
from knots.lint._detection import BARE_WILDCARD, MIRROR, NO_LEVEL, NO_TECHNIQUE, NO_TEST
from knots.lint._documents import YAML_UNREADABLE
from knots.lint._playbook import (
    BLAST_RADIUS,
    DRY_RUN,
    UNGATED_RISK,
    UNREACHABLE,
    UNTESTED_BRANCH,
    UNUSED,
)
from knots.lint._yaml import MAX_YAML_BYTES, YamlRefusedError, parse, yaml_content
from knots.lint.cli import run

ROOT = Path(__file__).resolve().parents[4]
LIBRARY = ROOT / "apps/worker/src/vibesoar_worker/playbooks/library"
SUITE = ROOT / "config/response/tests"
FLOW = ROOT / "flows/simple-detection"
DECIDE = ROOT / "capabilities/detection/decide/decide-detection-rules.ipynb"
HIGH: ActionFacts = ActionFacts("high", destructive=True)
CRITICAL: ActionFacts = ActionFacts("critical", destructive=True)
LOW: ActionFacts = ActionFacts("low", destructive=False)
ACTIONS = {"a.high": HIGH, "a.critical": CRITICAL, "a.low": LOW}


def action(step_id: str, action_id: str, **extra: Json) -> JsonObject:
    return {"id": step_id, "type": "action", "title": "Act", "actionId": action_id, **extra}


def approval(step_id: str) -> JsonObject:
    return {"id": step_id, "type": "approval", "title": "Approve", "approvals": 1}


def condition(step_id: str, when: JsonObject, then: list[Json], otherwise: list[Json]) -> Json:
    return {
        "id": step_id,
        "type": "condition",
        "title": "Decide",
        "when": when,
        "then": then,
        "otherwise": otherwise,
    }


def playbook(steps: list[Json], **extra: Json) -> JsonObject:
    return {
        "id": "sample",
        "version": 1,
        "title": "Sample",
        "appliesTo": ["incident"],
        "steps": steps,
        **extra,
    }


def config(properties: JsonObject, required: list[Json] | None = None) -> Json:
    return {
        "schema": {
            "type": "object",
            "additionalProperties": False,
            "required": list(properties) if required is None else required,
            "properties": properties,
        }
    }


def found(
    document: Json, rule_id: str, *, actions: bool = True, scenarios: tuple[Json, ...] | None = None
) -> list[str]:
    context = LintContext(actions=ACTIONS if actions else None, scenarios=scenarios)
    return [
        f.location.key() for f in lint(playbook_content(document, context)) if f.rule_id == rule_id
    ]


def test_an_approval_before_the_step_on_every_path_gates_it() -> None:
    steps: list[Json] = [approval("ok"), action("act", "a.high"), action("crit", "a.critical")]
    assert found(playbook(steps), UNGATED_RISK) == []


def test_an_approval_inside_a_branch_does_not_gate_what_follows_the_branch() -> None:
    branch = condition("c", {"var": "ticket.type", "op": "equals", "value": "incident"}, [], [])
    assert isinstance(branch, dict)
    branch["then"] = [approval("inner"), action("in", "a.high")]
    branch["otherwise"] = [action("other", "a.low")]
    steps: list[Json] = [branch, action("after", "a.high")]
    assert found(playbook(steps), UNGATED_RISK) == ["steps[1]"]


def test_the_configured_gate_counts_only_when_it_can_reach_the_risk() -> None:
    steps: list[Json] = [action("act", "a.high")]
    critical_only = config({"approvalFromRisk": {"enum": ["critical"]}})
    assert found(playbook(steps, configuration=critical_only), UNGATED_RISK) == ["steps[0]"]
    from_high = config({"approvalFromRisk": {"enum": ["high", "critical"]}})
    assert found(playbook(steps, configuration=from_high), UNGATED_RISK) == []


def test_low_and_unknown_actions_and_a_missing_catalog_are_not_judged() -> None:
    steps: list[Json] = [action("low", "a.low"), action("other", "not.in.catalog")]
    assert found(playbook(steps), UNGATED_RISK) == []
    assert found(playbook([action("act", "a.high")]), UNGATED_RISK, actions=False) == []


@pytest.mark.parametrize(
    "radius",
    ["5", "{{ config.isolationType }}", "{{ config.undeclaredLimit }}", "{{ inputs.countLimit }}"],
)
def test_a_blast_radius_is_a_declared_configured_limit(radius: str) -> None:
    properties: JsonObject = {
        "isolationType": {"enum": ["Full"]},
        "devicesLimit": {"type": "integer", "minimum": 1, "maximum": 5},
    }
    good = playbook(
        [action("act", "a.low", blastRadius="{{ config.devicesLimit }}")],
        configuration=config(properties),
    )
    assert found(good, BLAST_RADIUS) == []
    bad = playbook([action("act", "a.low", blastRadius=radius)], configuration=config(properties))
    assert found(bad, BLAST_RADIUS) == ["steps[0].blastRadius"]


def test_the_blast_radius_rule_mirrors_a_load_refusal_so_no_waiver_lifts_it() -> None:
    assert not KNOTS_RULES.rule(BLAST_RADIUS).waivable


def reach(when: JsonObject, **extra: Json) -> list[str]:
    then: list[Json] = [action("yes", "a.low")]
    otherwise: list[Json] = [action("no", "a.low")]
    steps: list[Json] = [
        action("first", "a.low", continueOnFailure=True),
        condition("c", when, then, otherwise),
    ]
    return found(playbook(steps, **extra), UNREACHABLE)


def test_a_ticket_type_outside_applies_to_never_runs_its_branch() -> None:
    assert reach({"var": "ticket.type", "op": "equals", "value": "leaver"}) == ["steps[1].then[0]"]
    assert reach({"var": "ticket.type", "op": "equals", "value": "incident"}) == [
        "steps[1].otherwise[0]"
    ]
    two: list[Json] = ["incident", "threat_hunt"]
    assert reach({"var": "ticket.type", "op": "equals", "value": "incident"}, appliesTo=two) == []


def test_a_configuration_value_outside_its_enum() -> None:
    enum = config({"mode": {"enum": ["Full", "Selective"]}})
    when: JsonObject = {"var": "config.mode", "op": "in", "value": ["Partial"]}
    assert reach(when, configuration=enum) == ["steps[1].then[0]"]
    optional = config({"mode": {"enum": ["Full"]}}, required=[])
    when = {"var": "config.mode", "op": "equals", "value": "Full"}
    assert reach(when, configuration=optional) == []


def test_step_statuses_a_later_condition_can_read() -> None:
    assert reach({"var": "steps.first.status", "op": "equals", "value": "failed"}) == []
    assert reach({"var": "steps.first.status", "op": "equals", "value": "rejected"}) == [
        "steps[1].then[0]"
    ]
    steps: list[Json] = [
        action("first", "a.low"),
        condition("c", {"var": "steps.first.status", "op": "equals", "value": "failed"}, [], []),
    ]
    assert isinstance(steps[1], dict)
    steps[1]["then"] = [action("yes", "a.low")]
    assert found(playbook(steps), UNREACHABLE) == ["steps[1].then[0]"]


def test_a_condition_on_a_conditions_status_or_an_empty_list() -> None:
    inner = condition("inner", {"var": "inputs.x", "op": "not_empty"}, [action("a", "a.low")], [])
    outer = condition(
        "outer", {"var": "steps.inner.status", "op": "equals", "value": "succeeded"}, [], []
    )
    assert isinstance(outer, dict)
    outer["then"] = [action("b", "a.low")]
    inputs: Json = [{"name": "x", "title": "X", "type": "string_list", "required": False}]
    assert found(playbook([inner, outer], inputs=inputs), UNREACHABLE) == ["steps[1].then[0]"]
    assert reach({"var": "inputs.x", "op": "in", "value": []}, inputs=inputs) == [
        "steps[1].then[0]"
    ]
    assert reach({"var": "inputs.x", "op": "not_empty"}, inputs=inputs) == []


def test_an_input_or_value_no_step_uses() -> None:
    inputs: Json = [
        {"name": "deviceId", "title": "Device", "type": "entity_id"},
        {"name": "reason", "title": "Reason", "type": "string"},
    ]
    properties: JsonObject = {
        "approvalFromRisk": {"enum": ["high"]},
        "excludedServiceTiers": {"type": "array", "items": {"enum": ["tier0"]}},
        "mode": {"enum": ["Full"]},
        "spare": {"enum": ["x"]},
    }
    steps: list[Json] = [
        action("act", "a.low", params={"deviceIds": ["{{ inputs.deviceId }}"]}),
        condition("c", {"var": "config.mode", "op": "equals", "value": "Full"}, [], []),
    ]
    assert isinstance(steps[1], dict)
    steps[1]["then"] = [action("b", "a.low")]
    document = playbook(steps, inputs=inputs, configuration=config(properties))
    assert found(document, UNUSED) == ["inputs[1]", "configuration.schema.properties[3]"]
    assert KNOTS_RULES.rule(UNUSED).severity.value == "warning"


def branchy() -> JsonObject:
    inputs: Json = [{"name": "more", "title": "More", "type": "entity_ids", "required": False}]
    steps: list[Json] = [
        condition(
            "c",
            {"var": "inputs.more", "op": "not_empty"},
            [action("yes", "a.low", params={"ids": "{{ inputs.more }}"})],
            [action("no", "a.low")],
        )
    ]
    return playbook(steps, inputs=inputs)


def suite(*inputs: JsonObject) -> tuple[Json, ...]:
    cases: list[Json] = [
        {"id": f"case-{n}", "playbookId": "sample", "preview": {"inputs": dict(i)}}
        for n, i in enumerate(inputs)
    ]
    return ({"suite": "s", "cases": cases},)


def test_every_branch_needs_a_case_that_runs_it() -> None:
    assert found(branchy(), UNTESTED_BRANCH, scenarios=None) == []
    assert found(branchy(), UNTESTED_BRANCH, scenarios=()) == [
        "steps[0].then[0]",
        "steps[0].otherwise[0]",
    ]
    assert found(branchy(), UNTESTED_BRANCH, scenarios=suite({})) == ["steps[0].then[0]"]
    both = suite({}, {"more": ["device:laptop-zh-0413"]})
    assert found(branchy(), UNTESTED_BRANCH, scenarios=both) == []


def test_a_case_of_another_playbook_or_an_unknown_value_covers_nothing() -> None:
    other: tuple[Json, ...] = (
        {"cases": [{"playbookId": "other", "preview": {"inputs": {"more": ["x"]}}}]},
    )
    assert len(found(branchy(), UNTESTED_BRANCH, scenarios=other)) == 2
    document = branchy()
    steps = document["steps"]
    assert isinstance(steps, list)
    assert isinstance(steps[0], dict)
    steps[0]["when"] = {"var": "ticket.priority", "op": "equals", "value": "high"}
    assert len(found(document, UNTESTED_BRANCH, scenarios=suite({}))) == 2


def test_the_dry_run_rule_is_guaranteed_by_design_and_has_no_check() -> None:
    [designed] = KNOTS_RULES.designed
    assert designed.id == DRY_RUN
    assert DRY_RUN not in {r.id for r in KNOTS_RULES.rules}
    assert designed.proven_by == "apps/worker/tests/playbooks/test_lint.py"


def rule(**changes: Json) -> JsonObject:
    base: JsonObject = {
        "title": "Sample",
        "id": "vs-sample-0001",
        "level": "high",
        "logsource": {"product": "defender-endpoint"},
        "detection": {"selection": {"actionType": "FileCreated"}, "condition": "selection"},
        "tags": ["attack.t1553.005"],
    }
    base.update(changes)
    return base


TESTED: tuple[Json, ...] = ({"expect": {"decisions": [{"ruleIds": ["vs-sample-0001"]}]}},)


def rule_findings(document: Json, scenarios: tuple[Json, ...] | None = TESTED) -> list[str]:
    content = detection_rule_content(document, LintContext(scenarios=scenarios))
    return [f"{f.rule_id}@{f.location.key()}" for f in lint(content)]


def test_a_detection_rule_needs_a_level_of_the_five() -> None:
    assert rule_findings(rule(level="urgent")) == [f"{NO_LEVEL}@level"]
    assert rule_findings(rule()) == []


def test_a_tactic_tag_alone_is_not_an_attack_technique() -> None:
    assert rule_findings(rule(tags=["attack.defense_evasion"])) == [f"{NO_TECHNIQUE}@tags"]
    assert rule_findings(rule(tags=["attack.t1078"])) == []


def test_a_rule_is_tested_only_by_a_scenario_that_names_it() -> None:
    assert rule_findings(rule(), scenarios=None) == []
    assert rule_findings(rule(), scenarios=()) == [f"{NO_TEST}@id"]
    other: tuple[Json, ...] = ({"expect": {"decisions": [{"ruleIds": ["vs-other"]}]}},)
    assert rule_findings(rule(), scenarios=other) == [f"{NO_TEST}@id"]


def test_a_bare_wildcard_in_a_value_or_a_list_or_a_list_of_maps() -> None:
    selections: list[Json] = [{"user": "*"}, {"user": ["alice", "*"]}, [{"a": "x"}, {"b": "*"}]]
    for selection in selections:
        detection: Json = {"selection": selection, "condition": "selection"}
        assert rule_findings(rule(detection=detection)) == [f"{BARE_WILDCARD}@detection"]
    contains: Json = {"selection": {"cmd|contains": "*.ps1"}, "condition": "selection"}
    assert rule_findings(rule(detection=contains)) == []
    assert KNOTS_RULES.rule(BARE_WILDCARD).severity.value == "warning"


def test_the_rules_of_a_notebook_parameter_are_located_in_their_cell() -> None:
    content = notebook_bytes_content(DECIDE.read_bytes(), DECIDE.stem)
    assert content.notebook is not None
    cell = content.notebook.parameters_cell
    assert cell is not None
    defaults = content.notebook.parameter_defaults()
    rules = defaults["rules"]
    assert isinstance(rules, list)
    assert isinstance(rules[1], dict)
    del rules[1]["level"]
    with_rules = json.loads(DECIDE.read_text(encoding="utf-8"))
    for raw in with_rules["cells"]:
        if "parameters" in raw["metadata"].get("tags", []):
            raw["source"] = f"rules = {rules!r}\n"
    findings = lint_notebook_bytes(json.dumps(with_rules).encode(), DECIDE.stem)
    [missing] = [f for f in findings if f.rule_id == NO_LEVEL]
    assert missing.location.key() == f"cell{cell.index}:rules[1].level"
    assert "rules[1]" in missing.message


def test_the_mirror_compares_the_cell_with_the_files() -> None:
    notebook = notebook_bytes_content((FLOW / "flow.ipynb").read_bytes())
    files = tuple(parse(p.read_bytes()) for p in sorted((FLOW / "rules").glob("*.yaml")))
    clean = lint(with_context(notebook, LintContext(rule_files=files)))
    assert [f for f in clean if f.rule_id == MIRROR] == []
    changed = lint(with_context(notebook, LintContext(rule_files=files[:2])))
    assert [f.location.path for f in changed if f.rule_id == MIRROR] == ["rules"]
    assert lint(with_context(notebook, LintContext(rule_files=None))) == []


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("a: &x 1\nb: *x\n", "anchor or alias on line 1"),
        ("a: !!python/name:os.system 1\n", "tag on line 1"),
        ("a: 1\na: 2\n", "used twice on line 2"),
        ("a: [1\n", "not valid YAML"),
        ("a: 2026-11-23\n", "not JSON"),
    ],
)
def test_the_front_end_refuses_what_the_playbook_loader_refuses(text: str, reason: str) -> None:
    with pytest.raises(YamlRefusedError, match=reason):
        parse(text.encode())
    [finding] = lint(yaml_content(ContentKind.PLAYBOOK, text.encode()))
    assert finding.rule_id == YAML_UNREADABLE
    assert not finding.waivable


def test_the_front_end_limits_size_encoding_and_shape() -> None:
    with pytest.raises(YamlRefusedError, match="larger than"):
        parse(b"a: " + b"x" * MAX_YAML_BYTES)
    with pytest.raises(YamlRefusedError, match="UTF-8"):
        parse(b"a: \xff\n")
    [finding] = lint(yaml_content(ContentKind.DETECTION_RULE, b"- a\n- b\n"))
    assert finding.message == "the YAML is not a mapping"


PLANT = "fake-token-0123456789"
IP = "203.0.113.47"
DOMAIN = "c2.evil.example"
PLANTED = (PLANT, IP, DOMAIN)


def test_no_finding_quotes_a_value_of_a_playbook_or_a_rule() -> None:
    document = playbook(
        [
            action(
                PLANT,
                "a.high",
                params={"ip": IP},
                blastRadius=DOMAIN,
                title=PLANT,
            ),
            condition(
                "c",
                {"var": "ticket.type", "op": "equals", "value": DOMAIN},
                [action("yes", "a.low", params={"t": PLANT})],
                [],
            ),
            condition(
                "d",
                {"var": "inputs.c2Host", "op": "equals", "value": IP},
                [action("maybe", "a.low", params={"t": DOMAIN})],
                [],
            ),
        ],
        inputs=[{"name": "c2Host", "title": IP, "type": "string", "default": DOMAIN}],
        configuration=config({"c2Limit": {"enum": [IP]}}),
    )
    detection = rule(
        id=PLANT,
        title=IP,
        level=DOMAIN,
        tags=[IP],
        detection={"selection": {"host": [DOMAIN, "*"], "ip": IP}, "condition": "selection"},
    )
    findings: list[Finding] = [
        *lint(playbook_content(document, LintContext(actions=ACTIONS, scenarios=()))),
        *lint(detection_rule_content(detection, LintContext(scenarios=()))),
        *lint(yaml_content(ContentKind.PLAYBOOK, f"{PLANT}: 1\n{PLANT}: {IP}\n".encode())),
    ]
    assert {f.rule_id for f in findings} >= {
        UNGATED_RISK,
        BLAST_RADIUS,
        UNREACHABLE,
        UNUSED,
        UNTESTED_BRANCH,
        NO_LEVEL,
        NO_TECHNIQUE,
        NO_TEST,
        BARE_WILDCARD,
        YAML_UNREADABLE,
    }
    for finding in findings:
        text = json.dumps(finding.to_json())
        assert not [value for value in PLANTED if value in text], finding.rule_id


def test_the_shipped_detection_content_is_clean(capsys: pytest.CaptureFixture[str]) -> None:
    rules = sorted(str(p) for p in (FLOW / "rules").glob("*.yaml"))
    assert run(["check", str(FLOW), str(DECIDE), *rules]) == 0
    summary = f"vs-lint: {2 + len(rules)} file(s), 0 blocking, 0 warning(s)\n"
    assert capsys.readouterr().out == summary


def test_the_shipped_playbooks_pass(capsys: pytest.CaptureFixture[str]) -> None:
    books = sorted(LIBRARY.glob("*.yaml"))
    assert run(["check", *map(str, books), "--scenarios", str(SUITE)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    assert "needs the action catalog" in lines[0]
    assert lines[1] == f"vs-lint: {len(books)} file(s), 0 blocking, 0 warning(s)"


def test_a_changed_rule_file_is_a_mirror_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "simple-detection"
    shutil.copytree(FLOW, folder)
    first = sorted((folder / "rules").glob("*.yaml"))[0]
    first.write_text(first.read_text(encoding="utf-8").replace("level: high", "level: low"))
    assert run(["check", str(folder), str(first)]) == 1
    out = capsys.readouterr().out
    assert f"{MIRROR} blocking The rules parameter and rules/*.yaml differ" in out
    assert "vibesoar_worker.detection.flow_rules" in out


def test_a_rule_file_without_scenarios_beside_it_has_no_test(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "rules"
    folder.mkdir()
    path = folder / "rule.yaml"
    path.write_text(json.dumps(rule()), encoding="utf-8")
    assert run(["check", str(path)]) == 1
    assert f"{NO_TEST} blocking" in capsys.readouterr().out


def test_yaml_that_is_neither_a_playbook_nor_a_rule(tmp_path: Path) -> None:
    notes = tmp_path / "notes.yaml"
    notes.write_text("a: 1\n", encoding="utf-8")
    assert run(["check", str(notes)]) == 2
    listed = tmp_path / "list.yaml"
    listed.write_text("- 1\n", encoding="utf-8")
    assert run(["check", str(listed)]) == 1


def test_scenarios_must_name_a_folder(tmp_path: Path) -> None:
    book = sorted(LIBRARY.glob("*.yaml"))[0]
    assert run(["check", str(book), "--scenarios", str(tmp_path / "missing")]) == 2
