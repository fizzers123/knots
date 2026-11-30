"""The scenario format and the expectation check (``knots.scenario``, LV-012)."""

import json
import subprocess
from pathlib import Path

import pytest
from knots.repository import LocalGitRepository
from knots.scenario import (
    FolderSource,
    GitSource,
    Observed,
    ObservedAutomationRun,
    ObservedSection,
    ObservedSignal,
    ObservedWorkItem,
    ScenarioError,
    check,
    load_scenarios,
    section_has_items,
    subject_folder,
)

from vibesoar_contracts.content_tests import ScenarioExpectation, ScenarioFailureReason

ROOT = Path(__file__).resolve().parents[3]

SCENARIO = """
name: Credential stealer
inputs:
  - product: defender-xdr
    kind: alert
    payloadRef: payloads/alert.json
expect:
  signals:
    - id: xdr-alert
      kind: alert
      severity: high
      entityRefs: [device:laptop-zh-0412, ip:203.0.113.47]
      titlePattern: "^Credential"
  workItem: {id: incident, type: incident, priority: high, assignmentGroupId: soc-l1}
  contextSections:
    - {id: endpoint, kind: endpoint}
  automationRuns:
    - {id: isolate, ruleId: isolate-critical-edr, outcome: skipped}
"""
PAYLOAD = {
    "title": "Credential stealer",
    "evidence": [
        {"deviceDnsName": "LAPTOP-ZH-0412.corp.privatbank.example"},
        {"ipAddress": "203.0.113.47"},
    ],
}


def write(root: Path, files: dict[str, str]) -> FolderSource:
    for name, content in files.items():
        target = root / "flows" / "defender-xdr" / "scenarios" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    return FolderSource(root)


def scenario_files(scenario: str = SCENARIO, payload: object = PAYLOAD) -> dict[str, str]:
    return {"stealer.yaml": scenario, "payloads/alert.json": json.dumps(payload)}


def test_a_scenario_gets_its_id_path_and_hash_from_the_file(tmp_path: Path) -> None:
    source = write(tmp_path, scenario_files())
    [loaded] = load_scenarios(source, "flows", flow_id="defender-xdr")
    scenario = loaded.scenario
    assert (scenario.id, scenario.flow_id, scenario.automation_id) == (
        "stealer",
        "defender-xdr",
        None,
    )
    assert scenario.path == "flows/defender-xdr/scenarios/stealer.yaml"
    assert len(scenario.sha256) == 64
    assert loaded.payloads == {"payloads/alert.json": PAYLOAD}


def test_every_shipped_scenario_loads() -> None:
    source = FolderSource(ROOT)
    flows = sorted(p.name for p in (ROOT / "flows").iterdir() if (p / "flow.ipynb").is_file())
    for flow_id in flows:
        assert len(load_scenarios(source, "flows", flow_id=flow_id)) >= 2, flow_id
    for rule in ("isolate-critical-edr", "phishing-purge-reported"):
        assert len(load_scenarios(source, "flows", automation_id=rule)) >= 1, rule


@pytest.mark.parametrize(
    ("files", "message"),
    [
        (scenario_files(SCENARIO + "id: other\n"), "set by KNOTS"),
        (scenario_files("a: &x 1\nb: *x\n"), "aliases"),
        (scenario_files("- just a list\n"), "a mapping"),
        (scenario_files("name: [unclosed\n"), "not valid YAML"),
        (scenario_files(SCENARIO.replace("severity: high", "severity: urgent")), "invalid"),
        (scenario_files(SCENARIO.replace("payloads/alert", "../alert")), "invalid"),
        ({"stealer.yaml": SCENARIO}, "not a file"),
        (scenario_files(payload=[1, 2]), "must be an object"),
        (scenario_files(payload={"title": "no entities"}), "outside its input"),
    ],
)
def test_broken_scenarios_are_refused_without_their_content(
    tmp_path: Path, files: dict[str, str], message: str
) -> None:
    source = write(tmp_path, files)
    with pytest.raises(ScenarioError, match=message) as raised:
        load_scenarios(source, "flows", flow_id="defender-xdr")
    assert "203.0.113.47" not in str(raised.value)


def test_paths_stay_inside_the_subject(tmp_path: Path) -> None:
    source = FolderSource(tmp_path)
    for bad in ("../x", "/etc/passwd", "flows/../x", "flows//x"):
        with pytest.raises(ScenarioError):
            source.read(bad)
    with pytest.raises(ScenarioError):
        subject_folder("flows")
    with pytest.raises(ScenarioError):
        subject_folder("flows", flow_id="automations")
    assert subject_folder("flows", automation_id="rule-1") == "flows/automations/rule-1"
    assert load_scenarios(source, "flows", flow_id="defender-xdr") == []


def test_scenarios_are_read_from_a_commit(tmp_path: Path) -> None:
    write(tmp_path, scenario_files())
    env = {
        "GIT_AUTHOR_NAME": "a",
        "GIT_AUTHOR_EMAIL": "a@x.example",
        "GIT_COMMITTER_NAME": "a",
        "GIT_COMMITTER_EMAIL": "a@x.example",
        "HOME": str(tmp_path),
        "PATH": "/usr/bin:/bin",
    }
    for args in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "x"]):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, env=env)  # noqa: S603, S607 - fixed git argv
    commit = (
        subprocess.run(  # noqa: S603 - fixed git argv
            ["git", "-C", str(tmp_path), "rev-parse", "HEAD"],  # noqa: S607 - git from the test's PATH
            check=True,
            capture_output=True,
            env=env,
        )
        .stdout.decode()
        .strip()
    )
    (tmp_path / "flows" / "defender-xdr" / "scenarios" / "stealer.yaml").write_text("broken: [")
    source = GitSource(LocalGitRepository(tmp_path), commit)
    [loaded] = load_scenarios(source, "flows", flow_id="defender-xdr")
    assert loaded.scenario.name == "Credential stealer"
    with pytest.raises(ScenarioError, match="not found"):
        source.read("flows/defender-xdr/scenarios/none.yaml")


EXPECT = ScenarioExpectation.model_validate(
    {
        "signals": [
            {
                "id": "xdr-alert",
                "kind": "alert",
                "severity": "high",
                "entityRefs": ["device:laptop-zh-0412", "ip:203.0.113.47"],
                "titlePattern": "^Credential",
            },
            {"id": "no-event", "kind": "event", "count": 0},
        ],
        "workItem": {"id": "incident", "type": "incident", "priority": "high"},
        "contextSections": [{"id": "endpoint", "kind": "endpoint"}],
        "automationRuns": [
            {"id": "isolate", "ruleId": "isolate-critical-edr", "outcome": "skipped"}
        ],
    }
)
SIGNAL = ObservedSignal(
    "alert", "high", ("device:laptop-zh-0412", "user:rkeller", "ip:203.0.113.47"), "Credential x"
)
ITEM = ObservedWorkItem(
    "SEC-INC-1", "incident", "high", "soc-l1", sections=(ObservedSection("endpoint", "ok", True),)
)
RUN = ObservedAutomationRun("isolate-critical-edr", "skipped")


def reasons(observed: Observed) -> list[tuple[str, str, list[str]]]:
    return [(f.expectation_id, f.reason.value, f.fields) for f in check(EXPECT, observed)]


def test_matching_effects_pass() -> None:
    assert reasons(Observed((SIGNAL,), (ITEM,), (RUN,))) == []


def test_failures_name_expectations_and_fields_never_values() -> None:
    no_ip = ObservedSignal("alert", "medium", ("device:laptop-zh-0412",), "Other")
    item = ObservedWorkItem(
        "SEC-INC-1",
        "incident",
        "low",
        "soc-l1",
        sections=(ObservedSection("endpoint", "ok", False),),
    )
    found = reasons(
        Observed(
            (no_ip, ObservedSignal("event", "low", (), "e")),
            (item,),
            (ObservedAutomationRun("isolate-critical-edr", "started"),),
        )
    )
    assert found == [
        ("xdr-alert", "mismatch", ["severity", "entityRefs", "title"]),
        ("no-event", "unexpected", []),
        ("incident", "mismatch", ["priority"]),
        ("endpoint", "mismatch", ["data"]),
        ("isolate", "mismatch", ["outcome"]),
    ]


def test_missing_effects_are_missing() -> None:
    assert reasons(Observed()) == [
        ("xdr-alert", "missing", []),
        ("incident", "missing", []),
        ("endpoint", "missing", []),
        ("isolate", "missing", []),
    ]
    two = reasons(Observed((SIGNAL, SIGNAL), (ITEM,), (RUN,)))
    assert two == [("xdr-alert", "mismatch", ["count"])]


def test_no_work_item_and_sections() -> None:
    none = ScenarioExpectation.model_validate({"workItem": {"id": "none", "none": True}})
    [failure] = check(none, Observed(work_items=(ITEM,)))
    assert failure.reason is ScenarioFailureReason.UNEXPECTED
    assert check(none, Observed()) == []
    assert section_has_items({"sources": [1], "notFound": ["x"], "devices": []}) is False
    assert section_has_items({"sources": [], "riskLevel": "high"}) is True
