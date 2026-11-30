"""SM-001: decision records in the SDK, the notebook metadata of decision flows and
decision-flow scenarios."""

import json
from pathlib import Path

import pytest
from knots import FlowError
from knots.decisions import RecordError, check_point, validate_record
from knots.notebook import Notebook, NotebookError
from knots.protocol import RecordKind
from knots.scenario import FolderSource, Observed, ObservedDecision, check, load_scenarios
from knots.testing import Flow, Lookups, decision_item

from vibesoar_contracts.content_tests import ScenarioFailureReason
from vibesoar_contracts.flows import DecisionPoint

ROOT = Path(__file__).resolve().parents[3]


def write(tmp_path: Path, *cells: str, meta: dict[str, object] | None = None) -> Path:
    raw = [{"cell_type": "code", "source": c, "metadata": {}, "outputs": []} for c in cells]
    path = tmp_path / "flow.ipynb"
    document = {"cells": raw, "metadata": {"knots": meta} if meta else {}, "nbformat": 4}
    path.write_text(json.dumps(document))
    return path


ALL = """
import knots
for item in knots.batch():
    subject = str(item["subject"])
    if subject.startswith("user:"):
        knots.emit_score(subject, 10, [
            {"name": "failed_sign_ins", "weight": 10.0, "value": 2.0, "points": 10.0}
        ])
    elif subject.startswith("ticket:"):
        knots.emit_assessment(subject, "review", "high", [
            {"kind": "overlap", "severity": "medium", "messageKey": "firewall.finding.overlap",
             "fields": {"rule": "firewall_rule:fw-zh-01-88"}}
        ])
    elif subject.startswith("mail:"):
        knots.emit_verdict(subject, "clean")
    else:
        knots.emit_detection("c2-beacon", {"severity": "high", "title": "C2"}, subject=subject)
        knots.emit_detection("dns-tunnel", {"severity": "low", "title": "DNS"}, subject=subject)
"""


def test_every_decision_record_is_emitted_and_validated(tmp_path: Path) -> None:
    flow = Flow.load(write(tmp_path, ALL))
    result = flow.run(
        [
            decision_item("user:a", number=1),
            decision_item("ticket:FW-CHG-48250", number=2),
            decision_item("mail:m-1", number=3),
            decision_item("signal:s-1", number=4),
        ]
    )
    assert [s["score"] for s in result.scores] == [10]
    assert [a["riskClass"] for a in result.assessments] == ["high"]
    assert [v["verdict"] for v in result.verdicts] == ["clean"]
    assert [d["ruleId"] for d in result.detections] == ["c2-beacon", "dns-tunnel"]
    found = result.decision_for("ticket:FW-CHG-48250")
    assert found is not None
    assert found["verdict"] == "review"
    assert result.decision_for("user:nobody") is None


@pytest.mark.parametrize(
    ("code", "named"),
    [
        (
            'knots.emit_score("user:a", 50, [{"name": "xx", "weight": 10.0, "value": 1.0, '
            '"points": 10.0}])',
            "(root)",
        ),
        (
            'knots.emit_score("user:a", 10, [{"name": "xx", "weight": 10.0, "value": 1.0, '
            '"points": 10.0, "note": "secret-value"}])',
            "factors.0.note",
        ),
        (
            'knots.emit_verdict("user:a", "clean", [{"kind": "xx", "severity": "low", '
            '"messageKey": "Free text here"}])',
            "findings.0.messageKey",
        ),
        ('knots.emit_assessment("user:b", "review", "high")', "subject"),
        (
            'knots.emit_score("user:a", 0, [{"name": "xx", "weight": 1.0, "value": 0.0, '
            '"points": 0.0}])\nknots.emit_score("user:a", 0, [{"name": "xx", "weight": 1.0, '
            '"value": 0.0, "points": 0.0}])',
            "second record",
        ),
    ],
    ids=["unexplained-score", "unknown-field", "free-text", "foreign-subject", "twice"],
)
def test_a_broken_record_fails_the_test_naming_fields_never_values(
    tmp_path: Path, code: str, named: str
) -> None:
    flow = Flow.load(write(tmp_path, "import knots\n" + code))
    with pytest.raises(FlowError) as raised:
        flow.run([decision_item("user:a")])
    assert named in str(raised.value)
    assert "secret-value" not in str(raised.value)
    assert "Free text" not in str(raised.value)


def test_decision_lookups_answer_from_the_fakes(tmp_path: Path) -> None:
    code = """
import knots
for item in knots.batch():
    rules = knots.lookup_rulebase("device:fw-zh-01")
    groups = knots.lookup_entitlements(str(item["subject"]))
    points = float(len(rules) + len(groups))
    knots.emit_score(str(item["subject"]), int(points), [
        {"name": "xx", "weight": 100.0, "value": points, "points": points}
    ])
"""
    lookups = Lookups(
        rulebase={"device:fw-zh-01": [{"id": "firewall_rule:fw-zh-01-88"}]},
        entitlements={"user:a": [{"id": "group:gg-finance", "kind": "group"}] * 2},
    )
    result = Flow.load(write(tmp_path, code)).run([decision_item("user:a")], lookups=lookups)
    assert result.scores[0]["score"] == 3


def test_validation_and_point_rules_name_fields() -> None:
    record = validate_record(
        RecordKind.VERDICT, {"subject": "mail:m-1", "verdict": "malicious", "findings": []}
    )
    check_point(DecisionPoint.PHISHING_TRIAGE, record)
    with pytest.raises(RecordError) as raised:
        check_point(DecisionPoint.SAMPLE_SCORE, record)
    assert raised.value.fields == ("(kind)",)
    with pytest.raises(RecordError) as raised:
        validate_record(RecordKind.SCORE, {"subject": "user:a", "score": float("nan")})
    assert raised.value.fields == ("(root)",)
    with pytest.raises(ValueError, match="not a decision record"):
        validate_record(RecordKind.SIGNAL, {})


def test_decision_flows_name_their_point_and_may_not_import_platform_code() -> None:
    def meta(**knots: object) -> Notebook:
        return Notebook.parse(
            json.dumps({"cells": [], "metadata": {"knots": knots}, "nbformat": 4}).encode()
        )

    found = meta(name="x", stage="score", decisionPoint="sample_score").flow_meta()
    assert (found.stage, found.decision_point) == ("score", "sample_score")
    for broken in (
        {"name": "xx", "stage": "score"},
        {"name": "xx", "stage": "normalise", "decisionPoint": "sample_score"},
        {"name": "xx", "stage": "assess", "decisionPoint": "identity_sod", "sourceId": "portal"},
    ):
        with pytest.raises(NotebookError, match="decisionPoint"):
            meta(**broken).flow_meta()
    sneaky = Notebook.parse(
        json.dumps(
            {
                "cells": [
                    {"cell_type": "code", "source": "import knots.decisions", "metadata": {}}
                ],
                "metadata": {},
                "nbformat": 4,
            }
        ).encode()
    )
    assert sneaky.lint() == ["cell 0: line 1: import outside the allowed modules"]


def test_the_sample_flows_scenarios_load_and_are_checked_by_field_name() -> None:
    loaded = load_scenarios(FolderSource(ROOT), "flows", flow_id="simple-sample-score")
    assert [s.scenario.id for s in loaded] == [
        "privileged-user-abroad-is-reviewed",
        "quiet-user-scores-low",
    ]
    scenario = loaded[0].scenario
    assert len(scenario.outcomes) == 2
    expect = scenario.expect
    good = Observed(
        decisions=(
            ObservedDecision(
                "user:sample-admin",
                "decided",
                "review",
                None,
                84,
                (),
                ("failed_sign_ins", "new_countries", "privileged"),
            ),
            ObservedDecision(
                "user:sample-colleague", "decided", "low_risk", None, 4, (), ("failed_sign_ins",)
            ),
        )
    )
    assert check(expect, good) == []
    wrong = Observed(
        decisions=(ObservedDecision("user:sample-admin", "fallback", "low_risk", None, 20),)
    )
    failures = {f.expectation_id: f for f in check(expect, wrong)}
    assert failures["privileged-abroad"].fields == ["status", "verdict", "score", "factors"]
    assert failures["colleague-stays-low"].reason is ScenarioFailureReason.MISSING
