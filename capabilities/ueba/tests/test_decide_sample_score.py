"""KNOTS Simple sample score: synthetic users only."""

from pathlib import Path

import pytest
from knots import FlowError
from knots.testing import Flow, decision_item

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "decide-sample-score.ipynb")


def test_a_quiet_user_scores_low() -> None:
    item = decision_item("user:sample-quiet", {"failedSignIns": 1, "newCountries": 0})
    score = FLOW.run([item]).decision_for("user:sample-quiet")
    assert score is not None
    assert score["score"] == 4
    assert score["verdict"] == "low_risk"
    factors = score["factors"]
    assert isinstance(factors, list)
    assert [f["name"] for f in factors if isinstance(f, dict)] == [
        "failed_sign_ins",
        "new_countries",
        "privileged",
    ]


def test_a_busy_privileged_user_is_capped_and_reviewed() -> None:
    item = decision_item(
        "user:sample-busy", {"failedSignIns": 30, "newCountries": 3, "privileged": True}
    )
    score = FLOW.run([item]).decision_for("user:sample-busy")
    assert score is not None
    assert score["score"] == 100
    assert score["verdict"] == "review"


def test_broken_context_values_count_as_nothing() -> None:
    items = [
        decision_item("user:sample-odd", {"failedSignIns": "7", "newCountries": -2}, number=1),
        decision_item("user:sample-none", number=2),
        {**decision_item("user:sample-raw", number=3), "context": "not an object"},
    ]
    result = FLOW.run(items)
    assert [s["score"] for s in result.scores] == [0, 0, 0]


def test_the_threshold_is_a_parameter() -> None:
    item = decision_item("user:sample-mid", {"newCountries": 2})
    result = FLOW.run([item], parameters={"review_threshold": 40})
    score = result.decision_for("user:sample-mid")
    assert score is not None
    assert (score["score"], score["verdict"]) == (40, "review")


def test_a_record_for_a_subject_outside_the_batch_is_refused() -> None:
    with pytest.raises(FlowError, match="subject"):
        FLOW.run([{**decision_item("user:sample-x"), "subject": 7}])
