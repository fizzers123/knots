"""The scenarios check of decision flows (SIMPLE S3, SM-001): passing scenarios must also
prove at least two different outcomes, so a flow that always answers the same thing
cannot pass two scenarios that expect that one thing."""

from datetime import UTC, datetime

from vibesoar_contracts.content_tests import ScenarioEnvironment, ScenarioRunStatus
from vibesoar_policy import ContentTestFacts, Reason, ScenarioFacts, ScenarioRunFacts
from vibesoar_policy.content_tests import MIN_DECISION_OUTCOMES, scenario_check

COMMIT = "a" * 40
SHA = "e" * 64
T0 = datetime(2026, 10, 31, 9, tzinfo=UTC)


def facts(*scenario_ids: str) -> ContentTestFacts:
    return ContentTestFacts(
        version=2,
        scenarios=tuple(ScenarioFacts(i, SHA) for i in scenario_ids),
        scenario_runs=tuple(
            ScenarioRunFacts(
                scenario_id=i,
                scenario_sha256=SHA,
                commit_sha=COMMIT,
                environment=ScenarioEnvironment.TEST,
                status=ScenarioRunStatus.PASSED,
                started_at=T0,
            )
            for i in scenario_ids
        ),
        prod_version=1,
    )


def test_a_decision_flow_needs_two_different_outcomes() -> None:
    content = facts("quiet", "loud")
    same = frozenset({"decided/low_risk/-/-/20/-"})
    assert MIN_DECISION_OUTCOMES == 2
    assert scenario_check(content, COMMIT, same).refusal is Reason.SCENARIOS_MISSING
    assert scenario_check(content, COMMIT, frozenset()).refusal is Reason.SCENARIOS_MISSING
    different = same | {"decided/review/-/60/-/-"}
    assert scenario_check(content, COMMIT, different).refusal is None


def test_a_data_flow_is_not_asked_for_outcomes() -> None:
    assert scenario_check(facts("a", "b"), COMMIT, None).refusal is None


def test_one_scenario_is_still_too_few() -> None:
    """One scenario only is refused (LR-15)."""
    content = facts("quiet")
    found = scenario_check(content, COMMIT, frozenset({"x", "y"}))
    assert found.refusal is Reason.SCENARIOS_MISSING
