"""The scenarios check after the security review (LR-15): one scenario is not enough."""

from datetime import UTC, datetime

from vibesoar_contracts.content_tests import ScenarioEnvironment, ScenarioRunStatus
from vibesoar_policy import ContentTestFacts, Reason, ScenarioFacts, ScenarioRunFacts
from vibesoar_policy.content_tests import MIN_SCENARIOS, scenario_check

COMMIT = "a" * 40
SHA = "e" * 64
T0 = datetime(2026, 10, 31, 9, tzinfo=UTC)


def passed(scenario_id: str) -> ScenarioRunFacts:
    return ScenarioRunFacts(
        scenario_id=scenario_id,
        scenario_sha256=SHA,
        commit_sha=COMMIT,
        environment=ScenarioEnvironment.TEST,
        status=ScenarioRunStatus.PASSED,
        started_at=T0,
    )


def facts(*scenario_ids: str) -> ContentTestFacts:
    return ContentTestFacts(
        version=2,
        scenarios=tuple(ScenarioFacts(i, SHA) for i in scenario_ids),
        scenario_runs=tuple(passed(i) for i in scenario_ids),
        prod_version=1,
    )


def test_a_version_needs_at_least_two_scenarios() -> None:
    """Before the fix one passing scenario passed the check: an author could drop every
    other scenario and keep a trivial one."""
    assert MIN_SCENARIOS == 2
    check = scenario_check(facts("trivial"), COMMIT)
    assert (check.refusal, check.scenario_ids_passed) == (Reason.SCENARIOS_MISSING, ("trivial",))
    assert scenario_check(facts("positive", "edge-case"), COMMIT).passed


def test_the_same_scenario_twice_counts_once() -> None:
    doubled = ContentTestFacts(
        version=2,
        scenarios=(ScenarioFacts("info", SHA), ScenarioFacts("info", SHA)),
        scenario_runs=(passed("info"),),
    )
    assert scenario_check(doubled, COMMIT).refusal is Reason.SCENARIOS_MISSING
