"""The loaded version as consumers read it, and the reporting clocks in flight (FT-050)."""

from datetime import UTC, datetime, timedelta

import pytest
from compliance_helpers import FINMA_INITIAL, compiled_with

from vibesoar_compliance import Anchors, SubmissionTime, compute_deadlines
from vibesoar_compliance.config.active import active_compliance
from vibesoar_compliance.config.compiler import compile_baseline
from vibesoar_compliance.config.in_flight import in_flight_deadlines
from vibesoar_compliance.documents import RegimeDocument
from vibesoar_contracts.compliance import ComputedDeadline
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_policy.config.domains import DomainMismatchError, spec_for

DISCOVERED = datetime(2026, 11, 2, 7, 0, tzinfo=UTC)
ANCHORS = Anchors(discovered_at=DISCOVERED)


def _finma(hours: int) -> RegimeDocument:
    return compiled_with(
        "regime-finma", FINMA_INITIAL, f"- {{ anchor: discovered, amount: {hours}, unit: hours }}"
    ).regimes["finma"]


def _due(deadlines: list[ComputedDeadline], rule: str) -> datetime | None:
    return next(d.due_at for d in deadlines if d.rule_id == rule)


def test_nothing_is_active_until_a_process_binds_a_version() -> None:
    spec = spec_for(ConfigDomainId.COMPLIANCE)
    assert active_compliance() is None
    changed = compiled_with("regime-finma", FINMA_INITIAL, FINMA_INITIAL.replace("24", "12"))
    with spec.bind(changed):
        active = active_compliance()
        assert active is changed
        assert active.catalog().regimes["finma"] == changed.regimes["finma"]
    assert active_compliance() is None


def test_the_spec_round_trips_the_stored_value_and_refuses_another_domain() -> None:
    spec = spec_for(ConfigDomainId.COMPLIANCE)
    base = spec.baseline()
    assert spec.load(base.to_json()).sha256() == base.sha256()
    assert spec.guardrails(base).passed
    with pytest.raises(DomainMismatchError):
        spec.guardrails(spec_for(ConfigDomainId.SLA).baseline())


def test_the_spec_runs_the_suite_of_the_content() -> None:
    from pathlib import Path

    tests = Path(__file__).resolve().parents[3] / "config" / "compliance" / "tests"
    spec = spec_for(ConfigDomainId.COMPLIANCE)
    suites = spec.load_suites({p.stem: p.read_bytes() for p in tests.glob("*.yaml")})
    run = spec.run_suites(spec.baseline(), suites)
    assert run.passed
    assert run.cases_total == 22
    assert spec.compare_suites(suites, suites).removed_case_ids == ()


def test_without_an_earlier_version_the_current_one_decides() -> None:
    current = compile_baseline().regimes["finma"]
    assert in_flight_deadlines(None, current, ANCHORS) == compute_deadlines(current, ANCHORS)
    assert in_flight_deadlines(current, current, ANCHORS) == compute_deadlines(current, ANCHORS)


def test_a_longer_deadline_never_moves_a_running_clock_later() -> None:
    started = compile_baseline().regimes["finma"]
    later = _finma(48)
    deadlines = in_flight_deadlines(started, later, ANCHORS)
    assert _due(deadlines, "initial") == DISCOVERED + timedelta(hours=24)
    fresh = compute_deadlines(later, ANCHORS)
    assert _due(fresh, "initial") == DISCOVERED + timedelta(hours=48), "a new obligation"


def test_a_shorter_reading_of_the_law_applies_to_running_clocks() -> None:
    started = compile_baseline().regimes["finma"]
    corrected = _finma(12)
    deadlines = in_flight_deadlines(started, corrected, ANCHORS)
    assert _due(deadlines, "initial") == DISCOVERED + timedelta(hours=12)
    assert _due(deadlines, "full") == DISCOVERED + timedelta(hours=72), "unchanged"


def test_a_rule_only_the_earlier_version_had_keeps_running() -> None:
    base = compile_baseline().regimes["ch-isg"]
    regime = base.regime.model_copy(update={"deadlines": base.regime.deadlines[:1]})
    without = base.model_copy(update={"regime": regime})
    anchors = Anchors(
        discovered_at=DISCOVERED,
        submissions=[SubmissionTime("initial", DISCOVERED + timedelta(hours=3))],
    )
    deadlines = in_flight_deadlines(base, without, anchors)
    assert [d.rule_id for d in deadlines] == ["initial", "completion"]
    assert _due(deadlines, "completion") == DISCOVERED + timedelta(days=14, hours=3)
    added = in_flight_deadlines(without, base, anchors)
    assert [d.rule_id for d in added] == ["initial", "completion"], "a correction runs at once"
