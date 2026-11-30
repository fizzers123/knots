"""The bank's compliance suite (``config/compliance/tests``) passes on version 1, and fails
by case id when a deadline or a control changes (FT-050)."""

from pathlib import Path

import pytest
from compliance_helpers import FINMA_INITIAL, compiled_with

from vibesoar_compliance.config import suite
from vibesoar_compliance.config.compiler import compile_baseline
from vibesoar_policy.config.refusals import ConfigRefusedError, RefusalReason

ROOT = Path(__file__).resolve().parents[3]
TESTS = ROOT / "config" / "compliance" / "tests"


def _files() -> dict[str, bytes]:
    return {p.stem: p.read_bytes() for p in sorted(TESTS.glob("*.yaml"))}


def _suites() -> tuple[suite.ComplianceSuite, ...]:
    return suite.load_suites(_files())


def test_the_suite_passes_on_version_1() -> None:
    result = suite.run_suites(compile_baseline(), _suites())
    assert result.passed, result.failures
    assert result.cases_total == 22
    pinned = suite.run_suites(compile_baseline(), _suites(), pinned_only=True)
    assert pinned.passed
    assert pinned.cases_total == 10


def test_a_longer_finma_deadline_fails_its_cases() -> None:
    longer = compiled_with(
        "regime-finma", FINMA_INITIAL, "- { anchor: discovered, amount: 48, unit: hours }"
    )
    result = suite.run_suites(longer, _suites())
    assert {(f.case_id, f.reason) for f in result.failures} == {
        ("finma-initial-24h-after-discovery", suite.DUE_DIFFERS),
        ("finma-initial-runs-over-the-weekend", suite.DUE_DIFFERS),
    }


def test_a_shorter_deadline_fails_too_the_cases_are_exact() -> None:
    shorter = compiled_with(
        "regime-finma", FINMA_INITIAL, "- { anchor: discovered, amount: 12, unit: hours }"
    )
    failed = suite.run_suites(shorter, _suites()).failed_case_ids
    assert "finma-initial-24h-after-discovery" in failed


def test_no_weekend_extension_any_more_fails_the_dora_cases() -> None:
    changed = compiled_with(
        "regime-dora", "extendOverWeekends: true", "extendOverWeekends: false", count=2
    )
    failed = set(suite.run_suites(changed, _suites()).failed_case_ids)
    assert failed == {
        "dora-intermediate-on-a-saturday-moves-to-monday-noon",
        "dora-final-on-christmas-moves-past-the-holidays",
    }


def test_a_removed_capability_and_a_control_out_of_scope_fail_their_cases() -> None:
    changed = compiled_with(
        "framework-nis2-art21", "capabilities: [identity]\n", "outOfScope: true\n"
    )
    result = suite.run_suites(changed, _suites())
    assert {(f.case_id, f.reason) for f in result.failures} == {
        ("nis2-j-multi-factor-authentication", suite.SCOPE_DIFFERS)
    }


def test_a_removed_regime_fails_every_case_of_it() -> None:
    from vibesoar_compliance.config.compiled import CompiledCompliance

    base = compile_baseline()
    without = CompiledCompliance(
        regimes={k: v for k, v in base.regimes.items() if k != "dora"},
        frameworks=base.frameworks,
    )
    result = suite.run_suites(without, _suites())
    assert {f.reason for f in result.failures} == {suite.REGIME_MISSING}
    assert all(f.case_id.startswith("dora-") for f in result.failures)


def test_removed_and_changed_cases_are_found() -> None:
    files = _files()
    text = files["reporting-clocks"].decode()
    text = text.replace('due: "2026-11-05T08:00:00+01:00"', 'due: "2026-11-04T08:00:00+01:00"')
    text = text.replace("finma-initial-runs-over-the-weekend", "renamed-case")
    files["reporting-clocks"] = text.encode()
    found = suite.compare_suites(_suites(), suite.load_suites(files))
    assert found.removed_case_ids == ("finma-initial-runs-over-the-weekend",)
    assert found.changed_case_ids == ("finma-full-72h-after-discovery",)


def test_a_case_id_twice_is_refused() -> None:
    files = _files()
    files["copy"] = files["control-coverage"]
    with pytest.raises(ConfigRefusedError) as caught:
        suite.load_suites(files)
    assert {r.reason for r in caught.value.refusals} == {RefusalReason.DUPLICATE_VALUE}


@pytest.mark.parametrize(
    "case",
    [
        "{ id: both, regime: finma, framework: nis2-art21, control: x }",
        "{ id: no-due, regime: finma, rule: initial, discovered: '2026-11-02T08:00:00Z' }",
        "{ id: naive, regime: finma, rule: initial, discovered: '2026-11-02T08:00:00',"
        " due: '2026-11-03T08:00:00Z' }",
        "{ id: deadline-in-control, framework: nis2-art21, control: x, rule: initial }",
    ],
)
def test_a_malformed_case_is_refused(case: str) -> None:
    raw = f"suite: bad\nwhy: malformed cases\ncases:\n  - {case}\n".encode()
    with pytest.raises(ConfigRefusedError):
        suite.load_suites({"bad": raw})
