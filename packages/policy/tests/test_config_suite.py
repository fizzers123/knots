"""CF-011: the access suite format and its runner (ADR 0017 section 3).

``people``, ``resources`` (with ``like``) and ``cases`` with ``id``, ``who``, ``do``,
``on``, ``expect`` (``allow``, ``deny``, ``allow_masked``), an optional ``reason`` and an
optional ``pinned``. The ADR's sample suite passes on the baseline and fails with named
cases on a document without GP-009. Results are case ids and reason codes only.
"""

from dataclasses import replace
from pathlib import Path

import pytest
from config_helpers import GP_009, changed

from vibesoar_contracts.config import AccessExpectation
from vibesoar_policy.config.compiler import compile_baseline, compile_rbac
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, RefusalReason
from vibesoar_policy.config.suite import (
    AccessSuite,
    compare_suites,
    load_suite,
    load_suites,
    run_suites,
)

SUITES = Path(__file__).parent / "config_suites"
R = RefusalReason


def _files() -> dict[str, bytes]:
    return {path.stem: path.read_bytes() for path in sorted(SUITES.glob("*.yaml"))}


def _suites() -> tuple[AccessSuite, ...]:
    return load_suites(_files())


def _without_gp_009() -> dict[str, bytes]:
    return changed("roles", GP_009, "")


def test_the_sample_suites_pass_on_the_baseline() -> None:
    result = run_suites(compile_baseline().policy, _suites())
    assert result.passed, result.failures
    assert result.cases_total == 14
    assert "l1-reads-any-fw-request" in result.passed_case_ids
    assert result.reasons["admin-no-business-data"] == "no_rule"
    assert result.reasons["auditor-reads-cid-masked"] == "allowed_masked"


def test_a_document_without_gp_009_fails_with_named_cases() -> None:
    without = compile_rbac(_without_gp_009()).policy
    result = run_suites(without, _suites())
    assert not result.passed
    assert set(result.failed_case_ids) == {
        "l1-reads-any-fw-request",
        "l1-watches-fw-request",
        "l2-reads-confidential-with-clearance",
    }
    assert result.failed_pinned_case_ids == ("l1-reads-any-fw-request",)
    failure = next(f for f in result.failures if f.case_id == "l1-reads-any-fw-request")
    assert (failure.expected, failure.got, failure.reason) == (
        AccessExpectation.ALLOW,
        AccessExpectation.DENY,
        "out_of_scope",
    )


def test_pinned_only_runs_the_cases_that_guard_a_rollback() -> None:
    result = run_suites(compile_baseline().policy, _suites(), pinned_only=True)
    assert result.cases_total == len(result.pinned_case_ids) == 5
    assert result.passed


def test_a_result_holds_case_ids_and_codes_only() -> None:
    result = run_suites(compile_rbac(_without_gp_009()).policy, _suites())
    for failure in result.failures:
        assert set(vars(failure)) == {"case_id", "expected", "got", "reason"}


def test_like_copies_a_resource_and_changes_what_it_lists() -> None:
    suite = load_suite("soc-firewall-read", _files()["soc-firewall-read"])
    by_case = {c.case.id: c for c in suite.cases}
    confidential = by_case["l2-reads-confidential-with-clearance"].resource
    original = by_case["l1-reads-any-fw-request"].resource
    assert confidential.classification.value == "confidential"
    assert replace(confidential, id=original.id, classification=original.classification) == original


SUITE = """suite: example
why: tests of the format
people:
  p: { roles: [analyst_l1], teams: [soc-l1] }
resources:
  r: { kind: ticket, type: incident, team: soc-l1 }
cases:
  - { id: p-reads, who: p, do: ticket.read, on: r, expect: allow }
"""


def _refused(text: str, name: str = "example") -> set[tuple[str, RefusalReason, Guardrail | None]]:
    with pytest.raises(ConfigRefusedError) as refused:
        load_suite(name, text.encode())
    return {(r.path, r.reason, r.guardrail) for r in refused.value.refusals}


def test_the_minimal_suite_loads() -> None:
    suite = load_suite("example", SUITE.encode())
    assert suite.case_ids == ("p-reads",)
    assert run_suites(compile_baseline().policy, [suite]).passed


@pytest.mark.parametrize(
    ("old", "new", "path", "reason"),
    [
        ("who: p,", "who: nobody,", "example.cases[0].who", R.UNKNOWN_REFERENCE),
        ("on: r,", "on: nothing,", "example.cases[0].on", R.UNKNOWN_REFERENCE),
        ("do: ticket.read,", "do: ticket.peek,", "example.cases[0].do", R.UNKNOWN_VALUE),
        (
            "team: soc-l1 }",
            "team: soc-l1, requester: ghost }",
            "example.resources.r.requester",
            R.UNKNOWN_REFERENCE,
        ),
        ("  r: {", "  r: { like: s,", "example.resources.r.like", R.UNKNOWN_REFERENCE),
        (
            "expect: allow }",
            "expect: allow, reason: no_rule }",
            "example.cases[0]",
            R.INVALID_VALUE,
        ),
        ("expect: allow }", "expect: maybe }", "example.cases[0].expect", R.UNKNOWN_VALUE),
        ("suite: example", "suite: other", "example.suite", R.INVALID_VALUE),
        ("  p: {", "  p: { password: x,", "example.people.p.password", R.UNKNOWN_KEY),
    ],
)
def test_a_broken_suite_is_refused_with_its_path(
    old: str, new: str, path: str, reason: RefusalReason
) -> None:
    assert old in SUITE
    assert path in {p for p, _, _ in _refused(SUITE.replace(old, new))}
    assert (path, reason) in {(p, r) for p, r, _ in _refused(SUITE.replace(old, new))}


def test_a_like_cycle_is_refused() -> None:
    text = SUITE.replace(
        "  r: { kind: ticket, type: incident, team: soc-l1 }",
        "  r: { like: s }\n  s: { like: r }",
    )
    assert ("example.resources.r.like", R.LIKE_CYCLE, None) in _refused(text)


def test_a_case_about_the_pipeline_rights_is_refused() -> None:
    text = SUITE.replace("do: ticket.read,", "do: config.promote,")
    assert ("example.cases[0].do", R.PIPELINE_RIGHTS_IN_CODE, Guardrail.G17) in _refused(text)


def test_a_duplicate_case_id_is_refused_within_and_across_suites() -> None:
    twice = SUITE + "  - { id: p-reads, who: p, do: ticket.read, on: r, expect: allow }\n"
    assert ("example.cases[1].id", R.DUPLICATE_VALUE, None) in _refused(twice)
    other = SUITE.replace("suite: example", "suite: other")
    with pytest.raises(ConfigRefusedError) as refused:
        load_suites({"example": SUITE.encode(), "other": other.encode()})
    assert {r.path for r in refused.value.refusals} == {"other.cases[0].id"}


def test_yaml_tricks_are_refused_in_suites_too() -> None:
    text = SUITE.replace("  p: {", "  p: &anchor {")
    assert ("example.people.p", R.YAML_ANCHOR, None) in _refused(text)


def test_too_large_suites_are_refused() -> None:
    with pytest.raises(ConfigRefusedError) as refused:
        load_suites({"example": SUITE.encode() + b"#" * (300 * 1024)})
    assert [(r.path, r.reason) for r in refused.value.refusals] == [("example", R.TOO_LARGE)]


def test_compare_lists_removed_changed_and_added_cases() -> None:
    prod = _suites()
    candidate: list[AccessSuite] = []
    for suite in prod:
        cases = []
        for item in suite.cases:
            case = item.case
            if case.id == "l1-watches-fw-request":
                case = case.model_copy(update={"id": "l1-follows-fw-request"})
            if case.id == "l2-never-approves":
                case = case.model_copy(update={"reason": None})
            cases.append(replace(item, case=case))
        candidate.append(AccessSuite(suite.suite, tuple(cases)))
    comparison = compare_suites(prod, candidate)
    assert comparison.removed_case_ids == ("l1-watches-fw-request",)
    assert comparison.added_case_ids == ("l1-follows-fw-request",)
    assert comparison.changed_case_ids == ("l2-never-approves",)
    assert compare_suites(prod, prod) == compare_suites(prod, _suites())
    assert compare_suites(prod, prod).removed_case_ids == ()
