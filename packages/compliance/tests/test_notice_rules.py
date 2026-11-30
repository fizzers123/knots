"""AN-051: the clocks a breach notice meets are data (``DeadlineRule.satisfiedByNotice``).

Demo version 3 is demo version 2 with the flag on the two data-subject clocks
(``fadp-art24:subjects``, ``gdpr-art34:communication``). False is left out of the compiled
value, so version 1 and demo version 2 compile byte for byte as before: their hashes, and
the golden snapshot, do not change. CMP9 keeps the flag to a ``target`` rule of a regime for
``data_breach`` tickets only.
"""

from pathlib import Path

import pytest

from vibesoar_compliance.config import impact, suite
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.compiler import (
    baseline_documents,
    compile_baseline,
    compile_compliance,
    load_compiled,
)
from vibesoar_compliance.config.guardrails import check_compiled, notice_rules_bounded
from vibesoar_contracts.compliance import DeadlineKind
from vibesoar_contracts.config import ImpactDirection
from vibesoar_policy.config.refusals import ConfigRefusedError

ROOT = Path(__file__).resolve().parents[3]
V2 = ROOT / "config" / "compliance" / "demo-v2"
V3 = ROOT / "config" / "compliance" / "demo-v3"
SUITES = ROOT / "config" / "compliance" / "tests"
NOTICE_RULES = {("fadp-art24", "subjects"), ("gdpr-art34", "communication")}


def v2_documents() -> dict[str, bytes]:
    return {**baseline_documents(), **{p.stem: p.read_bytes() for p in V2.glob("*.yaml")}}


def v3_documents() -> dict[str, bytes]:
    return {**v2_documents(), **{p.stem: p.read_bytes() for p in V3.glob("*.yaml")}}


def edited(documents: dict[str, bytes], name: str, old: str, new: str) -> dict[str, bytes]:
    text = documents[name].decode()
    assert old in text, f"{old!r} not in {name}"
    return {**documents, name: text.replace(old, new, 1).encode()}


def codes(documents: dict[str, bytes]) -> set[tuple[str, str, str | None]]:
    with pytest.raises(ConfigRefusedError) as caught:
        compile_compliance(documents)
    return {(r.path, r.reason.value, r.guardrail_id) for r in caught.value.refusals}


def marked(compiled: CompiledCompliance) -> set[tuple[str, str]]:
    return {
        (doc.id, rule.id)
        for doc in compiled.regimes.values()
        for rule in doc.regime.deadlines
        if rule.satisfied_by_notice
    }


def test_version_1_and_demo_version_2_compile_as_before() -> None:
    """The flag is left out when false: neither value names it, so neither hash moves."""
    for compiled in (compile_baseline(), compile_compliance(v2_documents())):
        assert "satisfiedByNotice" not in compiled.to_json()
        assert marked(compiled) == set()


def test_demo_version_3_replaces_two_documents_of_version_2_only() -> None:
    assert sorted(p.stem for p in V3.glob("*.yaml")) == ["regime-fadp-art24", "regime-gdpr-art34"]
    assert not (V3 / "tests").exists(), "version 3 keeps version 2's suites"


def test_demo_version_3_marks_the_two_data_subject_clocks_and_passes_every_guardrail() -> None:
    v2, v3 = compile_compliance(v2_documents()), compile_compliance(v3_documents())
    assert marked(v3) == NOTICE_RULES
    assert check_compiled(v3) == []
    assert load_compiled(v3.to_json()).sha256() == v3.sha256()
    assert v3.sha256() != v2.sha256()
    assert set(v3.regimes) == set(v2.regimes)
    for key, doc in v3.regimes.items():
        before = v2.regimes[key]
        rules = [r.model_copy(update={"satisfied_by_notice": False}) for r in doc.regime.deadlines]
        same = doc.model_copy(
            update={
                "regime": doc.regime.model_copy(update={"deadlines": rules}),
                "notes": before.notes,
            }
        )
        assert same == before, f"{key}: only the flag and its notes change"


def test_the_privacy_suite_and_the_banks_suites_pass_on_demo_version_3() -> None:
    files = {p.stem: p.read_bytes() for p in [*SUITES.glob("*.yaml"), *V2.glob("tests/*.yaml")]}
    result = suite.run_suites(compile_compliance(v3_documents()), suite.load_suites(files))
    assert result.failures == ()


GDPR_NOTIFICATION = """    - id: notification
      name: "Notification to the supervisory authority"
"""
FADP_REPORT = """    - id: report
      name: "Report to the FDPIC"
      kind: target
"""
FINMA_INITIAL = """    - id: initial
      name: "Initial report"
"""


def test_cmp9_a_statutory_rule_is_never_met_by_a_notice() -> None:
    documents = edited(
        v3_documents(),
        "regime-gdpr-art33",
        GDPR_NOTIFICATION,
        GDPR_NOTIFICATION + "      satisfiedByNotice: true\n",
    )
    assert codes(documents) == {
        (
            "regime-gdpr-art33.regime.deadlines[0].satisfiedByNotice",
            "notice_rule_statutory",
            "CMP9",
        )
    }


def test_cmp9_a_regime_for_incidents_has_no_notice_rule() -> None:
    documents = edited(
        v3_documents(),
        "regime-finma",
        FINMA_INITIAL,
        FINMA_INITIAL + "      kind: target\n      satisfiedByNotice: true\n",
    )
    assert codes(documents) == {
        ("regime-finma.regime.deadlines[0].satisfiedByNotice", "notice_rule_not_breach", "CMP9")
    }


def test_cmp9_a_statutory_rule_of_an_incident_regime_fails_on_both_counts() -> None:
    documents = edited(
        v3_documents(),
        "regime-finma",
        FINMA_INITIAL,
        FINMA_INITIAL + "      satisfiedByNotice: true\n",
    )
    assert codes(documents) == {
        ("regime-finma.regime.deadlines[0].satisfiedByNotice", "notice_rule_not_breach", "CMP9"),
        ("regime-finma.regime.deadlines[0].satisfiedByNotice", "notice_rule_statutory", "CMP9"),
    }


def test_cmp9_lets_a_target_of_a_breach_regime_carry_the_flag() -> None:
    documents = edited(
        v3_documents(),
        "regime-fadp-art24",
        FADP_REPORT,
        FADP_REPORT + "      satisfiedByNotice: true\n",
    )
    compiled = compile_compliance(documents)
    assert notice_rules_bounded(compiled) == []
    rule = compiled.regimes["fadp-art24"].regime.deadlines[0]
    assert (rule.kind, rule.satisfied_by_notice) == (DeadlineKind.TARGET, True)


def test_demo_version_3_reports_the_two_flags_as_wider_and_the_notes() -> None:
    lines = impact.structural_diff(
        compile_compliance(v2_documents()), compile_compliance(v3_documents())
    )
    assert sorted((line.path, line.direction) for line in lines) == [
        ("regime-fadp-art24.regime.deadlines.subjects.satisfiedByNotice", ImpactDirection.WIDER),
        ("regime-fadp-art24.texts", ImpactDirection.BOTH),
        (
            "regime-gdpr-art34.regime.deadlines.communication.satisfiedByNotice",
            ImpactDirection.WIDER,
        ),
        ("regime-gdpr-art34.texts", ImpactDirection.BOTH),
    ]
    flags = [line for line in lines if line.path.endswith(".satisfiedByNotice")]
    assert {(line.before, line.after) for line in flags} == {("false", "true")}


def test_clearing_the_flag_is_narrower() -> None:
    lines = impact.structural_diff(
        compile_compliance(v3_documents()), compile_compliance(v2_documents())
    )
    found = {
        line.path: line.direction for line in lines if line.path.endswith(".satisfiedByNotice")
    }
    assert found == {
        "regime-fadp-art24.regime.deadlines.subjects.satisfiedByNotice": ImpactDirection.NARROWER,
        "regime-gdpr-art34.regime.deadlines.communication.satisfiedByNotice": (
            ImpactDirection.NARROWER
        ),
    }
