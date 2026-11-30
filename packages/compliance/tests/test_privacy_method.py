"""AN-012: what a ``privacy`` version decides (the method), the bank's suite on it and the
impact report of a change (ADR 0028 PD2, PD3, PD6)."""

import pytest
from privacy_helpers import edited, suite_files

from vibesoar_compliance import BreachFacts
from vibesoar_compliance.privacy import method, suite
from vibesoar_compliance.privacy.compiled import CompiledPrivacy
from vibesoar_compliance.privacy.compiler import compile_baseline, compile_privacy
from vibesoar_compliance.privacy.impact import structural_diff
from vibesoar_compliance.privacy.spec import PrivacySpec
from vibesoar_compliance.signals import breach_signals
from vibesoar_contracts.breaches import (
    BreachAssessmentContent,
    BreachRiskRating,
    BreachSignal,
    Jurisdiction,
    NoticeSection,
    RiskLevel,
    SubjectInformation,
)
from vibesoar_contracts.config import ImpactArea, ImpactDirection
from vibesoar_contracts.enums import Classification
from vibesoar_policy.config.domains import diff_report
from vibesoar_policy.config.refusals import ConfigRefusedError

L = RiskLevel
R = BreachRiskRating
S = BreachSignal
BASE = compile_baseline()


def test_the_controllers_and_their_dpo_teams() -> None:
    assert method.dpo_team_ids(BASE) == {"dpo-ch", "dpo-eu"}
    ch = method.as_contract(BASE, "example-privatbank-ag")
    assert ch is not None
    assert (ch.jurisdiction, ch.dpo_team_id) == (Jurisdiction.CH, "dpo-ch")
    assert method.as_contract(BASE, "elsewhere") is None


@pytest.mark.parametrize(
    ("likelihood", "severity", "categories", "rating", "inputs"),
    [
        (L.LOW, L.LOW, [], R.UNLIKELY, ("matrix_low_low",)),
        (L.HIGH, L.MEDIUM, ["contact"], R.HIGH, ("matrix_high_medium",)),
        (
            L.LOW,
            L.LOW,
            ["credentials", "client_identifying"],
            R.RISK,
            ("matrix_low_high", "floor_client_identifying", "floor_sensitive_or_credentials"),
        ),
        (L.MEDIUM, L.HIGH, ["client_identifying"], R.HIGH, ("matrix_medium_high",)),
    ],
)
def test_the_floors_raise_the_severity_before_the_matrix(
    likelihood: RiskLevel,
    severity: RiskLevel,
    categories: list[str],
    rating: BreachRiskRating,
    inputs: tuple[str, ...],
) -> None:
    found = method.suggest_rating(BASE, likelihood, severity, categories)
    assert found is not None
    assert (found.rating, found.inputs) == (rating, inputs)


def test_the_signals_of_an_assessment() -> None:
    assert method.breach_signals(
        BASE,
        "eu-subsidiary",
        data_categories=["health"],
        risk_rating=R.HIGH,
        subject_information=SubjectInformation.YES,
    ) == {
        S.PERSONAL_DATA_AFFECTED,
        S.SENSITIVE_DATA_AFFECTED,
        S.RISK_PRESENT,
        S.RISK_HIGH,
        S.CONTROLLER_EU,
        S.SUBJECT_INFORMATION_NEEDED,
    }
    assert (
        method.breach_signals(
            BASE, "elsewhere", data_categories=[], risk_rating=None, subject_information=None
        )
        == set()
    )


def test_the_method_and_the_regimes_count_the_same_categories_sensitive() -> None:
    """AN-013: one rule for the breach signals. A version that no longer marks ``health``
    sensitive (PRV6 keeps only the marks of ``special_category`` and
    ``criminal_proceedings``) still gives ``sensitive_data_affected`` for it, in the method
    as in the regimes' signals (``vibesoar_compliance.signals.ALWAYS_SENSITIVE``)."""
    categories = dict(BASE.breach.data_categories)
    categories["health"] = categories["health"].model_copy(update={"sensitive": False})
    unmarked = CompiledPrivacy(
        breach=BASE.breach.model_copy(update={"data_categories": categories})
    )
    found = method.breach_signals(
        unmarked,
        "example-privatbank-ag",
        data_categories=["health"],
        risk_rating=None,
        subject_information=None,
    )
    content = BreachAssessmentContent(data_categories=["health"], rationale_md="Assessed.")
    regimes = breach_signals(
        BreachFacts("example-privatbank-ag", Jurisdiction.CH, content, 1), "SEC-PDB-0001"
    )
    assert found == set(regimes)
    assert S.SENSITIVE_DATA_AFFECTED in found


def test_client_identifying_data_makes_a_breach_cid() -> None:
    assert method.classification_for(BASE, ["contact"]) is Classification.CONFIDENTIAL
    assert method.classification_for(BASE, ["contact", "client_identifying"]) is Classification.CID


def test_the_sections_a_notice_lacks() -> None:
    assert method.missing_sections(BASE, "letter", list(NoticeSection)) == ()
    assert method.missing_sections(BASE, "letter", [NoticeSection.CONTACT]) == (
        NoticeSection.BREACH_TYPE,
        NoticeSection.CONSEQUENCES,
        NoticeSection.MEASURES,
    )
    assert method.missing_sections(BASE, "postcard", []) is None


def test_entries_outside_the_vocabularies() -> None:
    assert method.unknown_entries(
        BASE, data_categories=["contact", "dna"], likely_harms=["fraud", "boredom"]
    ) == ("boredom", "dna")


def test_the_suite_passes_on_the_baseline() -> None:
    result = suite.run_suites(BASE, suite.load_suites(suite_files()))
    assert result.passed, result.failures
    assert result.cases_total == 17
    pinned = suite.run_suites(BASE, suite.load_suites(suite_files()), pinned_only=True)
    assert pinned.cases_total == 10


def test_a_lower_floor_fails_the_named_cases() -> None:
    lower = compile_privacy(edited(("      severity: high\n", "      severity: medium\n")))
    result = suite.run_suites(lower, suite.load_suites(suite_files()))
    assert {(f.case_id, f.reason) for f in result.failures} == {
        ("client-identifying-data-is-at-least-high-severity", suite.RATING_DIFFERS)
    }


def test_another_dpo_team_fails_the_pinned_controller_case() -> None:
    moved = compile_privacy(edited(("    dpoTeam: dpo-eu\n", "    dpoTeam: dpo-ch\n")))
    result = suite.run_suites(moved, suite.load_suites(suite_files()), pinned_only=True)
    assert [(f.case_id, f.reason) for f in result.failures] == [
        ("subsidiary-is-in-luxembourg-with-dpo-eu", suite.DPO_TEAM_DIFFERS)
    ]


def test_a_removed_template_fails_its_case() -> None:
    cases = suite.load_suites(
        {"t": b"suite: t\nwhy: w\ncases:\n  - { id: x, template: postcard, complete: true }\n"}
    )
    result = suite.run_suites(BASE, cases)
    assert [(f.case_id, f.reason) for f in result.failures] == [("x", suite.TEMPLATE_MISSING)]


def test_a_case_naming_an_unknown_category_fails() -> None:
    cases = suite.load_suites(
        {
            "t": b"suite: t\nwhy: w\ncases:\n"
            b"  - { id: x, likelihood: low, severity: low, categories: [dna], rating: unlikely }\n"
        }
    )
    assert [f.reason for f in suite.run_suites(BASE, cases).failures] == [suite.UNKNOWN_CATEGORY]


@pytest.mark.parametrize(
    "case",
    [
        b"{ id: x }",
        b"{ id: x, likelihood: low, rating: risk }",
        b"{ id: x, controller: eu-subsidiary }",
        b"{ id: x, controller: eu-subsidiary, dpoTeam: dpo-eu }",
        b"{ id: x, template: letter, complete: false }",
        b"{ id: x, template: letter, complete: true,"
        b" likelihood: low, severity: low, rating: high }",
    ],
)
def test_a_malformed_case_is_refused(case: bytes) -> None:
    with pytest.raises(ConfigRefusedError):
        suite.load_suites({"t": b"suite: t\nwhy: w\ncases:\n  - " + case + b"\n"})


def test_a_case_id_at_most_once() -> None:
    text = b"suite: t\nwhy: w\ncases:\n  - { id: x, template: letter, complete: true }\n"
    with pytest.raises(ConfigRefusedError) as refused:
        suite.load_suites({"a": text, "b": text.replace(b"suite: t", b"suite: u")})
    assert {r.reason.value for r in refused.value.refusals} == {"duplicate_value"}


def test_removed_and_changed_cases_are_found() -> None:
    prod = suite.load_suites(suite_files())
    files = suite_files()
    files["templates"] = files["templates"].replace(b"    pinned: true\n", b"")
    files["controllers"] = files["controllers"].replace(
        b"  - id: sensitive-categories-give-the-sensitive-signal\n", b"  - id: renamed-case\n"
    )
    found = PrivacySpec().compare_suites(
        PrivacySpec().load_suites(suite_files()), PrivacySpec().load_suites(files)
    )
    assert found.removed_case_ids == ("sensitive-categories-give-the-sensitive-signal",)
    assert found.changed_case_ids == ("the-letter-template-is-complete",)
    assert prod


def _diff(*pairs: tuple[str, str]) -> set[tuple[str, str, str | None, str | None, str]]:
    after = compile_privacy(edited(*pairs))
    return {
        (d.area.value, d.path, d.before, d.after, d.direction.value)
        for d in structural_diff(BASE, after)
    }


def test_an_identical_version_changes_nothing() -> None:
    assert structural_diff(BASE, compile_baseline()) == []


def test_a_removed_rating_floor_is_wider() -> None:
    found = _diff(
        (
            "    client_identifying:\n      categories: [client_identifying]\n"
            "      severity: high\n"
            "      why: client_identifying (bank client confidentiality), in the demo data (PD2)\n",
            "",
        )
    )
    assert found == {
        (
            "breach_risk_method",
            "breach.riskMethod.floors.client_identifying",
            "present",
            None,
            "wider",
        )
    }


def test_a_lower_floor_is_wider_and_a_higher_one_narrower() -> None:
    assert _diff(("      severity: high\n", "      severity: medium\n")) == {
        (
            "breach_risk_method",
            "breach.riskMethod.floors.client_identifying.severity",
            "high",
            "medium",
            "wider",
        )
    }
    assert _diff(("      severity: medium\n", "      severity: high\n")) == {
        (
            "breach_risk_method",
            "breach.riskMethod.floors.sensitive_or_credentials.severity",
            "medium",
            "high",
            "narrower",
        )
    }


def test_a_lower_cell_is_wider() -> None:
    assert _diff(
        (
            "    medium: { low: unlikely, medium: risk, high: high }\n",
            "    medium: { low: unlikely, medium: unlikely, high: high }\n",
        )
    ) == {
        (
            "breach_risk_method",
            "breach.riskMethod.matrix.medium.medium",
            "risk",
            "unlikely",
            "wider",
        )
    }


def test_retention_vocabulary_controllers_and_templates() -> None:
    assert _diff(("  years: 10\n", "  years: 5\n")) == {
        ("breach_retention", "breach.retention.years", "10", "5", "wider")
    }
    assert _diff(
        (
            "  minors: { label: Data of minors }\n",
            "  minors: { label: Data of minors }\n"
            "  biometric: { label: Biometric data, sensitive: true }\n",
        )
    ) == {("breach_vocabulary", "breach.dataCategories.biometric", None, "present", "narrower")}
    assert _diff(("    dpoTeam: dpo-eu\n", "    dpoTeam: dpo-lu\n")) == {
        (
            "breach_controller",
            "breach.controllers.eu-subsidiary.dpoTeam",
            "dpo-eu",
            "dpo-lu",
            "both",
        )
    }
    [line] = _diff(("        heading: Who to contact\n", "        heading: Contact\n"))
    assert line[:2] == ("breach_notice_template", "breach.noticeTemplates.letter.sections.contact")
    assert line[4] == "both"
    assert str(line[2]).startswith("sha256:")


def test_the_report_needs_the_owner_for_every_change() -> None:
    """Any line is wider or both, or narrower: the gate still takes the owner approval,
    since the spec says every change needs it."""
    spec = PrivacySpec()
    after = compile_privacy(edited(("      severity: medium\n", "      severity: high\n")))
    from datetime import UTC, datetime

    report = diff_report(
        spec,
        impact_id="00000000-0000-4000-8000-000000000012",
        version=2,
        against_version=1,
        before=BASE,
        after=after,
        now=datetime(2026, 11, 17, 9, 0, tzinfo=UTC),
    )
    assert (report.wider, report.narrower) == (False, True)
    assert report.people == []
    assert [d.area for d in report.diff] == [ImpactArea.BREACH_RISK_METHOD]
    assert report.diff[0].direction is ImpactDirection.NARROWER
    assert spec.owner_approves_every_change
