"""AN-021 (ADR 0029 IR8): the ``insider`` configuration domain.

The shipped baseline is version 1, ``config/insider/guardrails.yaml`` is its byte-identical
copy, and its compiled value is the golden snapshot (regenerate it only with a new version's
ADR: ``compile_baseline().to_json()``). Every guardrail refuses with its reason code, from a
document and again on load (G16): IRG1 a UEBA trigger kind whatever the schema says, a
ceiling exceeded (one test per ceiling), a version without a reference. The impact report
marks a widening ``wider``; the bank's suite passes on version 1. The registry lists the
spec.
"""

import json
from pathlib import Path

import pytest

from vibesoar_contracts.config import ConfigDomainId, ImpactArea, ImpactDirection
from vibesoar_policy.config.domains import DomainMismatchError, spec_for
from vibesoar_policy.config.insider import impact, suite
from vibesoar_policy.config.insider.compiler import (
    baseline_documents,
    compile_baseline,
    compile_insider,
    load_compiled,
)
from vibesoar_policy.config.insider.spec import InsiderSpec
from vibesoar_policy.config.insider.vocabulary import KNOWN_TRIGGER_KINDS
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail
from vibesoar_policy.config.sla.compiler import compile_baseline as sla_baseline

ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / "config" / "insider"
GOLDEN = Path(__file__).resolve().parent / "golden" / "insider-2026-11.snapshot"
D = ImpactDirection


def shipped() -> bytes:
    return baseline_documents()["guardrails"]


def edited(*pairs: tuple[str, str]) -> dict[str, bytes]:
    """The shipped document with each ``(old, new)`` replaced once (``old`` must be there)."""
    text = shipped().decode()
    for old, new in pairs:
        assert text.count(old) == 1, old
        text = text.replace(old, new, 1)
    return {"guardrails": text.encode()}


def _refused(files: dict[str, bytes]) -> set[tuple[str, str, str | None]]:
    with pytest.raises(ConfigRefusedError) as refused:
        compile_insider(files)
    return {(r.path, r.reason.value, r.guardrail_id) for r in refused.value.refusals}


def suite_files() -> dict[str, bytes]:
    return {p.stem: p.read_bytes() for p in sorted((CONFIG / "tests").glob("*.yaml"))}


def test_the_baseline_is_version_one_and_the_demo_copy_is_byte_identical() -> None:
    assert set(baseline_documents()) == {"guardrails"}
    assert (CONFIG / "guardrails.yaml").read_bytes() == shipped()
    assert sorted(p.name for p in CONFIG.glob("*.yaml")) == ["guardrails.yaml"]


def test_the_baseline_equals_the_golden_snapshot() -> None:
    assert compile_baseline().to_json() == GOLDEN.read_text()


def test_version_one_is_ir8s_baseline() -> None:
    """Trigger kinds as in IR2, both legal entities under the Swiss rules (Q5), the demo
    values of IR6, both references, ``validated: false``."""
    g = compile_baseline().guardrails
    assert g.validated is False
    assert compile_baseline().enabled_trigger_kinds == KNOWN_TRIGGER_KINDS
    assert {
        k: (e.country and e.country.value, e.rules.value) for k, e in g.legal_entities.items()
    } == {
        "example-privatbank-ag": ("CH", "CH"),
        "eu-subsidiary": ("LU", "CH"),
    }
    lu = g.legal_entities["eu-subsidiary"].notes or ""
    assert "GDPR Art. 88" in lu
    assert "not verified" in lu
    assert (g.review.period_days, g.review.max_extension_days, g.review.max_case_days) == (
        30,
        30,
        365,
    )
    assert g.collection.max_window_days == 90
    assert (g.retention.no_finding_days, g.retention.referred_hr_years) == (30, 2)
    assert (g.reveal.default_days, g.reveal.max_days, g.reveal.max_readers) == (14, 30, 4)
    assert g.dpia_reference
    assert g.employee_notice_reference


def test_the_compiled_value_round_trips() -> None:
    compiled = compile_baseline()
    loaded = load_compiled(compiled.to_json())
    assert loaded.to_json() == compiled.to_json()
    assert loaded.sha256() == compiled.sha256()


def test_the_registry_lists_the_insider_spec() -> None:
    spec = spec_for(ConfigDomainId.INSIDER)
    assert isinstance(spec, InsiderSpec)
    assert spec.documents == ("guardrails",)
    assert spec.people_impact is False
    assert spec.shadow is not None
    assert spec.owner_approves_every_change is None, "a widening needs the owner, not every change"
    assert spec.baseline().sha256() == compile_baseline().sha256()


def test_the_spec_counts_one_decision_per_guardrail() -> None:
    run = InsiderSpec().guardrails(compile_baseline())
    assert (run.decisions, run.failure_count, run.passed) == (6, 0, True)


def test_a_compiled_value_of_another_domain_is_a_programming_error() -> None:
    with pytest.raises(DomainMismatchError):
        InsiderSpec().guardrails(sla_baseline())


def test_no_value_reaches_a_repr() -> None:
    assert repr(compile_baseline()) == "CompiledInsider(triggerKinds=5, legalEntities=2)"
    assert "Privatbank" not in str(compile_baseline())


def test_the_demo_copy_has_no_real_names() -> None:
    text = (CONFIG / "guardrails.yaml").read_text()
    assert "Example Privatbank" in text
    assert not [line for line in text.splitlines() if "@" in line]
    assert (CONFIG / "README.md").is_file()


UEBA_ON = (
    "  legal_request: { enabled: true }\n",
    "  legal_request: { enabled: true }\n  ueba_score: { enabled: true }\n",
)


def test_irg1_refuses_an_enabled_ueba_score_trigger() -> None:
    """The acceptance: the schema takes any slug as a kind, IRG1 refuses ``ueba_score``."""
    assert _refused(edited(UEBA_ON)) == {
        ("guardrails.triggerKinds.ueba_score", "trigger_ueba_not_allowed", "IRG1")
    }


@pytest.mark.parametrize(
    "kind",
    [
        "ueba_score",
        "ueba-band",
        "risk_score",
        "ueba_verdict",
        "anomaly_factor",
        "external_uba_alert",
    ],
)
def test_irg1_refuses_every_ueba_kind_even_disabled(kind: str) -> None:
    found = _refused(
        edited(
            (
                "  legal_request: { enabled: true }\n",
                f"  legal_request: {{ enabled: true }}\n  {kind}: {{ enabled: false }}\n",
            )
        )
    )
    assert found == {(f"guardrails.triggerKinds.{kind}", "trigger_ueba_not_allowed", "IRG1")}


def test_irg1_refuses_a_kind_code_does_not_know() -> None:
    found = _refused(
        edited(
            (
                "  legal_request: { enabled: true }\n",
                "  legal_request: { enabled: true }\n  manager_hunch: { enabled: true }\n",
            )
        )
    )
    assert found == {("guardrails.triggerKinds.manager_hunch", "trigger_kind_unknown", "IRG1")}


def test_a_kind_may_be_disabled_or_left_out() -> None:
    off = compile_insider(
        edited(("  hr_referral: { enabled: true }\n", "  hr_referral: { enabled: false }\n"))
    )
    assert "hr_referral" not in off.enabled_trigger_kinds
    gone = compile_insider(edited(("  whistleblowing_report: { enabled: true }\n", "")))
    assert "whistleblowing_report" not in gone.enabled_trigger_kinds


CEILINGS = [
    pytest.param(
        ("  periodDays: 30\n", "  periodDays: 91\n"),
        "guardrails.review.periodDays",
        "INS1",
        id="review-period-90",
    ),
    pytest.param(
        ("  maxExtensionDays: 30\n", "  maxExtensionDays: 31\n"),
        "guardrails.review.maxExtensionDays",
        "INS1",
        id="extension-at-most-the-review-period",
    ),
    pytest.param(
        ("  maxCaseDays: 365\n", "  maxCaseDays: 366\n"),
        "guardrails.review.maxCaseDays",
        "INS1",
        id="case-365",
    ),
    pytest.param(
        ("  maxWindowDays: 90\n", "  maxWindowDays: 366\n"),
        "guardrails.collection.maxWindowDays",
        "IRG6",
        id="collection-window-365",
    ),
    pytest.param(
        ("  noFindingDays: 30\n", "  noFindingDays: 91\n"),
        "guardrails.retention.noFindingDays",
        "INS1",
        id="no-finding-retention-90",
    ),
    pytest.param(
        ("  referredHrYears: 2\n", "  referredHrYears: 11\n"),
        "guardrails.retention.referredHrYears",
        "INS1",
        id="referred-hr-retention-10-years",
    ),
    pytest.param(
        ("  maxDays: 30\n", "  maxDays: 31\n"),
        "guardrails.reveal.maxDays",
        "INS2",
        id="reveal-30-days",
    ),
    pytest.param(
        ("  defaultDays: 14\n", "  defaultDays: 21\n  # default above max\n"),
        None,
        "INS2",
        id="reveal-default-at-most-max",
    ),
    pytest.param(
        ("  maxReaders: 4\n", "  maxReaders: 5\n"),
        "guardrails.reveal.maxReaders",
        "INS2",
        id="readers-4",
    ),
]


@pytest.mark.parametrize(("edit", "path", "guardrail"), CEILINGS)
def test_each_ceiling_refuses_above_it(
    edit: tuple[str, str], path: str | None, guardrail: str
) -> None:
    """A case without a path checks the default above a lowered maximum."""
    pairs = [edit]
    if path is None:
        pairs.append(("  maxDays: 30\n", "  maxDays: 20\n"))
        path = "guardrails.reveal.defaultDays"
    found = _refused(edited(*pairs))
    assert (path, "above_ceiling", guardrail) in found, found


def test_the_ceilings_themselves_are_allowed() -> None:
    at_ceiling = edited(
        ("  periodDays: 30\n", "  periodDays: 90\n"),
        ("  maxExtensionDays: 30\n", "  maxExtensionDays: 90\n"),
        ("  maxWindowDays: 90\n", "  maxWindowDays: 365\n"),
        ("  noFindingDays: 30\n", "  noFindingDays: 90\n"),
        ("  referredHrYears: 2\n", "  referredHrYears: 10\n"),
        ("  defaultDays: 14\n", "  defaultDays: 30\n"),
    )
    assert compile_insider(at_ceiling).guardrails.review.period_days == 90


def test_a_review_period_beyond_the_case_duration_is_refused() -> None:
    found = _refused(edited(("  maxCaseDays: 365\n", "  maxCaseDays: 20\n")))
    assert ("guardrails.review.periodDays", "above_ceiling", "INS1") in found


@pytest.mark.parametrize(
    ("edit", "expected"),
    [
        pytest.param(
            ("    country: LU\n", ""),
            (
                "guardrails.legalEntities.eu-subsidiary.country",
                "legal_entity_without_country",
                "IRG8",
            ),
            id="no-country",
        ),
        pytest.param(
            ("    country: CH\n", "    country: other\n"),
            (
                "guardrails.legalEntities.example-privatbank-ag.country",
                "legal_entity_without_country",
                "IRG8",
            ),
            id="other-is-no-country",
        ),
        pytest.param(
            (
                "    country: LU\n    rules: CH\n    notes: >-\n",
                "    country: LU\n    rules: CH\n    x-notes: >-\n",
            ),
            None,
            id="schema-refuses-a-typo",
        ),
    ],
)
def test_a_legal_entity_without_a_country_code_is_refused(
    edit: tuple[str, str], expected: tuple[str, str, str] | None
) -> None:
    found = _refused(edited(edit))
    if expected is None:
        assert {reason for _, reason, _ in found} == {"unknown_key"}
    else:
        assert expected in found, found


def test_an_eu_entity_under_swiss_rules_carries_the_warning() -> None:
    text = shipped().decode()
    start = text.index("    notes: >-\n      ADR 0029 IR8")
    end = text.index("\n\n", start)
    found = _refused({"guardrails": (text[:start] + text[end + 1 :]).encode()})
    assert found == {
        ("guardrails.legalEntities.eu-subsidiary.notes", "legal_entity_warning_missing", "IRG8")
    }


def test_an_unknown_country_or_other_rules_are_schema_errors() -> None:
    assert {r for _, r, _ in _refused(edited(("    country: LU\n", "    country: US\n")))} == {
        "unknown_value"
    }
    assert {
        r
        for _, r, _ in _refused(
            edited(("    country: LU\n    rules: CH\n", "    country: LU\n    rules: LU\n"))
        )
    } == {"unknown_value"}


@pytest.mark.parametrize(
    ("edit", "expected"),
    [
        pytest.param(
            ("dpiaReference: DPIA-2026-007 (demo)\n", ""),
            ("guardrails.dpiaReference", "dpia_reference_missing", "INS3"),
            id="no-dpia",
        ),
        pytest.param(
            ("dpiaReference: DPIA-2026-007 (demo)\n", 'dpiaReference: "  "\n'),
            ("guardrails.dpiaReference", "dpia_reference_missing", "INS3"),
            id="blank-dpia",
        ),
        pytest.param(
            ("employeeNoticeReference: MON-REG-2026-02 (demo)\n", ""),
            ("guardrails.employeeNoticeReference", "employee_notice_reference_missing", "INS3"),
            id="no-notice",
        ),
        pytest.param(
            ("employeeNoticeReference: MON-REG-2026-02 (demo)\n", 'employeeNoticeReference: ""\n'),
            ("guardrails.employeeNoticeReference", "employee_notice_reference_missing", "INS3"),
            id="empty-notice",
        ),
    ],
)
def test_a_version_without_a_reference_is_refused(
    edit: tuple[str, str], expected: tuple[str, str, str]
) -> None:
    assert _refused(edited(edit)) == {expected}


def test_the_guardrails_run_again_on_load() -> None:
    """G16: a stored value the guardrails refuse is never loaded, whatever wrote it."""
    stored = json.loads(compile_baseline().to_json())
    stored["guardrails"]["triggerKinds"]["ueba_score"] = {"enabled": True, "notes": None}
    stored["guardrails"]["reveal"]["maxReaders"] = 9
    stored["guardrails"]["dpiaReference"] = None
    with pytest.raises(ConfigRefusedError) as refused:
        load_compiled(json.dumps(stored))
    assert {(r.reason.value, r.guardrail_id) for r in refused.value.refusals} == {
        ("trigger_ueba_not_allowed", "IRG1"),
        ("above_ceiling", "INS2"),
        ("dpia_reference_missing", "INS3"),
    }


def test_an_unreadable_stored_value_is_not_round_trip() -> None:
    stored = json.loads(compile_baseline().to_json())
    stored["guardrails"]["watchlists"] = True
    with pytest.raises(ConfigRefusedError) as refused:
        load_compiled(json.dumps(stored))
    [only] = refused.value.refusals
    assert (only.path, only.reason.value, only.guardrail) == (
        "compiled",
        "not_round_trip",
        Guardrail.G16,
    )


def test_only_the_guardrails_document_is_known() -> None:
    assert ("insider", "unknown_document", None) in _refused({**edited(), "watchlist": b"x: 1\n"})
    assert _refused({}) == {("guardrails", "missing_document", None)}


@pytest.mark.parametrize(
    ("edit", "expected"),
    [
        (
            ("review:\n", "review:\n  months: 3\n"),
            ("guardrails.review.months", "unknown_key", "G1"),
        ),
        (
            ("  periodDays: 30\n", "  period_days: 30\n"),
            ("guardrails.review.period_days", "unknown_key", "G1"),
        ),
        (
            ("  periodDays: 30\n", '  periodDays: "30"\n'),
            ("guardrails.review.periodDays", "wrong_type", "G1"),
        ),
        (
            ("schemaVersion: 1\n", "schemaVersion: 2\n"),
            ("guardrails.schemaVersion", "schema_version", "G1"),
        ),
        (
            ("review:\n", "watchlists: true\nreview:\n"),
            ("guardrails.watchlists", "unknown_key", "G1"),
        ),
        (
            ("review:\n", "review:\n  config.promote: true\n"),
            ("guardrails.review.config.promote", "pipeline_rights_in_code", "G17"),
        ),
    ],
)
def test_the_schema_is_strict(edit: tuple[str, str], expected: tuple[str, str, str]) -> None:
    assert expected in _refused(edited(edit))


def test_yaml_anchors_are_refused() -> None:
    found = _refused(
        edited(("  dlp_incident: { enabled: true }\n", "  dlp_incident: &on { enabled: true }\n"))
    )
    assert "yaml_anchor" in {reason for _, reason, _ in found}


def _diff(*pairs: tuple[str, str]) -> list[tuple[ImpactArea, str, ImpactDirection]]:
    after = compile_insider(edited(*pairs))
    return [
        (d.area, d.path, d.direction) for d in impact.structural_diff(compile_baseline(), after)
    ]


def test_the_same_version_changes_nothing() -> None:
    assert impact.structural_diff(compile_baseline(), compile_baseline()) == []


@pytest.mark.parametrize(
    ("pairs", "expected"),
    [
        pytest.param(
            [("  hr_referral: { enabled: true }\n", "  hr_referral: { enabled: false }\n")],
            [
                (
                    ImpactArea.INSIDER_TRIGGER_KIND,
                    "guardrails.triggerKinds.hr_referral.enabled",
                    D.NARROWER,
                )
            ],
            id="disabling-a-kind-narrows",
        ),
        pytest.param(
            [
                ("  periodDays: 30\n", "  periodDays: 45\n"),
                ("  maxExtensionDays: 30\n", "  maxExtensionDays: 45\n"),
            ],
            [
                (ImpactArea.INSIDER_TIME_LIMIT, "guardrails.review.periodDays", D.WIDER),
                (ImpactArea.INSIDER_TIME_LIMIT, "guardrails.review.maxExtensionDays", D.WIDER),
            ],
            id="a-longer-period-widens",
        ),
        pytest.param(
            [("  noFindingDays: 30\n", "  noFindingDays: 14\n")],
            [(ImpactArea.INSIDER_TIME_LIMIT, "guardrails.retention.noFindingDays", D.NARROWER)],
            id="a-shorter-retention-narrows",
        ),
        pytest.param(
            [("  maxReaders: 4\n", "  maxReaders: 2\n")],
            [(ImpactArea.INSIDER_REVEAL, "guardrails.reveal.maxReaders", D.NARROWER)],
            id="fewer-readers-narrow",
        ),
        pytest.param(
            [("dpiaReference: DPIA-2026-007 (demo)\n", "dpiaReference: DPIA-2027-001\n")],
            [(ImpactArea.INSIDER_REFERENCE, "guardrails.dpiaReference", D.BOTH)],
            id="a-new-dpia-reference-needs-the-owner",
        ),
        pytest.param(
            [("    country: LU\n", "    country: DE\n")],
            [
                (
                    ImpactArea.INSIDER_LEGAL_ENTITY,
                    "guardrails.legalEntities.eu-subsidiary.country",
                    D.BOTH,
                )
            ],
            id="another-country-needs-the-owner",
        ),
    ],
)
def test_the_impact_directions(
    pairs: list[tuple[str, str]], expected: list[tuple[ImpactArea, str, ImpactDirection]]
) -> None:
    assert _diff(*pairs) == expected


def test_enabling_a_kind_and_a_new_legal_entity_widen() -> None:
    narrower = compile_insider(
        edited(
            ("  legal_request: { enabled: true }\n", "  legal_request: { enabled: false }\n"),
            ("  eu-subsidiary:\n", "  eu-subsidiary-gone:\n"),
        )
    )
    lines = impact.structural_diff(narrower, compile_baseline())
    assert {(d.path, d.direction) for d in lines} == {
        ("guardrails.triggerKinds.legal_request.enabled", D.WIDER),
        ("guardrails.legalEntities.eu-subsidiary", D.WIDER),
        ("guardrails.legalEntities.eu-subsidiary-gone", D.NARROWER),
    }
    assert all(d.before is None or "Privatbank" not in d.before for d in lines)


def test_free_text_is_only_ever_a_hash() -> None:
    after = compile_insider(
        edited(("    name: Example Privatbank AG\n", "    name: Example Privatbank AG Zurich\n"))
    )
    [line] = impact.structural_diff(compile_baseline(), after)
    assert line.before is not None
    assert line.before.startswith("sha256:")
    assert line.after is not None
    assert line.after.startswith("sha256:")


def test_the_shipped_suite_passes_on_version_one() -> None:
    spec = InsiderSpec()
    suites = spec.load_suites(suite_files())
    run = spec.run_suites(compile_baseline(), suites)
    assert run.passed, run.failures
    assert run.cases_total == 27
    pinned = spec.run_suites(compile_baseline(), suites, pinned_only=True)
    assert pinned.cases_total == 17


def test_a_candidate_that_breaks_the_banks_reading_fails_its_cases() -> None:
    """The no-legal-entity and unlisted-entity cases name ``hr_referral`` but expect a
    refusal: they are still refused, so they do not fail."""
    spec = InsiderSpec()
    suites = spec.load_suites(suite_files())
    candidate = compile_insider(
        edited(
            ("  hr_referral: { enabled: true }\n", "  hr_referral: { enabled: false }\n"),
            ("  noFindingDays: 30\n", "  noFindingDays: 60\n"),
            ("  maxReaders: 4\n", "  maxReaders: 1\n"),
        )
    )
    failed = dict((f.case_id, f.reason) for f in spec.run_suites(candidate, suites).failures)
    assert failed == {
        "hr-referral-opens": suite.ACCEPTED_DIFFERS,
        "no-finding-deleted-after-thirty-days": suite.DUE_DIFFERS,
        "no-finding-runs-from-a-later-release": suite.DUE_DIFFERS,
        "reveal-of-the-default-duration": suite.ACCEPTED_DIFFERS,
        "reveal-of-thirty-days-and-four-readers": suite.ACCEPTED_DIFFERS,
    }
    assert "no-legal-entity-no-case" not in failed


def test_removing_or_changing_a_case_is_seen() -> None:
    files = suite_files()
    changed = {
        **files,
        "deletions": files["deletions"].replace(
            b'dueAt: "2028-11-16T10:00:00+01:00"', b'dueAt: "2029-11-16T10:00:00+01:00"'
        ),
    }
    del changed["triggers"]
    found = suite.compare_suites(suite.load_suites(files), suite.load_suites(changed))
    assert "referred-hr-deleted-after-two-years" in found.changed_case_ids
    assert "never-from-a-ueba-score" in found.removed_case_ids


def test_a_suite_case_is_of_one_kind_and_unique() -> None:
    bad = (
        b"suite: x\nwhy: y\ncases:\n  - id: a\n    reveal: { days: 1, readers: 0 }\n"
        b"    collection: { fromDaysAgo: 1, toDaysAgo: 0 }\n"
    )
    with pytest.raises(ConfigRefusedError):
        suite.load_suites({"x": bad})
    twice = suite_files()["limits"]
    with pytest.raises(ConfigRefusedError) as refused:
        suite.load_suites(
            {"limits": twice, "again": twice.replace(b"suite: limits", b"suite: again")}
        )
    assert "duplicate_value" in {r.reason.value for r in refused.value.refusals}
