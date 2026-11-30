"""AN-012 (ADR 0028 PD6): the ``privacy`` configuration domain.

The shipped baseline is version 1, ``config/privacy/breach.yaml`` is its byte-identical
copy, and its compiled value is the golden snapshot. Every guardrail PRV1 to PRV6 refuses
with its reason code, from a document and again on load (G16). The registry lists the spec.
"""

import json
from pathlib import Path

import pytest
from privacy_helpers import CONFIG, GOLDEN, ROOT, edited, shipped

from vibesoar_compliance.privacy.compiler import (
    baseline_documents,
    compile_baseline,
    compile_privacy,
    load_compiled,
)
from vibesoar_compliance.privacy.spec import PrivacySpec
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_policy.active import use_policy
from vibesoar_policy.breaches import steps_match
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.config.domains import spec_for
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail

RBAC_NEXT = ROOT / "config/rbac/next"


def _refused(files: dict[str, bytes]) -> set[tuple[str, str, str | None]]:
    with pytest.raises(ConfigRefusedError) as refused:
        compile_privacy(files)
    return {(r.path, r.reason.value, r.guardrail_id) for r in refused.value.refusals}


def test_the_baseline_is_version_one_and_the_demo_copy_is_byte_identical() -> None:
    assert set(baseline_documents()) == {"breach"}
    assert (CONFIG / "breach.yaml").read_bytes() == shipped()
    assert sorted(p.name for p in CONFIG.glob("*.yaml")) == ["breach.yaml"]


def test_the_baseline_equals_the_golden_snapshot() -> None:
    """Version 1 never changes: regenerate the snapshot only with a new version's ADR."""
    assert compile_baseline().to_json() == GOLDEN.read_text()


def test_the_shipped_method_is_not_validated() -> None:
    """Decision support, not legal advice: the bank's DPO and Legal validate it."""
    assert compile_baseline().breach.validated is False


def test_the_compiled_value_round_trips() -> None:
    compiled = compile_baseline()
    loaded = load_compiled(compiled.to_json())
    assert loaded.to_json() == compiled.to_json()
    assert loaded.sha256() == compiled.sha256()


def test_the_registry_lists_the_privacy_spec() -> None:
    spec = spec_for(ConfigDomainId.PRIVACY)
    assert isinstance(spec, PrivacySpec)
    assert spec.documents == ("breach",)
    assert spec.people_impact is False
    assert spec.shadow is not None
    assert spec.owner_approves_every_change is not None
    assert spec.baseline().sha256() == compile_baseline().sha256()


def test_the_controllers_match_the_breach_steps_of_the_demo_rbac_version() -> None:
    """``breach_steps_mismatch`` (AN-010) compares the ``rbac`` steps with these teams: the
    demo's next ``rbac`` version names exactly the DPO team of each shipped controller."""
    documents = {p.stem: p.read_bytes() for p in RBAC_NEXT.glob("*.yaml")}
    compiled = compile_rbac(documents)
    with use_policy(compiled.policy):
        for controller_id, controller in compile_baseline().breach.controllers.items():
            assert controller.dpo_team is not None
            assert steps_match(controller_id, controller.dpo_team), controller_id
            assert not steps_match(controller_id, "soc-l2")


PRV_CASES = [
    pytest.param(
        ("    jurisdiction: LU\n", "    jurisdiction: other\n"),
        (
            "breach.controllers.eu-subsidiary.jurisdiction",
            "controller_jurisdiction_invalid",
            "PRV1",
        ),
        id="prv1-jurisdiction-other",
    ),
    pytest.param(
        ("    jurisdiction: CH\n", ""),
        (
            "breach.controllers.example-privatbank-ag.jurisdiction",
            "controller_jurisdiction_invalid",
            "PRV1",
        ),
        id="prv1-no-jurisdiction",
    ),
    pytest.param(
        ("    dpoTeam: dpo-eu\n", ""),
        ("breach.controllers.eu-subsidiary.dpoTeam", "controller_without_dpo_team", "PRV1"),
        id="prv1-no-dpo-team",
    ),
    pytest.param(
        ("    dpoTeam: dpo-ch\n", "    dpoTeam: knots-canary\n"),
        ("breach.controllers.example-privatbank-ag.dpoTeam", "system_team", "PRV1"),
        id="prv1-system-team",
    ),
    pytest.param(
        (
            "    medium: { low: unlikely, medium: risk, high: high }\n",
            "    medium: { low: unlikely, medium: risk }\n",
        ),
        ("breach.riskMethod.matrix.medium.high", "risk_matrix_incomplete", "PRV2"),
        id="prv2-cell-missing",
    ),
    pytest.param(
        ("      severity: medium\n", "      severity: low\n"),
        (
            "breach.riskMethod.floors.sensitive_or_credentials.severity",
            "floor_raises_nothing",
            "PRV3",
        ),
        id="prv3-floor-at-low",
    ),
    pytest.param(
        ("      categories: [client_identifying]\n", "      categories: [client_secret]\n"),
        (
            "breach.riskMethod.floors.client_identifying.categories[0]",
            "floor_raises_nothing",
            "PRV3",
        ),
        id="prv3-floor-outside-the-vocabulary",
    ),
    pytest.param(
        (
            "    high: { low: risk, medium: high, high: high }\n",
            "    high: { low: risk, medium: high, high: risk }\n",
        ),
        ("breach.riskMethod.matrix.high.high", "floor_lowers_rating", "PRV3"),
        id="prv3-a-higher-severity-gives-a-lower-rating",
    ),
    pytest.param(
        (
            "      contact:\n        heading: Who to contact\n        guidance: The contact point"
            " for questions, for example the data protection officer.\n",
            "",
        ),
        ("breach.noticeTemplates.letter.sections.contact", "notice_section_missing", "PRV4"),
        id="prv4-no-contact-section",
    ),
    pytest.param(
        ("  years: 10\n", "  years: 1\n"),
        ("breach.retention.years", "retention_too_short", "PRV5"),
        id="prv5-one-year",
    ),
    pytest.param(
        ("  credentials: { label: Credentials }\n", ""),
        ("breach.dataCategories.credentials", "required_entry_missing", "PRV6"),
        id="prv6-credentials-removed",
    ),
    pytest.param(
        (
            "  special_category: { label: Special category data, sensitive: true }\n",
            "  special_category: { label: Special category data }\n",
        ),
        ("breach.dataCategories.special_category.sensitive", "required_mark_missing", "PRV6"),
        id="prv6-special-category-not-sensitive",
    ),
    pytest.param(
        (", clientIdentifying: true }", " }"),
        (
            "breach.dataCategories.client_identifying.clientIdentifying",
            "required_mark_missing",
            "PRV6",
        ),
        id="prv6-cid-mark-removed",
    ),
]


@pytest.mark.parametrize(("edit", "expected"), PRV_CASES)
def test_each_guardrail_refuses_with_its_code(
    edit: tuple[str, str], expected: tuple[str, str, str]
) -> None:
    found = _refused(edited(edit))
    assert expected in found, found


def test_removing_a_kept_category_also_refuses_the_floor_that_names_it() -> None:
    found = _refused(
        edited(
            (
                "  criminal_proceedings:"
                " { label: Criminal proceedings and sanctions, sensitive: true }\n",
                "",
            )
        )
    )
    assert ("breach.dataCategories.criminal_proceedings", "required_entry_missing", "PRV6") in found
    assert (
        "breach.riskMethod.floors.sensitive_or_credentials.categories[1]",
        "floor_raises_nothing",
        "PRV3",
    ) in found


def test_the_guardrails_run_again_on_load() -> None:
    """G16: a stored value the guardrails refuse is never loaded, whatever wrote it."""
    stored = json.loads(compile_baseline().to_json())
    stored["breach"]["retention"]["years"] = 1
    del stored["breach"]["noticeTemplates"]["letter"]["sections"]["measures"]
    with pytest.raises(ConfigRefusedError) as refused:
        load_compiled(json.dumps(stored))
    assert {(r.reason.value, r.guardrail_id) for r in refused.value.refusals} == {
        ("retention_too_short", "PRV5"),
        ("notice_section_missing", "PRV4"),
    }


def test_an_unreadable_stored_value_is_not_round_trip() -> None:
    stored = json.loads(compile_baseline().to_json())
    stored["breach"]["unknownKey"] = True
    with pytest.raises(ConfigRefusedError) as refused:
        load_compiled(json.dumps(stored))
    [only] = refused.value.refusals
    assert (only.path, only.reason.value, only.guardrail) == (
        "compiled",
        "not_round_trip",
        Guardrail.G16,
    )


def test_only_the_breach_document_is_known() -> None:
    assert ("privacy", "unknown_document", None) in _refused({**edited(), "matrix": b"x: 1\n"})
    assert _refused({}) == {("breach", "missing_document", None)}


@pytest.mark.parametrize(
    ("edit", "expected"),
    [
        (
            ("retention:\n", "retention:\n  months: 3\n"),
            ("breach.retention.months", "unknown_key", "G1"),
        ),
        (
            ("    dpoTeam: dpo-ch\n", "    dpo_team: dpo-ch\n"),
            ("breach.controllers.example-privatbank-ag.dpo_team", "unknown_key", "G1"),
        ),
        (("  years: 10\n", '  years: "10"\n'), ("breach.retention.years", "wrong_type", "G1")),
        (
            ("    low: { low: unlikely,", "    low: { low: maybe,"),
            ("breach.riskMethod.matrix.low.low", "unknown_value", "G1"),
        ),
        (
            ("schemaVersion: 1\n", "schemaVersion: 2\n"),
            ("breach.schemaVersion", "schema_version", "G1"),
        ),
        (
            ("retention:\n", "retention:\n  config.promote: true\n"),
            ("breach.retention.config.promote", "pipeline_rights_in_code", "G17"),
        ),
    ],
)
def test_the_schema_is_strict(edit: tuple[str, str], expected: tuple[str, str, str]) -> None:
    assert expected in _refused(edited(edit))


def test_yaml_anchors_are_refused() -> None:
    found = _refused(
        edited(("  contact: { label: Contact data }\n", "  contact: &c { label: Contact data }\n"))
    )
    assert {reason for _, reason, _ in found} & {"yaml_anchor"}


def test_a_compiled_value_of_another_domain_is_a_programming_error() -> None:
    from vibesoar_policy.config.domains import DomainMismatchError
    from vibesoar_policy.config.sla.compiler import compile_baseline as sla_baseline

    with pytest.raises(DomainMismatchError):
        PrivacySpec().guardrails(sla_baseline())


def test_the_spec_counts_one_decision_per_guardrail() -> None:
    run = PrivacySpec().guardrails(compile_baseline())
    assert (run.decisions, run.failure_count, run.passed) == (6, 0, True)


def test_no_value_reaches_a_repr() -> None:
    assert repr(compile_baseline()) == "CompiledPrivacy(controllers=2)"
    assert "Privatbank" not in str(compile_baseline())


def test_the_demo_copy_has_no_real_names() -> None:
    text = (CONFIG / "breach.yaml").read_text()
    assert "Example Privatbank" in text
    assert not [line for line in text.splitlines() if "@" in line]


def test_the_config_folder_has_a_readme() -> None:
    assert Path(CONFIG / "README.md").is_file()
