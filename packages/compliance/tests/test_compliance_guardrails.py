"""Every guardrail of the ``compliance`` domain refuses with its reason code (FT-050), and so
do the schema and the safe reader. Refusals name paths, never values."""

import json

import pytest
from compliance_helpers import FINMA_INITIAL, edited

from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.compiler import (
    baseline_documents,
    compile_baseline,
    compile_compliance,
    load_compiled,
)
from vibesoar_compliance.config.guardrails import check_compiled
from vibesoar_contracts.config import MAX_DOCUMENT_BYTES
from vibesoar_policy.config.refusals import ConfigRefusedError, Refusal, RefusalReason

R = RefusalReason


def _refused(documents: dict[str, bytes]) -> list[Refusal]:
    with pytest.raises(ConfigRefusedError) as caught:
        compile_compliance(documents)
    return list(caught.value.refusals)


def _codes(refusals: list[Refusal]) -> set[tuple[str, str, str | None]]:
    return {(r.path, r.reason.value, r.guardrail_id) for r in refusals}


def test_the_baseline_passes_every_guardrail() -> None:
    assert check_compiled(compile_baseline()) == []


def test_cmp1_a_duplicate_rule_id_is_refused() -> None:
    documents = edited("regime-finma", "- id: full", "- id: initial")
    text = documents["regime-finma"].decode()
    notes = next(line for line in text.splitlines() if line.startswith("  full:"))
    documents["regime-finma"] = text.replace(notes + "\n", "").encode()
    assert _codes(_refused(documents)) == {
        ("regime-finma.regime.deadlines[1].id", "duplicate_value", "CMP1")
    }


def test_cmp1_a_duplicate_control_id_is_refused() -> None:
    documents = edited("framework-nis2-art21", "- id: nis2-21-2-c", "- id: nis2-21-2-a")
    assert {r.reason for r in _refused(documents)} == {R.INVALID_VALUE}, "the schema first"
    base = compile_baseline()
    framework = base.frameworks["nis2-art21"]
    controls = list(framework.framework.controls)
    controls[2] = controls[2].model_copy(update={"id": controls[0].id})
    changed = framework.model_copy(
        update={"framework": framework.framework.model_copy(update={"controls": controls})}
    )
    found = check_compiled(
        CompiledCompliance(regimes=base.regimes, frameworks={"nis2-art21": changed})
    )
    assert ("framework-nis2-art21.framework.controls[2].id", "duplicate_value", "CMP1") in _codes(
        found
    )


def test_cmp1_a_document_whose_id_is_not_its_name_is_refused() -> None:
    documents = baseline_documents()
    documents["regime-finma-copy"] = documents["regime-finma"]
    assert ("regime-finma-copy.regime.id", "document_id_mismatch", "CMP1") in _codes(
        _refused(documents)
    )


def test_cmp2_a_report_that_waits_for_the_classification_alone_is_refused() -> None:
    documents = edited(
        "regime-finma", FINMA_INITIAL, "- { anchor: classified, amount: 24, unit: hours }"
    )
    assert _codes(_refused(documents)) == {
        ("regime-finma.regime.deadlines[0]", "deadline_not_anchored", "CMP2")
    }


def test_cmp2_a_report_running_from_a_later_rule_is_refused() -> None:
    documents = edited(
        "regime-finma",
        FINMA_INITIAL,
        "- { anchor: previous_submission, amount: 24, unit: hours, submissionRef: full }",
    )
    assert _codes(_refused(documents)) == {
        (
            "regime-finma.regime.deadlines[0].offsets[0].submissionRef",
            "submission_ref_order",
            "CMP2",
        ),
        ("regime-finma.regime.deadlines[0]", "deadline_not_anchored", "CMP2"),
    }


def test_cmp2_a_report_running_from_its_own_submission_is_refused() -> None:
    documents = edited("regime-ch-isg", "submissionRef: initial", "submissionRef: completion")
    found = _codes(_refused(documents))
    assert (
        "regime-ch-isg.regime.deadlines[1].offsets[0].submissionRef",
        "submission_ref_order",
        "CMP2",
    ) in found


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (FINMA_INITIAL, "- { anchor: discovered, amount: 8785, unit: hours }"),
        (FINMA_INITIAL, "- { anchor: discovered, amount: 367, unit: days }"),
        (FINMA_INITIAL, "- { anchor: discovered, amount: 13, unit: months }"),
    ],
)
def test_cmp3_an_offset_longer_than_a_year_is_refused(old: str, new: str) -> None:
    assert _codes(_refused(edited("regime-finma", old, new))) == {
        ("regime-finma.regime.deadlines[0].offsets[0].amount", "offset_too_long", "CMP3")
    }


def test_cmp3_a_year_is_allowed() -> None:
    compile_compliance(
        edited("regime-finma", FINMA_INITIAL, "- { anchor: discovered, amount: 8784, unit: hours }")
    )


def test_cmp4_no_regime_for_incidents_is_refused() -> None:
    documents = baseline_documents()
    for name in ("regime-finma", "regime-ch-isg", "regime-dora"):
        text = documents[name].decode()
        documents[name] = text.replace("ticketTypes: [incident]", "ticketTypes: [problem]").encode()
    assert _codes(_refused(documents)) == {("regimes", "no_regime_for_incidents", "CMP4")}


def test_cmp4_one_regime_for_incidents_is_enough() -> None:
    documents = baseline_documents()
    del documents["regime-ch-isg"], documents["regime-dora"]
    assert sorted(compile_compliance(documents).regimes) == ["finma"]


def _without_capabilities() -> CompiledCompliance:
    base = compile_baseline()
    framework = base.frameworks["nis2-art21"]
    controls = [
        c.model_copy(update={"capabilities": []}) if c.id == "nis2-21-2-j" else c
        for c in framework.framework.controls
    ]
    changed = framework.model_copy(
        update={"framework": framework.framework.model_copy(update={"controls": controls})}
    )
    return CompiledCompliance(regimes=base.regimes, frameworks={"nis2-art21": changed})


def test_cmp5_a_control_in_scope_without_a_capability_is_refused() -> None:
    """CMP5 also runs at load, where the schema refuses it first in a document."""
    assert _codes(check_compiled(_without_capabilities())) == {
        (
            "framework-nis2-art21.framework.controls[9].capabilities",
            "control_without_capability",
            "CMP5",
        )
    }


def test_cmp5_refuses_a_stored_value_too() -> None:
    stored = json.loads(compile_baseline().to_json())
    controls = stored["frameworks"]["nis2-art21"]["framework"]["controls"]
    controls[9]["capabilities"] = []
    with pytest.raises(ConfigRefusedError) as caught:
        load_compiled(json.dumps(stored))
    assert {(r.reason, r.guardrail_id) for r in caught.value.refusals} == {
        (R.NOT_ROUND_TRIP, "G16")
    }


def test_cmp5_an_undefined_evidence_query_is_refused_in_a_document() -> None:
    documents = edited(
        "framework-nis2-art21", "evidenceQueries: [vulnerabilities-open]", "evidenceQueries: [nope]"
    )
    assert {r.reason for r in _refused(documents)} == {R.INVALID_VALUE}


def test_an_unknown_key_is_refused_with_its_path() -> None:
    documents = edited("regime-finma", "validated: false", "validated: false\nreviewed: true")
    assert _codes(_refused(documents)) == {("regime-finma.reviewed", "unknown_key", "G1")}


def test_a_snake_case_key_is_refused() -> None:
    documents = edited("regime-finma", "ticketTypes:", "ticket_types:")
    assert ("regime-finma.ticketTypes", "missing_key", "G1") in _codes(_refused(documents))


def test_a_snake_case_key_with_a_default_is_never_dropped_silently() -> None:
    documents = edited(
        "regime-dora", "extendOverWeekends: true", "extend_over_weekends: true", count=2
    )
    assert _codes(_refused(documents)) == {
        ("regime-dora.regime.deadlines[1].extend_over_weekends", "unknown_key", "G1"),
        ("regime-dora.regime.deadlines[2].extend_over_weekends", "unknown_key", "G1"),
    }


def test_a_quoted_number_is_refused() -> None:
    documents = edited("regime-finma", "amount: 24,", 'amount: "24",')
    assert {r.reason for r in _refused(documents)} == {R.WRONG_TYPE}


def test_an_unknown_anchor_is_refused() -> None:
    documents = edited(
        "regime-finma", "anchor: discovered, amount: 24", "anchor: noticed, amount: 24"
    )
    assert {r.reason for r in _refused(documents)} == {R.UNKNOWN_VALUE}


def test_a_yaml_anchor_is_refused() -> None:
    documents = edited("regime-finma", "calendar:", "calendar: &cal")
    assert {r.reason for r in _refused(documents)} == {R.YAML_ANCHOR}


def test_a_pipeline_key_is_refused_by_g17() -> None:
    documents = edited("regime-finma", "validated: false", "validated: false\nconfig.promote: x")
    assert ("regime-finma.config.promote", "pipeline_rights_in_code", "G17") in _codes(
        _refused(documents)
    )


def test_a_wrong_schema_version_is_refused() -> None:
    documents = edited("regime-finma", "schemaVersion: 1", "schemaVersion: 2")
    assert _codes(_refused(documents)) == {("regime-finma.schemaVersion", "schema_version", "G1")}


def test_an_unknown_document_name_is_refused() -> None:
    documents = baseline_documents()
    documents["finma"] = documents.pop("regime-finma")
    assert _codes(_refused(documents)) == {("finma", "unknown_document", None)}


def test_more_than_256_kib_is_refused_before_parsing() -> None:
    documents = baseline_documents()
    documents["regime-finma"] += b"#" * MAX_DOCUMENT_BYTES
    assert {r.reason for r in _refused(documents)} == {R.TOO_LARGE}


def test_a_stored_value_that_does_not_read_back_is_refused() -> None:
    with pytest.raises(ConfigRefusedError) as caught:
        load_compiled('{"domain": "compliance", "schemaVersion": 1, "regimes": {}, "x": 1}')
    assert [(r.path, r.reason, r.guardrail_id) for r in caught.value.refusals] == [
        ("compiled", R.NOT_ROUND_TRIP, "G16")
    ]
