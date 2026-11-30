"""FT-031: the ``response`` domain. Version 1 is today's literals byte for byte; each
guardrail refuses with its reason code; a wider version needs the owner approval of a
``soc_lead`` (ADR 0025 Q1), a narrower one does not; there is no shadow evaluation.
"""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from vibesoar_contracts.config import (
    ConfigDomainId,
    ConfigGateCheckName,
    ConfigGateRefusal,
    ConfigVersionStatus,
    ImpactArea,
    ImpactDirection,
)
from vibesoar_contracts.enums import Role
from vibesoar_policy.config.domains import diff_report, spec_for, specs
from vibesoar_policy.config.gate import (
    ConfigVersionFacts,
    ImpactFacts,
    OwnerApprovalFacts,
    PromoteConfirmation,
    SuiteRunFacts,
    config_promotion_allowed,
    owner_approval_needed,
    owner_roles,
)
from vibesoar_policy.config.refusals import ConfigRefusedError, DomainGuardrail, RefusalReason
from vibesoar_policy.config.response import impact, suite
from vibesoar_policy.config.response.active import active_response, use_response
from vibesoar_policy.config.response.compiled import CompiledResponse, PlaybookValues
from vibesoar_policy.config.response.compiler import (
    baseline_documents,
    compile_baseline,
    compile_response,
    load_compiled,
)
from vibesoar_policy.config.response.spec import ResponseSpec
from vibesoar_policy.model import Actor

ROOT = Path(__file__).resolve().parents[3]
GOLDEN = Path(__file__).parent / "golden" / "response-2026-11.json"
CONTENT = ROOT / "config" / "response"
R = RefusalReason
G = DomainGuardrail
W, N, B = ImpactDirection.WIDER, ImpactDirection.NARROWER, ImpactDirection.BOTH
NOW = datetime(2026, 11, 13, 9, 0, tzinfo=UTC)
SHIPPED = {"credential-stealer-response", "ioc-block", "phishing-purge"}

IOC = b"""schemaVersion: 1
playbookId: ioc-block
playbookVersion: 1
values:
  blockedAddressesLimit: 20
  approvalFromRisk: critical
"""


def _refusals(files: dict[str, bytes]) -> set[tuple[str, R, str | None]]:
    with pytest.raises(ConfigRefusedError) as refused:
        compile_response(files)
    return {(r.path, r.reason, r.guardrail_id) for r in refused.value.refusals}


def test_the_baseline_is_the_golden_snapshot_byte_for_byte() -> None:
    assert compile_baseline().to_json() == GOLDEN.read_text(encoding="utf-8")


def test_the_golden_snapshot_loads_back_and_hashes_the_same() -> None:
    loaded = load_compiled(GOLDEN.read_text(encoding="utf-8"))
    assert loaded.sha256() == compile_baseline().sha256()


def test_version_1_gives_every_shipped_playbook_todays_literals() -> None:
    baseline = compile_baseline()
    assert set(baseline.playbooks) == SHIPPED
    stealer = baseline.values_for("credential-stealer-response")
    assert stealer is not None
    assert stealer.playbook_version == 1
    assert dict(stealer.values) == {
        "isolationType": "Full",
        "iocExpirationDays": 90,
        "furtherDevicesLimit": 5,
        "approvalFromRisk": "critical",
        "excludedServiceTiers": (),
    }
    purge = baseline.values_for("phishing-purge")
    assert purge is not None
    assert purge.values["purgeType"] == "softDelete"


def test_the_demo_content_is_the_shipped_baseline_byte_for_byte() -> None:
    content = {f.stem: f.read_bytes() for f in sorted(CONTENT.glob("*.yaml"))}
    assert content == baseline_documents()


def test_the_demo_suite_passes_on_the_baseline() -> None:
    files = {f.stem: f.read_bytes() for f in sorted((CONTENT / "tests").glob("*.yaml"))}
    result = suite.run_suites(compile_baseline(), suite.load_suites(files))
    assert result.passed, result.failures
    assert result.cases_total == 5


def test_the_registry_has_the_response_spec() -> None:
    """The shadow is waived by rule: the suite's previews are the evidence."""
    assert [s.domain for s in specs()] == list(ConfigDomainId)
    spec = spec_for(ConfigDomainId.RESPONSE)
    assert isinstance(spec, ResponseSpec)
    assert not spec.people_impact
    assert spec.shadow is not None
    assert spec.guardrails(compile_baseline()).passed


def test_rsp1_a_document_is_its_playbooks() -> None:
    found = _refusals({"phishing-purge": IOC})
    assert found == {("phishing-purge", R.DOCUMENT_NOT_ITS_PLAYBOOK, "RSP1")}


@pytest.mark.parametrize(
    "value", ["'{{ inputs.deviceId }}'", "'x }} y'", "['ok', '{{ config.other }}']"]
)
def test_rsp2_a_value_is_never_a_placeholder(value: str) -> None:
    text = IOC.replace(b"approvalFromRisk: critical", b"label: " + value.encode())
    assert _refusals({"ioc-block": text}) == {
        ("ioc-block.values.label", R.CONFIG_VALUE_NOT_ALLOWED, "RSP2")
    }


@pytest.mark.parametrize(
    ("line", "key"),
    [
        (b"blockedAddressesLimit: 0", "blockedAddressesLimit"),
        (b"blockedAddressesLimit: true", "blockedAddressesLimit"),
        (b"iocExpirationDays: -1", "iocExpirationDays"),
        (b"approvalFromRisk: none", "approvalFromRisk"),
        (b"excludedServiceTiers: [tier0, tier0]", "excludedServiceTiers"),
        (b"excludedServiceTiers: [tier9]", "excludedServiceTiers"),
        (b"excludedServiceTiers: tier0", "excludedServiceTiers"),
    ],
)
def test_rsp3_the_names_with_a_meaning_in_code_keep_it(line: bytes, key: str) -> None:
    lines = [b"schemaVersion: 1", b"playbookId: ioc-block", b"playbookVersion: 1", b"values:"]
    text = b"\n".join([*lines, b"  " + line, b""])
    assert _refusals({"ioc-block": text}) == {
        (f"ioc-block.values.{key}", R.CONFIG_VALUE_OUTSIDE_CEILING, "RSP3")
    }


def test_a_value_is_a_scalar_or_a_list_of_scalars() -> None:
    text = IOC.replace(b"approvalFromRisk: critical", b"nested: {a: 1}")
    found = _refusals({"ioc-block": text})
    assert {reason for _, reason, _ in found} <= {R.WRONG_TYPE, R.INVALID_VALUE, R.UNKNOWN_KEY}
    assert all(path.startswith("ioc-block.values") for path, _, _ in found)


def test_unknown_keys_document_names_and_schema_versions_are_refused() -> None:
    assert {r for _, r, _ in _refusals({"ioc-block": IOC + b"owner: kzimmermann\n"})} == {
        R.UNKNOWN_KEY
    }
    assert _refusals({"Not A Playbook": IOC}) == {("response", R.UNKNOWN_DOCUMENT, None)}
    assert _refusals({"ioc-block": IOC.replace(b"schemaVersion: 1", b"schemaVersion: 2")}) == {
        ("ioc-block.schemaVersion", R.SCHEMA_VERSION, "G1")
    }


def test_a_pipeline_key_is_refused_with_g17() -> None:
    text = IOC + b"config.approve_owner: [soc_lead]\n"
    assert ("ioc-block.config.approve_owner", R.PIPELINE_RIGHTS_IN_CODE, "G17") in _refusals(
        {"ioc-block": text}
    )


def test_load_refuses_a_stored_value_that_breaks_a_guardrail() -> None:
    broken = CompiledResponse({"ioc-block": PlaybookValues("ioc-block", 1, {"xLimit": 0})})
    with pytest.raises(ConfigRefusedError) as refused:
        load_compiled(broken.to_json())
    assert {r.reason for r in refused.value.refusals} == {R.CONFIG_VALUE_OUTSIDE_CEILING}
    with pytest.raises(ConfigRefusedError):
        load_compiled(
            '{"schemaVersion": 1, "playbooks": {"x": {"playbookVersion": 1, '
            '"values": {"a": {"b": 1}}}}}'
        )


def test_a_refusal_never_carries_the_value() -> None:
    text = IOC.replace(b"approvalFromRisk: critical", b"label: '{{ secret-looking-42 }}'")
    for path, _, _ in _refusals({"ioc-block": text}):
        assert "secret" not in path


def test_the_config_sha_names_the_playbook_its_version_and_values() -> None:
    a = PlaybookValues("ioc-block", 1, {"blockedAddressesLimit": 20})
    assert a.sha256() == PlaybookValues("ioc-block", 1, {"blockedAddressesLimit": 20}).sha256()
    assert a.sha256() != PlaybookValues("ioc-block", 2, {"blockedAddressesLimit": 20}).sha256()
    assert a.sha256() != PlaybookValues("ioc-block", 1, {"blockedAddressesLimit": 19}).sha256()
    assert "20" not in repr(a)


SUITE = b"""suite: bank
why: The bank's own cases.
cases:
  - id: ioc-limit
    playbookId: ioc-block
    playbookVersion: 1
    values: {blockedAddressesLimit: 20}
  - id: no-values-for-a-new-playbook
    playbookId: firewall-quarantine
    playbookVersion: 1
    refusal: playbook_config_missing
"""


def test_a_case_pins_values_and_refusals() -> None:
    suites = suite.load_suites({"bank": SUITE})
    assert suite.run_suites(compile_baseline(), suites).passed
    lower = compile_baseline().with_values(
        PlaybookValues("ioc-block", 1, {"blockedAddressesLimit": 10, "approvalFromRisk": "high"})
    )
    result = suite.run_suites(lower, suites)
    assert [(f.case_id, f.reason) for f in result.failures] == [("ioc-limit", "value_changed")]
    newer = compile_baseline().with_values(PlaybookValues("ioc-block", 2, {}))
    assert [f.reason for f in suite.run_suites(newer, suites).failures] == ["values_missing"]


def test_removed_and_changed_cases_are_listed() -> None:
    before = suite.load_suites({"bank": SUITE})
    after = suite.load_suites(
        {"bank": SUITE.replace(b"{blockedAddressesLimit: 20}", b"{blockedAddressesLimit: 10}")}
    )
    found = suite.compare_suites(before, after)
    assert found.changed_case_ids == ("ioc-limit",)
    gone = suite.load_suites({"bank": SUITE.split(b"  - id: no-values")[0]})
    assert suite.compare_suites(before, gone).removed_case_ids == ("no-values-for-a-new-playbook",)


def _with(playbook_id: str, **values: object) -> CompiledResponse:
    entry = compile_baseline().values_for(playbook_id)
    assert entry is not None
    merged: dict[str, object] = {**entry.json_values(), **values}
    return compile_baseline().with_values(PlaybookValues.of(playbook_id, 1, merged))


@pytest.mark.parametrize(
    ("after", "key", "direction"),
    [
        (lambda: _with("ioc-block", blockedAddressesLimit=19), "blockedAddressesLimit", N),
        (lambda: _with("phishing-purge", revokedUsersLimit=10), None, None),
        (lambda: _with("ioc-block", approvalFromRisk="high"), "approvalFromRisk", N),
        (
            lambda: _with("credential-stealer-response", iocExpirationDays=180),
            "iocExpirationDays",
            W,
        ),
        (
            lambda: _with("credential-stealer-response", iocExpirationDays=30),
            "iocExpirationDays",
            N,
        ),
        (
            lambda: _with("credential-stealer-response", excludedServiceTiers=["tier0"]),
            "excludedServiceTiers",
            N,
        ),
        (
            lambda: _with("credential-stealer-response", isolationType="Selective"),
            "isolationType",
            B,
        ),
    ],
)
def test_each_change_has_its_direction(
    after: object, key: str | None, direction: ImpactDirection | None
) -> None:
    assert callable(after)
    candidate = after()
    assert isinstance(candidate, CompiledResponse)
    lines = impact.structural_diff(compile_baseline(), candidate)
    if key is None:
        assert lines == []
        return
    (line,) = lines
    assert line.area is ImpactArea.PLAYBOOK_CONFIG
    assert line.path.endswith(f".values.{key}")
    assert line.direction is direction


def test_a_higher_limit_fewer_tiers_and_a_higher_gate_are_wider() -> None:
    tiers = _with("credential-stealer-response", excludedServiceTiers=["tier0", "tier1"])
    assert impact.direction_of("furtherDevicesLimit", 3, 5) is W
    assert impact.direction_of("approvalFromRisk", "high", "critical") is W
    assert impact.direction_of("approvalFromRisk", "high", None) is W
    assert impact.direction_of("approvalFromRisk", None, "critical") is N
    assert impact.direction_of("excludedServiceTiers", ("tier0", "tier1"), ("tier0",)) is W
    assert impact.direction_of("excludedServiceTiers", ("tier0",), ("tier1",)) is B
    (line,) = impact.structural_diff(tiers, compile_baseline())
    assert line.direction is W
    assert (line.before, line.after) == ("tier0,tier1", "[]")


def test_new_values_are_wider_and_removed_ones_narrower() -> None:
    baseline = compile_baseline()
    added = baseline.with_values(PlaybookValues("firewall-quarantine", 1, {}))
    (line,) = impact.structural_diff(baseline, added)
    assert (line.path, line.after, line.direction) == ("firewall-quarantine", "v1", W)
    removed = CompiledResponse({k: v for k, v in baseline.playbooks.items() if k != "ioc-block"})
    (line,) = impact.structural_diff(baseline, removed)
    assert (line.path, line.before, line.direction) == ("ioc-block", "v1", N)


def _facts(
    after: CompiledResponse, approvals: tuple[OwnerApprovalFacts, ...] = ()
) -> ConfigVersionFacts:
    spec = spec_for(ConfigDomainId.RESPONSE)
    report = diff_report(
        spec,
        impact_id="00000000-0000-4000-8000-000000000031",
        version=2,
        against_version=1,
        before=compile_baseline(),
        after=after,
        now=NOW,
    )
    digest = after.sha256()
    return ConfigVersionFacts(
        domain=ConfigDomainId.RESPONSE,
        version=2,
        commit_sha="c" * 40,
        compiled_sha256=digest,
        status=ConfigVersionStatus.IN_TEST,
        author_id="admin1",
        deployed_by="admin1",
        prod_version=1,
        suite_run=SuiteRunFacts(compiled_sha256=digest, guardrails_passed=True),
        impact=ImpactFacts(
            sha256=report.report_sha256,
            against_version=1,
            directory_synced_at=report.directory_synced_at,
            wider=report.wider,
            narrower=report.narrower,
        ),
        owner_approvals=approvals,
        justification="Phishing purge hard-deletes from now on (SOC lead decision).",
        shadow_not_applicable=spec.shadow.reason if spec.shadow else None,
    )


def _promote(facts: ConfigVersionFacts) -> PromoteConfirmation:
    assert facts.impact is not None
    return PromoteConfirmation(
        commit_sha=facts.commit_sha,
        compiled_sha256=facts.compiled_sha256,
        impact_sha256=facts.impact.sha256,
        reviewed_shadow_evaluation_ids=frozenset(),
        justification="Promoted after review of the previews by the second admin.",
    )


ADMIN2 = Actor(user_id="admin2", roles=frozenset({Role.PLATFORM_ADMIN}))


def _approval(facts: ConfigVersionFacts, role: Role) -> OwnerApprovalFacts:
    assert facts.impact is not None
    return OwnerApprovalFacts(
        approval_id="00000000-0000-4000-8000-000000000032",
        approver_id="kzimmermann",
        approver_roles=frozenset({role}),
        approver_in_owner_group=True,
        compiled_sha256=facts.compiled_sha256,
        impact_sha256=facts.impact.sha256,
    )


def test_a_wider_version_needs_a_soc_leads_approval() -> None:
    """The role comes from the one owner seam (FT-030's ``owner_roles``), not from the facts."""
    wider = _with("phishing-purge", purgeType="hardDelete")
    facts = _facts(wider)
    assert owner_approval_needed(facts)
    gate = config_promotion_allowed(ADMIN2, facts, _promote(facts))
    assert gate.refusal is ConfigGateRefusal.OWNER_APPROVAL_MISSING
    by_approver = _facts(wider, (_approval(facts, Role.APPROVER),))
    assert config_promotion_allowed(ADMIN2, by_approver, _promote(by_approver)).refusal is (
        ConfigGateRefusal.OWNER_APPROVAL_MISSING
    )
    by_lead = _facts(wider, (_approval(facts, Role.SOC_LEAD),))
    gate = config_promotion_allowed(ADMIN2, by_lead, _promote(by_lead))
    assert gate.allowed, gate.checks
    checks = {c.name: c for c in gate.checks}
    assert checks[ConfigGateCheckName.SHADOW].waived
    assert owner_roles(ConfigDomainId.RESPONSE) == frozenset({Role.SOC_LEAD})


def test_a_narrower_version_needs_no_owner_approval() -> None:
    facts = _facts(_with("credential-stealer-response", furtherDevicesLimit=2))
    assert not owner_approval_needed(facts)
    gate = config_promotion_allowed(ADMIN2, facts, _promote(facts))
    assert gate.allowed, gate.checks


def test_nothing_is_active_until_bound() -> None:
    assert active_response() is None
    with spec_for(ConfigDomainId.RESPONSE).bind(compile_baseline()):
        assert active_response() is compile_baseline()
    assert active_response() is None
    with use_response(_with("ioc-block", blockedAddressesLimit=5)) as bound:
        entry = bound.values_for("ioc-block")
        assert entry is not None
        assert entry.values["blockedAddressesLimit"] == 5
    assert G.RSP1.value == "RSP1"
