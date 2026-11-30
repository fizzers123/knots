"""AN-071: the content lint's inputs, findings and rule sources, without a database.

- A rule that is not waivable (the engine's flag: KL-1 to KL-11, KL-22, KL-31) gives a
  finding whose waiver request is refused ``lint_not_waivable``: one rule of each group,
  linted from its bad example by the real engine and read as the store reads it.
- A bank's finding (``BL-<n>``) enters the gate as a KNOTS finding does.
- An unreadable bank rule set refuses every promotion and shows KNOTS's findings with the
  note ``bank_rules_unavailable`` (the seam AN-074 fills).
- The hash a waiver binds to changes with the file and with what its checks read.
- A missing ruff never blocks.
"""

from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from knots.lint import KNOTS_RULES, ContentKind, lint, lint_sample
from knots.lint.cli import UsageError
from pydantic import JsonValue

from vibesoar_api.content_lint import engine, rules, store
from vibesoar_api.content_lint.engine import LintInput
from vibesoar_api.content_lint.facts import finding_facts
from vibesoar_api.content_lint_bank import BankRules
from vibesoar_api.main import create_app
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.lint import (
    BANK_RULES_UNAVAILABLE,
    LINT_CONFIG_UNAVAILABLE,
    LintContentKind,
    LintRefusal,
)
from vibesoar_policy.config.fence import fenced
from vibesoar_policy.config.lint.active import use_lint
from vibesoar_policy.config.lint.compiler import compile_baseline as compile_lint_baseline
from vibesoar_policy.lint import LintFacts, LintGateRefusal, lint_outcome, waiver_request_refusal

NOW = datetime(2026, 11, 24, 9, 0, tzinfo=UTC)
KINDS = {
    ContentKind.NOTEBOOK: LintContentKind.NOTEBOOK,
    ContentKind.LEGACY_FLOW: LintContentKind.LEGACY_FLOW,
    ContentKind.ACTION_SCRIPT: LintContentKind.ACTION_SCRIPT,
    ContentKind.DETECTION_RULE: LintContentKind.DETECTION_RULE,
    ContentKind.PLAYBOOK: LintContentKind.DETECTION_RULE,
}


def _stored(rule_id: str) -> store.Stored:
    """The bad example of ``rule_id`` linted by the engine and read back as the store
    reads a stored result."""
    sample = KNOTS_RULES.rule(rule_id).bad
    item = LintInput(KINDS[sample.kind], "capabilities/detection/x.ipynb", sample.data())
    found = [f for f in lint_sample(sample) if f.rule_id == rule_id]
    assert found, rule_id
    parsed = [store.finding_of(item, f.to_json()) for f in found]
    assert all(p is not None for p in parsed)
    return store.Stored(item, tuple(p for p in parsed if p is not None), ruff_ran=False)


@pytest.mark.parametrize("rule_id", ["KL-2", "KL-11", "KL-22", "KL-31"])
def test_a_waiver_of_a_rule_that_is_not_waivable_is_refused(rule_id: str) -> None:
    stored = _stored(rule_id)
    facts = LintFacts(
        version_ref="v",
        evaluated_at=NOW,
        content_hashes=frozenset({stored.item.sha256}),
        findings=finding_facts([stored]),
    )
    finding = stored.findings[0]
    assert finding.waivable is False
    refusal = waiver_request_refusal(
        facts,
        content_sha256=finding.content_sha256,
        rule_id=finding.rule_id,
        location=finding.location,
        reason="The structural floor of the kernel is never waived; CHG-1.",
        expires_at=NOW + timedelta(days=30),
    )
    assert refusal is LintRefusal.LINT_NOT_WAIVABLE
    assert lint_outcome(facts, excluded=frozenset(), subject_id="admin2").refusal is (
        LintGateRefusal.LINT_BLOCKING
    )


def test_every_rule_the_engine_marks_not_waivable_is_the_floor() -> None:
    floor = {f"KL-{n}" for n in range(1, 12)} | {"KL-22", "KL-31"}
    assert {r.id for r in KNOTS_RULES.rules if not r.waivable} == floor


def test_a_stored_finding_never_carries_a_location_the_contract_cannot() -> None:
    item = LintInput(LintContentKind.DETECTION_RULE, "flows/x/rules/a.yaml", b"title: x\n")
    raw: dict[str, JsonValue] = {
        "ruleId": "KL-29",
        "severity": "warning",
        "title": "t",
        "location": "detection.sélection|contains",
        "message": "m",
        "fix": "f",
        "example": "e",
        "waivable": True,
    }
    found = store.finding_of(item, raw)
    assert found is not None
    assert found.location.startswith("loc-")
    assert store.location_key("cell2:line4") == "cell2:line4"
    assert store.finding_of(item, {**raw, "severity": "fatal"}) is None


def test_a_detection_rule_is_linted_with_its_comments() -> None:
    """AN-082: the parser drops comments, so the engine passes the text for KL-33."""
    text = KNOTS_RULES.rule("KL-29").good.cells[0]
    clean = LintInput(LintContentKind.DETECTION_RULE, "flows/x/rules/a.yaml", text.encode())
    noted = LintInput(
        LintContentKind.DETECTION_RULE, "flows/x/rules/a.yaml", (text + "# a note\n").encode()
    )
    assert [f.rule_id for f in lint(engine.content_of(clean))] == []
    found = [(f.rule_id, f.severity.value) for f in lint(engine.content_of(noted))]
    assert found == [("KL-33", "warning")]


def test_the_hash_changes_with_the_file_and_with_what_its_checks_read() -> None:
    base = LintInput(LintContentKind.NOTEBOOK, "p", b"{}", stem="s")
    assert base.sha256 == engine.sha256(b"{}")
    with_tests = LintInput(LintContentKind.NOTEBOOK, "p", b"{}", stem="s", scenarios=(b"a",))
    other_tests = LintInput(LintContentKind.NOTEBOOK, "p", b"{}", stem="s", scenarios=(b"b",))
    assert len({base.sha256, with_tests.sha256, other_tests.sha256}) == 3
    assert LintInput(LintContentKind.NOTEBOOK, "elsewhere", b"{}").sha256 == base.sha256


def test_the_bank_rules_of_the_lint_domain_are_the_promotion_rules() -> None:
    """AN-074 wired: the API's start installs the ``lint`` domain's loaded version. Creating
    the app runs its setup hooks, content_lint_bank's among them."""
    create_app()
    assert isinstance(rules.rule_source(), BankRules)
    compiled = compile_lint_baseline()
    with use_lint(compiled):
        active = rules.promotion_rules()
        shown = rules.display_rules()
    assert active.extra is compiled.rule_set
    assert active.sha256 == rules.combined_sha256(compiled.sha256()) != rules.KNOTS_RULES_SHA256
    assert (shown.extra, shown.sha256, shown.note) == (compiled.rule_set, active.sha256, None)


@pytest.mark.parametrize("fence", [False, True], ids=["nothing-loaded", "domain-down"])
def test_an_unavailable_bank_rule_set_refuses_promotion_and_shows_a_note(fence: bool) -> None:
    """Fail closed: without a loaded ``lint`` version, or with the domain fenced off for a
    job, every promotion is refused ``lint_config_unavailable``; the sync and the page show
    KNOTS's findings with the note ``bank_rules_unavailable``."""
    with ExitStack() as stack:
        stack.enter_context(rules.using(BankRules()))
        if fence:
            stack.enter_context(use_lint(compile_lint_baseline()))
            stack.enter_context(fenced({ConfigDomainId.LINT}))
        with pytest.raises(rules.BankRulesUnavailableError) as refused:
            rules.promotion_rules()
        shown = rules.display_rules()
    assert refused.value.reason == LINT_CONFIG_UNAVAILABLE
    assert (shown.extra, shown.note) == (None, BANK_RULES_UNAVAILABLE)
    assert shown.sha256 == rules.KNOTS_RULES_SHA256


def test_an_unavailable_bank_rule_set_refuses_each_gate_by_name() -> None:
    facts = LintFacts(
        version_ref="v", evaluated_at=NOW, available=False, bank_rules_unavailable=True
    )
    outcome = lint_outcome(facts, excluded=frozenset(), subject_id="admin2")
    assert outcome.refusal is LintGateRefusal.LINT_CONFIG_UNAVAILABLE
    refusal = waiver_request_refusal(
        facts,
        content_sha256="a" * 64,
        rule_id="KL-12",
        location="cell1:line1",
        reason="A reason that is long enough to be one; CHG-1.",
        expires_at=NOW + timedelta(days=1),
    )
    assert refusal is LintRefusal.LINT_CONFIG_UNAVAILABLE


def test_a_process_that_never_installed_the_bank_source_refuses_every_promotion() -> None:
    """The worker never installs it (no worker job reads the lint domain, AN-074): a gate
    reached there would refuse, never lint with KNOTS's rules alone."""
    with rules.using(rules.Unconfigured()):
        with pytest.raises(rules.BankRulesUnavailableError) as refused:
            rules.promotion_rules()
        shown = rules.display_rules()
    assert refused.value.reason == LINT_CONFIG_UNAVAILABLE
    assert (shown.extra, shown.note) == (None, BANK_RULES_UNAVAILABLE)


def test_the_knots_only_source_stays_for_the_editor_and_tests() -> None:
    with rules.using(rules.KnotsOnly()):
        assert rules.promotion_rules() is rules.KNOTS_ONLY
        assert rules.display_rules() is rules.KNOTS_ONLY


def test_the_knots_rule_hash_names_the_rules_and_the_engine() -> None:
    assert rules.knots_rules_sha256() == rules.KNOTS_RULES_SHA256
    assert rules.combined_sha256("e" * 64) != rules.KNOTS_RULES_SHA256


def test_a_missing_ruff_never_blocks(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def missing() -> Path:
        raise UsageError("no ruff")

    monkeypatch.setattr(engine, "pinned_ruff", missing)
    assert engine.ruff_binary() is None
    sample = KNOTS_RULES.rule("KL-18").good
    item = LintInput(LintContentKind.NOTEBOOK, "p", sample.data(), stem=sample.stem)
    found, ran = engine.run(item, None, tmp_path / "no-such-ruff")
    assert ran is False
    assert all(f.rule_id != "KL-20" for f in found)
