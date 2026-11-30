"""AN-074: a bank's own lint rules, the configuration domain ``lint``.

The shipped baseline is version 1 and ``config/lint/rules.yaml`` its byte-identical copy;
its compiled value is the golden snapshot. A bank rule finds what it names (every kind,
from a document). It cannot weaken a KNOTS rule: there is no key for it, it cannot take a
KNOTS id or title, its findings come after the KNOTS ones and leave them as they are, and
a blocking one is waivable like a KNOTS blocking rule. Every guardrail refuses with its
reason code, from a document and again on load (G16). The registry lists the spec, the
owner approves every change, and the gate waives the shadow window for the shadow report.
"""

import copy
import json
from pathlib import Path
from typing import cast

import pytest
import yaml
from knots.lint import (
    KNOTS_RULES,
    ActionFacts,
    LintContext,
    Rule,
    RuleSet,
    Severity,
    bank_rules,
    lint,
    lint_sample,
    notebook_bytes_content,
    parse_yaml,
    playbook_content,
    script_bytes_content,
)
from knots.lint.bank import PatternRefusal

from vibesoar_contracts.config import (
    ConfigDomainId,
    ConfigVersionStatus,
    ImpactArea,
    ImpactDirection,
)
from vibesoar_contracts.lint_rules import LintDocumentModel, LintRulesDocument
from vibesoar_policy.config.domains import DomainMismatchError, NotApplicable, spec_for
from vibesoar_policy.config.gate import ConfigVersionFacts, ImpactFacts, owner_approval_needed
from vibesoar_policy.config.lint import impact, suite
from vibesoar_policy.config.lint.compiled import CompiledLint, sample_of
from vibesoar_policy.config.lint.compiler import (
    baseline_documents,
    compile_baseline,
    compile_lint,
    load_compiled,
)
from vibesoar_policy.config.lint.guardrails import check_compiled, lnt3_waivable
from vibesoar_policy.config.lint.spec import LintSpec
from vibesoar_policy.config.lint.vocabulary import EVERY_CHANGE, NO_SHADOW_WINDOW
from vibesoar_policy.config.refusals import ConfigRefusedError, RefusalReason
from vibesoar_policy.config.schema import DocumentModel, validate
from vibesoar_policy.config.sla.compiler import compile_baseline as sla_baseline
from vibesoar_policy.config.yaml_safe import Plain

SINGLE_POLICY_SOURCE = True
ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / "config" / "lint"
GOLDEN = Path(__file__).resolve().parent / "golden" / "lint-2026-11.snapshot"
D = ImpactDirection
type Doc = dict[str, object]
SOCKET_SCRIPT = (
    "import socket\n\nfrom knots.connector import ActionContext\n\n\n"
    "def run(ctx: ActionContext) -> None:\n    pass\n"
)


def shipped() -> Doc:
    loaded = yaml.safe_load(baseline_documents()["rules"])
    assert isinstance(loaded, dict)
    return cast("Doc", loaded)


def rules_of(doc: Doc) -> list[Doc]:
    return cast("list[Doc]", doc["rules"])


def files(doc: Doc) -> dict[str, bytes]:
    return {"rules": yaml.safe_dump(doc, sort_keys=False).encode()}


def with_rule(index: int, **changes: object) -> Doc:
    doc = copy.deepcopy(shipped())
    rules_of(doc)[index].update(changes)
    return doc


def refused(doc: Doc) -> set[tuple[str, str, str | None]]:
    with pytest.raises(ConfigRefusedError) as error:
        compile_lint(files(doc))
    return {(r.path, r.reason.value, r.guardrail_id) for r in error.value.refusals}


def suite_files() -> dict[str, bytes]:
    return {p.stem: p.read_bytes() for p in sorted((CONFIG / "tests").glob("*.yaml"))}


def test_config_lint_is_the_shipped_baseline_byte_for_byte() -> None:
    assert {p.stem: p.read_bytes() for p in CONFIG.glob("*.yaml")} == baseline_documents()


def test_the_baseline_compiles_to_the_golden_snapshot() -> None:
    assert compile_baseline().to_json() == GOLDEN.read_text(encoding="utf-8")


def test_the_baseline_has_one_example_rule_per_kind() -> None:
    kinds = [rule.kind.value for rule in compile_baseline().rules.rules]
    assert kinds == [
        "forbidden_import",
        "forbidden_call",
        "forbidden_literal",
        "required_metadata",
        "playbook_action",
    ]
    assert compile_baseline().rule_ids == ("BL-1", "BL-2", "BL-3", "BL-4", "BL-5")


def test_every_example_path_of_the_baseline_is_in_the_repository() -> None:
    for rule in compile_baseline().rules.rules:
        assert (ROOT / rule.example).is_file(), rule.id


def test_the_stored_value_loads_again() -> None:
    compiled = compile_baseline()
    assert load_compiled(compiled.to_json()).sha256() == compiled.sha256()


def test_a_stored_value_that_is_not_a_round_trip_is_refused() -> None:
    with pytest.raises(ConfigRefusedError) as error:
        load_compiled('{"domain": "lint"}')
    assert error.value.refusals[0].reason is RefusalReason.NOT_ROUND_TRIP


def test_the_bank_suite_passes_on_version_one() -> None:
    suites = suite.load_suites(suite_files())
    result = suite.run_suites(compile_baseline(), suites)
    assert result.passed, result.failures
    assert result.cases_total == 11
    pinned = suite.run_suites(compile_baseline(), suites, pinned_only=True)
    assert pinned.cases_total == 5


def _shipped_content() -> list[tuple[str, bytes, bool]]:
    found = [(p.stem, p.read_bytes(), False) for p in (ROOT / "capabilities").rglob("*.ipynb")]
    found += [(p.parent.name, p.read_bytes(), False) for p in (ROOT / "flows").glob("*/flow.ipynb")]
    found += [
        (p.stem, p.read_bytes(), True)
        for p in (ROOT / "scripts" / "demo_connectors").rglob("actions/*.py")
    ]
    return found


def test_the_shipped_playbooks_pass_every_shipped_bank_rule() -> None:
    """The worker's library with the facts of its actions as the playbook examples state
    them (high risk, a dry run): no shipped playbook checks out a privileged account."""
    library = ROOT / "apps" / "worker" / "src" / "vibesoar_worker" / "playbooks" / "library"
    files = sorted(library.glob("*.yaml"))
    assert len(files) >= 3
    rules = compile_baseline().rule_set
    for path in files:
        document = parse_yaml(path.read_bytes())
        actions = {
            str(step.get("actionId")): ActionFacts("high", destructive=True)
            for step in _walk(document)
        }
        content = playbook_content(document, LintContext(actions=actions))
        assert rules.run(content) == [], path.name


def _walk(document: object) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    steps = document.get("steps") if isinstance(document, dict) else None
    for step in steps if isinstance(steps, list) else []:
        if isinstance(step, dict):
            found.append(step)
            found.extend(_walk({"steps": step.get("then")}))
            found.extend(_walk({"steps": step.get("otherwise")}))
    return found


def test_the_shipped_content_passes_every_shipped_bank_rule() -> None:
    rules = compile_baseline().rule_set
    contents = _shipped_content()
    assert len(contents) > 100
    for stem, data, is_script in contents:
        content = script_bytes_content(data) if is_script else notebook_bytes_content(data, stem)
        assert rules.run(content) == [], stem


@pytest.mark.parametrize("index", range(5))
def test_each_shipped_rule_finds_its_bad_example_and_not_its_good_one(index: int) -> None:
    compiled = compile_baseline()
    rule = compiled.rules.rules[index]
    found = lint_sample(sample_of(rule.bad), compiled.rule_set)
    assert [f.rule_id for f in found if f.rule_id.startswith("BL-")] == [rule.id]
    assert lint_sample(sample_of(rule.good), compiled.rule_set) == []


def test_a_finding_carries_the_rules_three_parts_and_no_value() -> None:
    compiled = compile_baseline()
    bl3 = compiled.rules.rules[2]
    found = lint_sample(sample_of(bl3.bad), compiled.rule_set)
    [finding] = [f for f in found if f.rule_id.startswith("BL-")]
    assert finding.rule_id == "BL-3"
    assert finding.severity is Severity.BLOCKING
    assert finding.message == bl3.message
    assert finding.fix == bl3.fix
    assert finding.example == bl3.example
    assert finding.location.key() == "line5"
    for each in found:
        assert "srv01" not in " ".join(str(v) for v in each.to_json().values())


def test_a_case_that_names_a_rule_the_content_does_not_hit_fails() -> None:
    suites = suite.load_suites(suite_files())
    doc = with_rule(1, calls=["hashlib.sha1"])
    bad = rules_of(doc)[1]["bad"]
    assert isinstance(bad, dict)
    bad["cells"] = [cell.replace("md5", "sha1") for cell in cast("list[str]", bad["cells"])]
    result = suite.run_suites(compile_lint(files(doc)), suites)
    assert [(f.case_id, f.reason) for f in result.failures] == [
        ("md5-through-an-alias", suite.FINDING_MISSING)
    ]


@pytest.mark.parametrize(
    "key",
    ["disable", "disables", "waive", "waivers", "overrides", "severityOf", "allow", "replaces"],
)
def test_there_is_no_key_to_disable_waive_lower_or_replace_a_rule(key: str) -> None:
    doc = with_rule(0, **{key: ["KL-2"]})
    assert (f"rules[0].{key}", "unknown_key", "G1") in refused(doc)


def test_no_top_level_key_lowers_a_knots_rule_either() -> None:
    doc = copy.deepcopy(shipped())
    doc["knotsRules"] = {"KL-2": "warning"}
    assert ("rules.knotsRules", "unknown_key", "G1") in refused(doc)


@pytest.mark.parametrize("rule_id", ["KL-2", "KL-1", "VL-1", "BL-0", "AB-1"])
def test_lnt1_a_bank_rule_never_takes_another_id(rule_id: str) -> None:
    doc = with_rule(0, id=rule_id, severity="warning")
    assert refused(doc) == {("rules[0].id", "rule_id_not_bank", "LNT1")}


def test_lnt1_an_id_is_used_once() -> None:
    assert ("rules[1].id", "duplicate_value", "LNT1") in refused(with_rule(1, id="BL-1"))


@pytest.mark.parametrize("field", ["title", "message", "fix"])
def test_lnt2_no_text_names_a_knots_rule(field: str) -> None:
    doc = with_rule(0, **{field: "Use this instead of KL-2 for scripts, said the review."})
    assert (f"rules[0].{field}", "names_knots_rule", "LNT2") in refused(doc)


def test_lnt2_a_title_is_never_a_knots_rules_title() -> None:
    title = KNOTS_RULES.rule("KL-2").title.upper()
    assert refused(with_rule(0, title=title)) == {("rules[0].title", "shadows_knots_rule", "LNT2")}


def test_lnt3_every_bank_rule_is_waivable() -> None:
    compiled = compile_baseline()
    assert all(rule.waivable for rule in compiled.rule_set.rules)
    assert lnt3_waivable(compiled) == []
    floor = Rule(**{**vars(compiled.rule_set.rules[0]), "waivable": False})
    forged = CompiledLint(compiled.rules)
    object.__setattr__(forged, "rule_set", RuleSet((floor,), (), compiled.rule_set.id_pattern))
    assert {(r.path, r.reason.value, r.guardrail_id) for r in lnt3_waivable(forged)} == {
        ("rules[0].severity", "bank_rule_not_waivable", "LNT3")
    }


def test_a_bank_rule_on_what_a_knots_rule_blocks_leaves_the_knots_finding_as_it_is() -> None:
    doc = with_rule(0, modules=["socket"], appliesTo=["notebook", "legacy_flow", "action_script"])
    bad = rules_of(doc)[0]["bad"]
    assert isinstance(bad, dict)
    bad["cells"] = [SOCKET_SCRIPT]
    compiled = compile_lint(files(doc))
    knots_bad = KNOTS_RULES.rule("KL-2").bad
    alone = lint_sample(knots_bad)
    both = lint_sample(knots_bad, compiled.rule_set)
    assert both[: len(alone)] == alone
    assert alone[0].severity is Severity.BLOCKING
    assert not alone[0].waivable
    assert [f.rule_id for f in both[len(alone) :]] == ["BL-1"]
    assert both[-1].severity is Severity.WARNING


def test_the_engine_refuses_a_forged_set_that_takes_a_knots_id() -> None:
    compiled = compile_baseline()
    rule = Rule(**{**vars(compiled.rule_set.rules[0]), "id": "KL-2"})
    with pytest.raises(ValueError, match="BL-"):
        bank_rules((rule,), ())
    forged = RuleSet((rule,), ())
    with pytest.raises(ValueError, match="BL-"):
        lint(script_bytes_content(b"import json\n"), forged)


@pytest.mark.parametrize(
    ("pattern", "reason"),
    [
        ("(?:[a-z]+)+corp", PatternRefusal.NESTED_QUANTIFIER),
        (r"(a)\1", PatternRefusal.BACKREFERENCE),
        ("corp(?=x)", PatternRefusal.LOOKAROUND),
        ("a*", PatternRefusal.MATCHES_EMPTY),
        ("(?i)corp", PatternRefusal.GROUP_CONSTRUCT),
    ],
)
def test_lnt4_a_pattern_outside_the_dialect_is_refused_at_compile_and_load(
    pattern: str, reason: PatternRefusal
) -> None:
    doc = with_rule(2, pattern=pattern)
    assert refused(doc) == {("rules[2].pattern", reason.value, "LNT4")}
    stored = (
        compile_baseline()
        .to_json()
        .replace('"pattern": "[a-z0-9-]+\\\\.corp\\\\.example"', f'"pattern": {_json(pattern)}')
    )
    assert stored != compile_baseline().to_json()
    with pytest.raises(ConfigRefusedError) as error:
        load_compiled(stored)
    assert {(r.path, r.reason.value) for r in error.value.refusals} == {
        ("rules[2].pattern", reason.value)
    }


def _json(text: str) -> str:
    return json.dumps(text)


def test_every_pattern_refusal_has_its_reason_code() -> None:
    codes = {reason.value for reason in RefusalReason}
    assert {refusal.value for refusal in PatternRefusal} <= codes


def test_lnt5_the_bad_example_must_find_its_rule() -> None:
    doc = copy.deepcopy(shipped())
    rules_of(doc)[2]["bad"] = copy.deepcopy(rules_of(doc)[2]["good"])
    assert refused(doc) == {("rules[2].bad", "example_does_not_find", "LNT5")}


def test_lnt5_the_good_example_has_no_finding_at_all_not_even_a_knots_one() -> None:
    doc = copy.deepcopy(shipped())
    good = rules_of(doc)[0]["good"]
    assert isinstance(good, dict)
    good["cells"] = [SOCKET_SCRIPT]
    assert refused(doc) == {("rules[0].good", "example_not_clean", "LNT5")}


@pytest.mark.parametrize(
    "path", ["../outside/notebook.ipynb", "/etc/passwd", "https://git.example/x.py", "a/./b.py"]
)
def test_lnt6_the_example_is_a_relative_path_of_the_content_repository(path: str) -> None:
    assert refused(with_rule(0, example=path)) == {
        ("rules[0].example", "example_path_invalid", "LNT6")
    }


def test_lnt7_metadata_is_not_a_kind_of_a_script() -> None:
    found = refused(with_rule(3, appliesTo=["legacy_flow", "action_script"]))
    assert ("rules[3].appliesTo", "rule_kind_not_readable", "LNT7") in found


def test_lnt7_an_example_is_of_a_kind_the_rule_applies_to() -> None:
    assert refused(with_rule(0, appliesTo=["notebook"])) == {
        ("rules[0].bad", "rule_kind_not_readable", "LNT7"),
        ("rules[0].good", "rule_kind_not_readable", "LNT7"),
    }


def test_lnt7_no_bank_rule_reads_a_detection_rule() -> None:
    found = refused(with_rule(0, appliesTo=["action_script", "detection_rule"]))
    assert ("rules[0].appliesTo", "rule_kind_not_readable", "LNT7") in found


def test_lnt7_a_playbook_rule_reads_playbooks_only() -> None:
    found = refused(with_rule(4, appliesTo=["playbook", "notebook"]))
    assert ("rules[4].appliesTo", "rule_kind_not_readable", "LNT7") in found


def test_lnt7_a_requirement_is_listed_once() -> None:
    found = refused(with_rule(4, requires=["approval", "approval"]))
    assert ("rules[4].requires", "duplicate_value", "LNT7") in found


def test_only_a_playbook_example_states_action_facts() -> None:
    doc = copy.deepcopy(shipped())
    good = rules_of(doc)[0]["good"]
    assert isinstance(good, dict)
    good["actions"] = {"pam.checkout_account": {"risk": "high", "supportsDryRun": True}}
    assert any(path.startswith("rules[0].good") for path, _, _ in refused(doc))


def test_lnt7_a_kind_is_listed_once() -> None:
    found = refused(with_rule(0, appliesTo=["action_script", "action_script"]))
    assert ("rules[0].appliesTo", "duplicate_value", "LNT7") in found


def test_the_load_guardrails_run_on_every_load() -> None:
    assert check_compiled(compile_baseline()) == []


def test_snake_case_keys_are_refused() -> None:
    doc = copy.deepcopy(shipped())
    rule = rules_of(doc)[2]
    rule["ignore_case"] = rule.pop("ignoreCase")
    assert ("rules[2].ignore_case", "unknown_key", "G1") in refused(doc)


def test_an_unknown_kind_is_refused() -> None:
    found = refused(with_rule(0, kind="allow_import"))
    assert any(path.startswith("rules[0]") for path, _, _ in found)


def test_only_the_rules_document() -> None:
    with pytest.raises(ConfigRefusedError) as error:
        compile_lint({"rules": baseline_documents()["rules"], "waivers": b"{}"})
    assert error.value.refusals[0].reason is RefusalReason.UNKNOWN_DOCUMENT


def _diff(doc: Doc) -> list[tuple[str, str | None, str | None, ImpactDirection]]:
    lines = impact.structural_diff(compile_baseline(), compile_lint(files(doc)))
    assert all(line.area is ImpactArea.LINT_RULE for line in lines)
    return [(line.path, line.before, line.after, line.direction) for line in lines]


def test_the_same_version_changes_nothing() -> None:
    assert _diff(shipped()) == []


def test_a_rule_removed_is_wider_and_one_added_narrower() -> None:
    doc = copy.deepcopy(shipped())
    removed = rules_of(doc).pop(0)
    assert _diff(doc) == [("rules.BL-1", "warning", None, D.WIDER)]
    removed["id"] = "BL-9"
    rules_of(doc).append(removed)
    assert _diff(doc) == [
        ("rules.BL-1", "warning", None, D.WIDER),
        ("rules.BL-9", None, "warning", D.NARROWER),
    ]


def test_a_lower_severity_is_wider_and_a_higher_narrower() -> None:
    assert _diff(with_rule(1, severity="warning")) == [
        ("rules.BL-2.severity", "blocking", "warning", D.WIDER)
    ]
    assert _diff(with_rule(0, severity="blocking")) == [
        ("rules.BL-1.severity", "warning", "blocking", D.NARROWER)
    ]


def test_the_kinds_and_the_matcher_change_without_quoting_them() -> None:
    doc = with_rule(2, pattern="secret-host", appliesTo=["action_script"])
    bad = rules_of(doc)[2]["bad"]
    assert isinstance(bad, dict)
    bad["cells"] = [
        c.replace("srv01.corp.example", "secret-host") for c in cast("list[str]", bad["cells"])
    ]
    lines = _diff(doc)
    assert lines[0] == (
        "rules.BL-3.appliesTo",
        "action_script,legacy_flow,notebook",
        "action_script",
        D.WIDER,
    )
    assert lines[1][0] == "rules.BL-3.matcher"
    assert lines[1][3] is D.BOTH
    assert all("secret" not in str(value) for line in lines for value in line)


def test_the_registry_lists_the_spec() -> None:
    spec = spec_for(ConfigDomainId.LINT)
    assert isinstance(spec, LintSpec)
    assert spec.documents == ("rules",)
    assert spec.people_impact is False
    assert spec.shadow == NotApplicable(NO_SHADOW_WINDOW)
    assert spec.owner_approves_every_change == EVERY_CHANGE
    assert spec.guardrails(spec.baseline()).passed
    with pytest.raises(DomainMismatchError):
        spec.guardrails(sla_baseline())


def test_the_spec_runs_the_suite_and_compares_it() -> None:
    spec = LintSpec()
    suites = spec.load_suites(suite_files())
    assert spec.run_suites(spec.baseline(), suites).passed
    assert spec.compare_suites(suites, suites).removed_case_ids == ()
    assert spec.compare_suites(suites, spec.load_suites({})).removed_case_ids


def test_the_guardrail_suite_runs_the_examples_too() -> None:
    doc = copy.deepcopy(shipped())
    rules_of(doc)[2]["bad"] = copy.deepcopy(rules_of(doc)[2]["good"])
    unchecked = CompiledLint(LintRulesDocument.model_validate_json(json.dumps(doc)))
    assert check_compiled(unchecked) == []
    run = LintSpec().guardrails(unchecked)
    assert not run.passed
    assert [(f.path, f.reason, f.guardrail) for f in run.failures] == [
        ("rules[2].bad", "example_does_not_find", "LNT5")
    ]


def test_the_owner_approves_every_change_a_narrowing_too() -> None:
    facts = ConfigVersionFacts(
        domain=ConfigDomainId.LINT,
        version=2,
        commit_sha="a" * 40,
        compiled_sha256="b" * 64,
        status=ConfigVersionStatus.IN_TEST,
        author_id="user:author",
        impact=ImpactFacts(
            sha256="c" * 64, against_version=1, directory_synced_at=None, narrower=True
        ),
        owner_approves_every_change=LintSpec().owner_approves_every_change,
    )
    assert owner_approval_needed(facts)


def test_the_binding_makes_the_version_active() -> None:
    from vibesoar_policy.config.lint.active import active_lint

    spec = LintSpec()
    assert active_lint() is None
    with spec.bind(spec.baseline()):
        active = active_lint()
        assert active is not None
        assert active.sha256() == compile_baseline().sha256()
    assert active_lint() is None


def test_the_lint_documents_have_the_configuration_of_every_other_domains_key_for_key() -> None:
    """``schema.validate`` takes only ``DocumentModel`` and ``LintDocumentModel``: they may
    never drift apart (``extra``, ``frozen``, ``strict``, the alias settings)."""
    assert dict(LintDocumentModel.model_config) == dict(DocumentModel.model_config)
    for key in ("extra", "frozen", "strict", "alias_generator", "validate_by_alias"):
        assert key in DocumentModel.model_config, key


class _Rbacish(DocumentModel):
    max_days: int


class _Lintish(LintDocumentModel):
    max_days: int


@pytest.mark.parametrize("model", [_Rbacish, _Lintish])
def test_both_bases_refuse_the_snake_case_key_unknown_keys_and_loose_types(
    model: type[DocumentModel] | type[LintDocumentModel],
) -> None:
    assert isinstance(validate(model, "doc", {"maxDays": 3}), model)
    cases: tuple[tuple[Plain, str], ...] = (
        ({"max_days": 3}, "unknown_key"),
        ({"maxDays": 3, "other": 1}, "unknown_key"),
        ({"maxDays": "3"}, "wrong_type"),
    )
    for data, reason in cases:
        found = validate(model, "doc", data)
        assert isinstance(found, list), data
        assert reason in {r.reason.value for r in found}, data
