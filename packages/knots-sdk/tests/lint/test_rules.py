"""AN-070: every rule has an id, a bad and a good example (the good one is clean), a fix
and an example path that exists; the old codes are kept as aliases; scripts get the
checks their import guard applies at run time; a bank's rules only add."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from knots.connector._runner import ImportGuard
from knots.lint import (
    KNOTS_RULES,
    Check,
    Content,
    ContentKind,
    Finding,
    Hit,
    LintError,
    Location,
    Rule,
    RuleSet,
    Sample,
    Severity,
    bank_rules,
    lint,
    lint_notebook_bytes,
    lint_sample,
    lint_script,
    lint_script_bytes,
    notebook_bytes_content,
    sample_content,
)
from knots.lint._python import script_import_allowed
from knots.lint._ruff import RUFF
from knots.protocol import Refusal

ROOT = Path(__file__).resolve().parents[4]
RULES = KNOTS_RULES.rules
FLOOR = tuple(r for r in RULES if int(r.id.split("-")[1]) <= 11)
"""KL-1 to KL-11: the checks ``knots.notebook`` had before AN-070."""
ENGINE_FOUND = tuple(r for r in RULES if r.id != RUFF)
"""KL-20's findings come from ruff's report on the host; ``test_ruff.py`` runs its bad
example through the pinned ruff."""
LOAD_REFUSALS = frozenset({"KL-22", "KL-31"})
"""AN-073: the two YAML rules that mirror a refusal of the playbook loader (a literal
blastRadius, which PlaybookDefinition refuses; YAML that is not plain data, which the
loader's strict parsing refuses). No waiver can lift what the loader never loads."""
SCRIPT_EXAMPLE = ROOT / "scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py"


def ids(findings: list[Finding]) -> list[str]:
    return [f.rule_id for f in findings]


@pytest.mark.parametrize("rule", ENGINE_FOUND, ids=lambda r: r.id)
def test_the_bad_example_finds_the_rule(rule: Rule) -> None:
    assert rule.id in ids(lint_sample(rule.bad))


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_the_good_example_is_the_paved_road(rule: Rule) -> None:
    assert lint_sample(rule.good) == []


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_a_sample_is_read_as_the_content_it_says(rule: Rule) -> None:
    for sample in (rule.bad, rule.good):
        if sample.raw is None:
            assert sample_content(sample).kind is sample.kind
        assert sample.kind in rule.applies_to


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_every_rule_names_a_fix_and_an_example_that_exists(rule: Rule) -> None:
    assert rule.title
    assert rule.fix
    assert rule.why
    assert rule.origin
    assert (ROOT / rule.example).is_file()
    if rule.script_example is not None:
        assert ContentKind.ACTION_SCRIPT in rule.applies_to
        assert (ROOT / rule.script_example).is_file()


def test_the_rules_are_numbered_without_a_gap() -> None:
    """A rule guaranteed by design (KL-32) takes its number like a checked one."""
    every = sorted(
        [r.id for r in RULES] + [r.id for r in KNOTS_RULES.designed],
        key=lambda rule_id: int(rule_id.split("-")[1]),
    )
    assert every == [f"KL-{n}" for n in range(1, len(every) + 1)]


def test_the_old_checks_are_the_unwaivable_floor() -> None:
    assert [r.id for r in FLOOR] == [f"KL-{n}" for n in range(1, 12)]
    assert all(r.severity is Severity.BLOCKING and not r.waivable for r in FLOOR)


def test_every_rule_after_the_floor_is_waivable() -> None:
    later = [r for r in RULES if r not in FLOOR and r.id not in LOAD_REFUSALS]
    assert later
    assert all(r.waivable for r in later)


def test_only_the_load_refusals_after_the_floor_are_not_waivable() -> None:
    unwaivable = {r.id for r in RULES if r not in FLOOR and not r.waivable}
    assert unwaivable == LOAD_REFUSALS
    assert all(KNOTS_RULES.rule(i).severity is Severity.BLOCKING for i in LOAD_REFUSALS)


def test_the_old_codes_are_aliases_of_one_rule_each() -> None:
    aliases = [alias for r in RULES for alias in r.aliases]
    assert len(aliases) == len(set(aliases))
    assert set(aliases) == {
        "stage_retired",
        Refusal.KIND_MISMATCH.value,
        Refusal.REQUEST_NAME_NOT_LITERAL.value,
        Refusal.REQUEST_UNDECLARED.value,
        Refusal.INPUT_UNDECLARED.value,
        Refusal.OUTPUT_UNDECLARED.value,
    }


def test_a_finding_carries_its_alias_so_a_stored_refusal_still_reads() -> None:
    bad = KNOTS_RULES.rule("KL-8").bad
    [finding] = lint_sample(bad)
    assert finding.alias == Refusal.REQUEST_UNDECLARED.value
    assert finding.legacy is not None
    assert finding.legacy.code == finding.alias


def test_the_import_rule_names_the_module_and_the_allowed_set() -> None:
    bad = KNOTS_RULES.rule("KL-2").bad
    [finding] = lint_sample(bad)
    assert "module socket" in finding.message
    assert "base64, collections" in finding.message
    assert "knots" in finding.message
    assert finding.location == Location(cell=0, line=1)


def test_a_relative_import_is_described_not_quoted() -> None:
    sample = Sample(ContentKind.LEGACY_FLOW, ("from .secret_module import x\n",))
    [finding] = lint_sample(sample)
    assert finding.rule_id == "KL-2"
    assert "a relative import" in finding.message
    assert "secret_module" not in finding.message


def test_the_undeclared_request_message_lists_the_declared_ones() -> None:
    [finding] = lint_sample(KNOTS_RULES.rule("KL-8").bad)
    assert finding.message.endswith("(declared: alerts)")
    assert "evidence" not in finding.message


def test_a_kind_mismatch_names_the_expected_file() -> None:
    [finding] = lint_sample(KNOTS_RULES.rule("KL-6").bad)
    assert "silver-defender-xdr.ipynb" in finding.message
    assert finding.location.key() == "metadata.knots.kind"


def test_a_metadata_error_names_the_path() -> None:
    [finding] = lint_sample(KNOTS_RULES.rule("KL-5").bad)
    assert finding.location.path == "metadata.knots.capability"


def test_a_legacy_flow_gets_the_flow_checks_only() -> None:
    sample = Sample(
        ContentKind.LEGACY_FLOW,
        ("import knots\nknots.fetch(name)\n",),
        '{"name": "A flow", "stage": "normalise"}',
    )
    assert lint_sample(sample) == []


def test_the_shipped_demo_script_is_clean() -> None:
    assert lint_script_bytes(SCRIPT_EXAMPLE.read_bytes()) == []


def test_a_script_is_checked_against_its_own_allowlist() -> None:
    found = lint_script(
        "import os\nimport json\nimport urllib.parse\nfrom urllib import parse\n"
        "from knots.connector import ActionContext, Refused\n"
        "from knots.connector import _channel\nimport knots\n"
        "from knots.testing import run\n"
        "def run(ctx):\n    import subprocess\n"
    )
    assert [(f.rule_id, f.location.key()) for f in found] == [
        ("KL-2", "line1"),
        ("KL-2", "line6"),
        ("KL-2", "line7"),
        ("KL-3", "line8"),
        ("KL-2", "line10"),
    ]
    assert all(
        f.example == "scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py"
        for f in found
    )
    assert "from knots.connector" in found[0].message
    assert all(f.legacy is None for f in found)


def test_a_script_syntax_error_names_its_line() -> None:
    [finding] = lint_script("def run(ctx):\n    return (\n")
    assert finding.rule_id == "KL-1"
    assert finding.location.cell is None
    assert finding.location.line is not None


def test_a_script_that_cannot_be_read() -> None:
    assert ids(lint_script_bytes(b"\xff\xfe")) == ["KL-11"]
    assert ids(lint_script_bytes(b"#" * (64 * 1024 + 1))) == ["KL-11"]


STATEMENTS = (
    ("os", (), 0),
    ("json", (), 0),
    ("collections.abc", (), 0),
    ("urllib", ("parse",), 0),
    ("urllib", ("request",), 0),
    ("urllib", (), 0),
    ("knots.connector", ("ActionContext", "Refused"), 0),
    ("knots.connector", ("_channel",), 0),
    ("knots.connector", (), 0),
    ("knots", (), 0),
    ("json", ("*",), 0),
    ("", ("x",), 1),
)


@pytest.mark.parametrize(("name", "names", "level"), STATEMENTS)
def test_the_static_check_is_the_import_guard(
    name: str, names: tuple[str, ...], level: int
) -> None:
    assert script_import_allowed(name, names, level) == ImportGuard().allowed(name, names, level)


def test_a_notebook_that_cannot_be_read() -> None:
    [finding] = lint_notebook_bytes(b"not json")
    assert finding.rule_id == "KL-11"
    assert finding.location.key() == "file"
    assert finding.message == "the notebook cannot be read: the notebook is not JSON"


def test_location_keys() -> None:
    assert Location(3, 7).key() == "cell3:line7"
    assert Location(line=2).key() == "line2"
    assert Location(path="metadata.knots.kind").key() == "metadata.knots.kind"
    assert Location().key() == "file"


def test_a_finding_as_json_has_the_three_parts() -> None:
    [finding] = lint_sample(KNOTS_RULES.rule("KL-2").bad)
    as_json = finding.to_json()
    assert as_json["ruleId"] == "KL-2"
    assert as_json["severity"] == "blocking"
    assert as_json["location"] == "cell0:line1"
    assert {"message", "fix", "example", "alias", "waivable"} <= set(as_json)


BANK_SAMPLE = Sample(ContentKind.ACTION_SCRIPT, ("import json\n",))


def bank_rule(rule_id: str, severity: Severity = Severity.WARNING) -> Rule:
    return Rule(
        id=rule_id,
        severity=severity,
        title="json is not used for scripts here",
        applies_to=frozenset({ContentKind.ACTION_SCRIPT}),
        fix="Use the ctx.result data.",
        example="scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py",
        why="A bank's own rule.",
        origin="a test",
        bad=BANK_SAMPLE,
        good=Sample(ContentKind.ACTION_SCRIPT, ("import re\n",)),
    )


def json_check(rule_id: str) -> Check:
    def check(content: Content) -> Iterator[Hit]:
        for unit in content.units:
            if "import json" in unit.source:
                yield Hit(rule_id, Location(line=1), "the script imports json")

    return check


def test_a_bank_rule_adds_findings() -> None:
    extra = bank_rules((bank_rule("BL-1"),), (json_check("BL-1"),))
    found = lint_sample(BANK_SAMPLE, extra)
    assert ids(found) == ["BL-1"]
    assert found[0].severity is Severity.WARNING
    assert lint_sample(BANK_SAMPLE) == []


def test_a_bank_rule_cannot_take_a_knots_id() -> None:
    with pytest.raises(LintError):
        bank_rules((bank_rule("KL-2"),), ())


def test_a_bank_check_cannot_report_a_knots_rule() -> None:
    extra = bank_rules((bank_rule("BL-1"),), (json_check("KL-2"),))
    with pytest.raises(LintError):
        lint_sample(BANK_SAMPLE, extra)


@pytest.mark.parametrize("rule_id", ["KL-2", "KL-99"])
def test_a_bank_set_cannot_bypass_the_id_rule(rule_id: str) -> None:
    forged = RuleSet((bank_rule(rule_id),), ())
    with pytest.raises(LintError):
        lint(notebook_bytes_content(b"{}"), forged)


def test_a_rule_id_is_used_once() -> None:
    with pytest.raises(LintError):
        bank_rules((bank_rule("BL-1"), bank_rule("BL-1")), ())
