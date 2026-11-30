"""AN-074: a bank's own rules in the engine. Each kind finds what it names and nothing
else, a finding never quotes the content, and a bank rule only adds: it cannot replace,
silence, waive or lower a KNOTS rule, and its blocking findings are waivable like a KNOTS
blocking rule's."""

from dataclasses import replace
from pathlib import Path

import pytest
from knots.lint import (
    KNOTS_RULES,
    ActionFacts,
    ContentKind,
    Finding,
    LintError,
    Location,
    RuleSet,
    Sample,
    Severity,
    blocking,
    lint_notebook_bytes,
    lint_sample,
    lint_script,
)
from knots.lint.bank import (
    BankRule,
    ForbiddenCall,
    ForbiddenImport,
    ForbiddenLiteral,
    Matcher,
    PlaybookAction,
    RequiredMetadata,
    bank_rule_set,
    bounded_pattern,
)

ROOT = Path(__file__).resolve().parents[4]
NOTEBOOK = ContentKind.NOTEBOOK
SCRIPT = ContentKind.ACTION_SCRIPT
LEGACY = ContentKind.LEGACY_FLOW
PYTHON = frozenset({NOTEBOOK, LEGACY, SCRIPT})
META = (
    '{"kind": "silver", "capability": "detection", "source": "defender-xdr", '
    '"inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}'
)
META_OWNED = META[:-1] + ', "owner": {"team": "soc-engineering"}}'
STEM = "silver-defender-xdr"
GOOD_CODE = (
    "import knots\n\n"
    'for alert in knots.read("bronze.defender-xdr"):\n'
    '    knots.emit("silver.signals", alert)\n'
)
CREDENTIAL_LIKE = "fake-token-0123456789"
HOST = "db01.corp.example"


def notebook(*cells: str, knots: str = META) -> Sample:
    return Sample(NOTEBOOK, cells, knots, STEM)


def script(text: str) -> Sample:
    return Sample(SCRIPT, (text,))


def bank(
    matcher: Matcher,
    *,
    rule_id: str = "BL-1",
    severity: Severity = Severity.BLOCKING,
    applies_to: frozenset[ContentKind] = PYTHON,
    bad: Sample | None = None,
    good: Sample | None = None,
) -> BankRule:
    return BankRule(
        id=rule_id,
        severity=severity,
        title="A bank rule",
        applies_to=applies_to,
        message="The code does what the bank forbids.",
        fix="Write it the way the bank's example does.",
        example="capabilities/detection/silver/silver-defender-xdr.ipynb",
        why="A review found it twice.",
        origin="review of 2026-10",
        bad=bad or notebook(GOOD_CODE),
        good=good or notebook(GOOD_CODE),
        matcher=matcher,
    )


def bank_ids(findings: list[Finding]) -> list[str]:
    return [f.rule_id for f in findings if f.rule_id.startswith("BL-")]


def where(findings: list[Finding]) -> list[str]:
    return [f.location.key() for f in findings if f.rule_id.startswith("BL-")]


def test_a_forbidden_import_finds_the_module_and_the_modules_below_it() -> None:
    rules = bank_rule_set([bank(ForbiddenImport(("xml.etree",)))])
    found = lint_sample(
        notebook("import xml.etree.ElementTree as ET\n", "from xml.etree import cElementTree\n"),
        rules,
    )
    assert where(found) == ["cell0:line1", "cell1:line1"]
    found = lint_script("import json\nfrom xml import etree\n\ndef run(ctx):\n    pass\n", rules)
    assert where(found) == ["line2"]


def test_a_forbidden_import_leaves_other_modules_alone() -> None:
    rules = bank_rule_set([bank(ForbiddenImport(("xml.etree",)))])
    assert bank_ids(lint_sample(notebook("import xmlrpc\nimport xml\n", GOOD_CODE), rules)) == []
    assert bank_ids(lint_sample(notebook("from . import etree\n"), rules)) == []


def test_a_forbidden_call_resolves_the_imports() -> None:
    rules = bank_rule_set([bank(ForbiddenCall(("json.loads", "base64")))])
    found = lint_sample(
        notebook(
            "import json as j\nfrom base64 import b64decode as d\n",
            "x = j.loads(knots_input)\ny = d(x)\n",
            "z = json.dumps({})\n",
        ),
        rules,
    )
    assert where(found) == ["cell1:line1", "cell1:line2"]


def test_a_forbidden_call_finds_a_reference_passed_around() -> None:
    rules = bank_rule_set([bank(ForbiddenCall(("json.loads",)))])
    found = lint_script(
        "import json\n\nparse = json.loads\n\ndef run(ctx):\n    parse('1')\n", rules
    )
    assert where(found) == ["line3"]


def test_a_forbidden_call_of_a_builtin() -> None:
    rules = bank_rule_set([bank(ForbiddenCall(("print",)))])
    found = lint_sample(notebook('print("x")\n', GOOD_CODE), rules)
    assert where(found) == ["cell0:line1"]


def test_a_forbidden_literal_finds_string_and_bytes_literals_by_line() -> None:
    rules = bank_rule_set([bank(ForbiddenLiteral(bounded_pattern(r"\.corp\.example$")))])
    found = lint_sample(
        notebook(
            f'host = "{HOST}"\nother = "a.example"\n',
            f'raw = b"{HOST}"\nlabel = f"at {{x}} {HOST}"\n',
        ),
        rules,
    )
    assert where(found) == ["cell0:line1", "cell1:line1", "cell1:line2"]


def test_a_forbidden_literal_ignores_case_only_when_the_rule_says_so() -> None:
    sample = notebook('x = "DB01.CORP.EXAMPLE"\n')
    strict = bank_rule_set([bank(ForbiddenLiteral(bounded_pattern(r"corp\.example")))])
    folded = bank_rule_set(
        [bank(ForbiddenLiteral(bounded_pattern(r"corp\.example", ignore_case=True)))]
    )
    assert bank_ids(lint_sample(sample, strict)) == []
    assert bank_ids(lint_sample(sample, folded)) == ["BL-1"]


def test_a_required_metadata_field_is_missing_empty_or_present() -> None:
    rules = bank_rule_set(
        [bank(RequiredMetadata("owner.team"), applies_to=frozenset({NOTEBOOK, LEGACY}))]
    )
    [finding] = [f for f in lint_sample(notebook(GOOD_CODE), rules) if f.rule_id == "BL-1"]
    assert finding.location == Location(path="metadata.knots.owner.team")
    empty = META[:-1] + ', "owner": {"team": ""}}'
    assert bank_ids(lint_sample(notebook(GOOD_CODE, knots=empty), rules)) == ["BL-1"]
    assert bank_ids(lint_sample(notebook(GOOD_CODE, knots=META_OWNED), rules)) == []


def test_metadata_is_not_a_kind_of_a_script() -> None:
    with pytest.raises(LintError):
        bank_rule_set([bank(RequiredMetadata("owner"))])


def test_a_rule_reads_only_the_kinds_it_applies_to() -> None:
    rules = bank_rule_set([bank(ForbiddenImport(("json",)), applies_to=frozenset({SCRIPT}))])
    assert bank_ids(lint_sample(notebook("import json\n", GOOD_CODE), rules)) == []
    assert bank_ids(lint_script("import json\n\ndef run(ctx):\n    pass\n", rules)) == ["BL-1"]


def test_no_bank_finding_quotes_what_it_found() -> None:
    rules = bank_rule_set(
        [
            bank(ForbiddenLiteral(bounded_pattern("token")), rule_id="BL-1"),
            bank(ForbiddenLiteral(bounded_pattern(r"corp\.example")), rule_id="BL-2"),
            bank(ForbiddenCall(("json.loads",)), rule_id="BL-3"),
        ]
    )
    found = lint_sample(
        notebook(
            f'a = "{CREDENTIAL_LIKE}"\nb = "{HOST}"\n'
            f'import json\nc = json.loads("{CREDENTIAL_LIKE}")\n'
        ),
        rules,
    )
    assert sorted(bank_ids(found)) == ["BL-1", "BL-1", "BL-2", "BL-3"]
    for finding in found:
        text = " ".join(str(v) for v in finding.to_json().values())
        assert CREDENTIAL_LIKE not in text
        assert HOST not in text


def _every_content() -> list[tuple[str, Sample]]:
    """Every notebook, flow and script of the repository, and every KNOTS rule's examples
    (of whatever kind, read through ``lint_sample``)."""
    found: list[tuple[str, Sample]] = []
    for path in sorted((ROOT / "capabilities").rglob("*.ipynb")):
        found.append((path.stem, Sample(NOTEBOOK, stem=path.stem, raw=path.read_bytes())))
    for path in sorted((ROOT / "flows").glob("*/flow.ipynb")):
        found.append((path.parent.name, Sample(LEGACY, raw=path.read_bytes())))
    for path in sorted((ROOT / "scripts/demo_connectors").rglob("actions/*.py")):
        found.append((path.stem, Sample(SCRIPT, raw=path.read_bytes())))
    for rule in KNOTS_RULES.rules:
        found.extend((rule.id, sample) for sample in (rule.bad, rule.good))
    return found


EVERYTHING_BANK = bank_rule_set(
    [
        bank(ForbiddenImport(("knots", "json", "socket")), rule_id="BL-1"),
        bank(ForbiddenCall(("knots", "print")), rule_id="BL-2", severity=Severity.WARNING),
        bank(ForbiddenLiteral(bounded_pattern(".")), rule_id="BL-3"),
        bank(RequiredMetadata("owner"), rule_id="BL-4", applies_to=frozenset({NOTEBOOK, LEGACY})),
    ]
)


def test_the_knots_findings_are_the_same_with_and_without_bank_rules() -> None:
    """Over every notebook, flow and script of the repository and every KNOTS sample, with
    rules that fire nearly everywhere: the KNOTS findings come first and are unchanged
    (same rule, severity, waivability, location and text), the bank's are only added."""
    contents = _every_content()
    assert len(contents) > 40
    added = 0
    for name, sample in contents:
        alone = lint_sample(sample)
        both = lint_sample(sample, EVERYTHING_BANK)
        assert both[: len(alone)] == alone, name
        assert all(f.rule_id.startswith("BL-") for f in both[len(alone) :]), name
        assert blocking(both)[: len(blocking(alone))] == blocking(alone), name
        added += len(both) - len(alone)
    assert added > len(contents)


def test_a_warning_bank_rule_on_what_a_knots_rule_blocks_lowers_nothing() -> None:
    rules = bank_rule_set([bank(ForbiddenImport(("socket",)), severity=Severity.WARNING)])
    bad = KNOTS_RULES.rule("KL-2").bad
    found = lint_sample(bad, rules)
    knots = [f for f in found if f.rule_id == "KL-2"]
    assert knots == lint_sample(bad)
    assert knots[0].severity is Severity.BLOCKING
    assert not knots[0].waivable
    assert [f.severity for f in found if f.rule_id == "BL-1"] == [Severity.WARNING]


@pytest.mark.parametrize("rule_id", ["KL-2", "KL-1", "VL-1", "BL-0", "BL-01", "bl-1", "BL-1a"])
def test_a_bank_rule_cannot_take_a_knots_id_or_any_other_than_bl(rule_id: str) -> None:
    with pytest.raises(LintError):
        bank_rule_set([bank(ForbiddenImport(("json",)), rule_id=rule_id)])


def test_a_bank_rule_id_is_used_once() -> None:
    with pytest.raises(LintError):
        bank_rule_set([bank(ForbiddenImport(("json",))), bank(ForbiddenCall(("print",)))])


def test_a_blocking_bank_finding_is_waivable_like_a_knots_blocking_rule() -> None:
    rules = bank_rule_set([bank(ForbiddenImport(("json",)))])
    [finding] = [
        f
        for f in lint_notebook_bytes(notebook("import json\n").data(), STEM, rules)
        if f.rule_id == "BL-1"
    ]
    assert finding.severity is Severity.BLOCKING
    assert finding.waivable is True
    assert finding in blocking([finding])
    assert finding.to_json()["location"] == "cell0:line1"
    assert finding.message == "The code does what the bank forbids."
    assert finding.fix == "Write it the way the bank's example does."
    assert finding.example == "capabilities/detection/silver/silver-defender-xdr.ipynb"


def test_the_bank_rule_set_carries_the_rules_for_their_examples() -> None:
    rule = bank(ForbiddenImport(("json",)), bad=notebook("import json\n"))
    [built] = bank_rule_set([rule]).rules
    assert built == replace(rule.rule())
    assert "BL-1" in bank_ids(lint_sample(built.bad, bank_rule_set([rule])))
    assert lint_sample(built.good, bank_rule_set([rule])) == []


PLAYBOOK = ContentKind.PLAYBOOK
CHECKOUT = ActionFacts("high", destructive=True)
FACTS = (("pam.checkout_account", CHECKOUT), ("endpoint.isolate", CHECKOUT))
HEAD = """id: privileged-checkout
version: 1
title: Check out a privileged account
appliesTo: [incident]
inputs:
  - {name: account, title: Privileged account, type: entity_id}
steps:
"""
APPROVE = """  - id: approve
    type: approval
    title: A second person approves
"""


def step(step_id: str, action: str = "pam.checkout_account", indent: str = "  ") -> str:
    return (
        f"{indent}- id: {step_id}\n"
        f"{indent}  type: action\n"
        f"{indent}  title: Run {step_id}\n"
        f"{indent}  actionId: {action}\n"
        f'{indent}  params: {{accountId: "{{{{ inputs.account }}}}"}}\n'
    )


def condition(then: str) -> str:
    return (
        "  - id: when-needed\n"
        "    type: condition\n"
        "    title: Only when needed\n"
        "    when: {var: inputs.account, op: not_empty}\n"
        "    then:\n" + then
    )


def playbook(text: str, facts: tuple[tuple[str, ActionFacts], ...] | None = FACTS) -> Sample:
    return Sample(PLAYBOOK, (text,), actions=facts)


def checkout_rule(*requires: str, actions: tuple[str, ...] = ("pam",)) -> RuleSet:
    return bank_rule_set(
        [
            bank(
                PlaybookAction(actions, frozenset(requires)),
                applies_to=frozenset({PLAYBOOK}),
                bad=playbook(HEAD + step("checkout")),
                good=playbook(HEAD + APPROVE + step("checkout")),
            )
        ]
    )


def test_a_playbook_action_without_an_approval_before_it_is_found() -> None:
    rules = checkout_rule("approval")
    assert where(lint_sample(playbook(HEAD + step("checkout")), rules)) == ["steps[0]"]
    assert where(lint_sample(playbook(HEAD + APPROVE + step("checkout")), rules)) == []
    late = HEAD + step("checkout") + APPROVE + step("again")
    assert where(lint_sample(playbook(late), rules)) == ["steps[0]"]


def test_an_approval_gates_the_branches_after_it_and_one_in_a_branch_only_that_branch() -> None:
    rules = checkout_rule("approval")
    gated = HEAD + APPROVE + condition(step("inside", indent="      "))
    assert where(lint_sample(playbook(gated), rules)) == []
    inner = HEAD + condition(
        "      - id: approve\n        type: approval\n        title: Approve\n"
        + step("inside", indent="      ")
    )
    assert where(lint_sample(playbook(inner + step("after")), rules)) == ["steps[1]"]


def test_only_the_listed_actions_and_the_ones_below_a_prefix() -> None:
    rules = checkout_rule("approval", actions=("pam.checkout_account",))
    other = HEAD + step("isolate", "endpoint.isolate")
    assert where(lint_sample(playbook(other), rules)) == []
    prefixed = checkout_rule("approval", actions=("pam",))
    assert where(lint_sample(playbook(HEAD + step("checkout")), prefixed)) == ["steps[0]"]


def test_a_dry_run_is_read_from_the_action_facts() -> None:
    rules = checkout_rule("dry_run")
    text = HEAD + APPROVE + step("checkout")
    assert where(lint_sample(playbook(text), rules)) == []
    without = (("pam.checkout_account", ActionFacts("high", destructive=False)),)
    assert where(lint_sample(playbook(text, without), rules)) == ["steps[1]"]
    unknown = (("endpoint.isolate", CHECKOUT),)
    assert where(lint_sample(playbook(text, unknown), rules)) == ["steps[1]"]
    assert where(lint_sample(playbook(text, None), rules)) == [], "unknown is not empty"


def test_a_playbook_names_its_required_field() -> None:
    rules = bank_rule_set(
        [
            bank(
                RequiredMetadata("owner"),
                applies_to=frozenset({PLAYBOOK}),
                bad=playbook(HEAD + step("checkout")),
                good=playbook("owner: soc-engineering\n" + HEAD + APPROVE + step("checkout")),
            )
        ]
    )
    [finding] = [f for f in lint_sample(playbook(HEAD + step("x")), rules) if f.rule_id == "BL-1"]
    assert finding.location == Location(path="owner")
    owned = "owner: soc-engineering\n" + HEAD + APPROVE + step("checkout")
    assert bank_ids(lint_sample(playbook(owned), rules)) == []


def test_a_playbook_rule_reads_playbooks_only_and_requires_what_a_step_can_have() -> None:
    with pytest.raises(LintError):
        bank_rule_set([bank(PlaybookAction(("pam",), frozenset({"approval"})))])
    with pytest.raises(LintError):
        bank_rule_set(
            [
                bank(
                    PlaybookAction(("pam",), frozenset({"a_review"})),
                    applies_to=frozenset({PLAYBOOK}),
                )
            ]
        )
    python = bank_rule_set([bank(ForbiddenImport(("json",)))])
    assert bank_ids(lint_sample(playbook(HEAD + step("checkout")), python)) == []
