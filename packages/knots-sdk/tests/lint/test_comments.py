"""AN-082: KL-33, no comments in content except a workaround or an external dependency.
Every allowed form passes; each refused form has a bad and a good example; a ``#`` inside a
string is never a comment; YAML comments are found in the text the parser drops them from;
a bank rule cannot make KL-33 blocking; and the shipped playbooks and detection rules pass
(the notebooks and scripts: ``test_safety_shipped.py``)."""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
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
    blocking,
    detection_rule_content,
    lint,
    lint_notebook_bytes,
    lint_script,
    parse_yaml,
    playbook_content,
)
from knots.lint._yaml import comments, yaml_content
from knots.lint.comments import (
    ADHOC_PHRASES,
    ADHOC_TAGS,
    EXTERNAL_PATTERN,
    SUPPRESSION_PATTERN,
    WORKAROUND_PATTERN,
    CommentForm,
    adhoc_tags,
    allowed_form,
)

ROOT = Path(__file__).resolve().parents[4]
COMMENT = "KL-33"
LIBRARY = ROOT / "apps/worker/src/vibesoar_worker/playbooks/library"
RULE_FOLDERS = (
    ROOT / "flows/simple-detection/rules",
    ROOT / "apps/worker/src/vibesoar_worker/detection/rules",
)
SILVER_META = {
    "kind": "silver",
    "capability": "detection",
    "source": "defender-xdr",
    "inputs": [{"dataset": "bronze.defender-xdr"}],
    "outputs": ["silver.signals"],
}
LOOP = 'import knots\n\nfor alert in knots.read("bronze.defender-xdr"):\n'
EMIT = '    knots.emit("silver.signals", alert)\n'
SCRIPT = (
    "from knots.connector import ActionContext\n\n\n"
    "def run(ctx: ActionContext) -> None:\n"
    "    ctx.result(targets=[])\n"
)
PLANTED = "zebra-quartz-9"
"""A word only the planted comments hold: no message may quote it."""

WORKAROUND = "# WORKAROUND(AN-082): the product pages twice; until its 4.2 release"
EXTERNAL = "# EXTERNAL(Defender XDR): an alert names its entities in evidence"
SUPPRESSION = "# noqa: S324 - the hash names an indicator, it protects nothing"


def notebook(*cells: str, markdown: str | None = None) -> bytes:
    listed: list[dict[str, object]] = [
        {"cell_type": "code", "source": text, "metadata": {}, "outputs": []} for text in cells
    ]
    if markdown is not None:
        listed.insert(0, {"cell_type": "markdown", "source": markdown, "metadata": {}})
    document = {
        "cells": listed,
        "metadata": {"knots": SILVER_META},
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    return json.dumps(document).encode()


def in_notebook(comment: str) -> list[Finding]:
    code = LOOP + f"    {comment}\n" + EMIT
    return lint_notebook_bytes(notebook(code), "silver-defender-xdr")


def in_script(text: str) -> list[Finding]:
    return lint_script(text)


def comment_findings(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.rule_id == COMMENT]


def playbook_text(comment: str) -> str:
    return (LIBRARY / "ioc-block.yaml").read_text(encoding="utf-8") + comment + "\n"


def in_playbook(text: str) -> list[Finding]:
    return comment_findings(lint(yaml_content(ContentKind.PLAYBOOK, text.encode())))


def test_kl_33_is_a_waivable_warning_for_every_kind_of_content() -> None:
    rule = KNOTS_RULES.rule(COMMENT)
    assert rule.severity is Severity.WARNING
    assert rule.waivable
    assert rule.applies_to == frozenset(ContentKind)


def test_the_message_names_the_fix_and_never_the_comment() -> None:
    [finding] = comment_findings(in_notebook(f"# {PLANTED} TODO: map the severity"))
    assert finding.location == Location(cell=0, line=4)
    assert "TODO" in finding.message
    assert "WORKAROUND(" in finding.fix
    assert "EXTERNAL(" in finding.fix
    assert "extract a function" in finding.fix
    for text in (finding.message, finding.fix, finding.example, json.dumps(finding.to_json())):
        assert PLANTED not in text


def test_a_script_finding_names_the_script_example() -> None:
    [finding] = comment_findings(in_script(SCRIPT + f"    # {PLANTED}\n"))
    assert finding.example == KNOTS_RULES.rule(COMMENT).script_example
    assert finding.location == Location(line=6)


@pytest.mark.parametrize("comment", [WORKAROUND, EXTERNAL, SUPPRESSION])
def test_an_allowed_form_passes_in_a_notebook(comment: str) -> None:
    assert comment_findings(in_notebook(comment)) == []


@pytest.mark.parametrize("comment", [WORKAROUND, EXTERNAL, SUPPRESSION])
def test_an_allowed_form_passes_in_a_script(comment: str) -> None:
    assert comment_findings(in_script(SCRIPT + f"    {comment}\n")) == []


def test_an_allowed_form_passes_at_the_end_of_a_line() -> None:
    code = LOOP + f'    knots.emit("silver.signals", alert)  {EXTERNAL}\n'
    assert comment_findings(lint_notebook_bytes(notebook(code), "silver-defender-xdr")) == []


@pytest.mark.parametrize("comment", [WORKAROUND, EXTERNAL])
def test_an_allowed_form_passes_in_yaml(comment: str) -> None:
    assert in_playbook(playbook_text(comment)) == []


@pytest.mark.parametrize(
    "head",
    [
        "#!/usr/bin/env python3\n",
        "# -*- coding: utf-8 -*-\n",
        "#!/usr/bin/env python3\n# vim: set fileencoding=utf-8 :\n",
    ],
)
def test_a_shebang_and_an_encoding_line_pass_at_the_top_of_a_script(head: str) -> None:
    assert comment_findings(in_script(head + SCRIPT)) == []


def test_the_shared_form_check_names_each_form() -> None:
    assert allowed_form(WORKAROUND) is CommentForm.WORKAROUND
    assert allowed_form(EXTERNAL) is CommentForm.EXTERNAL
    assert allowed_form(SUPPRESSION) is CommentForm.SUPPRESSION
    assert allowed_form("# noqa: S603, B008 fixed argv") is CommentForm.SUPPRESSION
    assert allowed_form(WORKAROUND + "   ") is CommentForm.WORKAROUND
    assert allowed_form("# a plain comment") is None
    for pattern in (WORKAROUND_PATTERN, EXTERNAL_PATTERN, SUPPRESSION_PATTERN):
        assert pattern.pattern.startswith("# ")


TYPE_PRAGMA = "# type" + ": ignore"
"""Built at run time, so the repository's type-ignore ban does not read it as one."""

REFUSED = [
    pytest.param("# read the alerts", EXTERNAL, "neither a workaround", id="plain"),
    pytest.param(
        "# WORKAROUND: pages twice", WORKAROUND, "# WORKAROUND(<reference>)", id="no-reference"
    ),
    pytest.param("# WORKAROUND(AN-082):", WORKAROUND, "# WORKAROUND(<reference>)", id="no-text"),
    pytest.param(
        "# WORKAROUND(two words): x", WORKAROUND, "# WORKAROUND(<reference>)", id="spaced-ref"
    ),
    pytest.param("# EXTERNAL: needs paging", EXTERNAL, "# EXTERNAL(<system>)", id="no-system"),
    pytest.param("# EXTERNAL():  x", EXTERNAL, "# EXTERNAL(<system>)", id="empty-system"),
    pytest.param("# noqa", SUPPRESSION, "name its rule code", id="bare-noqa"),
    pytest.param("# noqa: S324", SUPPRESSION, "name its rule code", id="noqa-no-reason"),
    pytest.param("# noqa: because", SUPPRESSION, "name its rule code", id="noqa-no-code"),
    pytest.param(TYPE_PRAGMA, EXTERNAL, "neither a workaround", id="type-pragma"),
]


@pytest.mark.parametrize(("bad", "good", "message"), REFUSED)
def test_a_refused_form_and_its_paved_road(bad: str, good: str, message: str) -> None:
    [finding] = comment_findings(in_notebook(bad))
    assert message in finding.message
    assert comment_findings(in_notebook(good)) == []


@pytest.mark.parametrize("tag", [*ADHOC_TAGS, *ADHOC_PHRASES])
def test_an_ad_hoc_tag_is_refused_by_name(tag: str) -> None:
    [finding] = comment_findings(in_notebook(f"# {tag}: drop the informational ones"))
    assert f"ad-hoc tag {tag}" in finding.message
    assert comment_findings(in_notebook(WORKAROUND)) == []


@pytest.mark.parametrize("tag", ADHOC_TAGS)
def test_an_ad_hoc_tag_is_refused_inside_an_allowed_form(tag: str) -> None:
    bad = f"# WORKAROUND(AN-082): {tag} the product pages twice"
    assert allowed_form(bad) is None
    [finding] = comment_findings(in_notebook(bad))
    assert f"ad-hoc tag {tag}" in finding.message


def test_a_phrase_inside_an_allowed_form_is_its_own_words() -> None:
    assert allowed_form("# EXTERNAL(Entra ID): a temporary access pass expires") is not None


def test_the_tags_are_named_in_a_fixed_order() -> None:
    assert adhoc_tags("# For now HACK, then TODO, temporary") == (
        "TODO",
        "HACK",
        "for now",
        "temporary",
    )
    assert adhoc_tags("# a todo list of the hackathon") == ()


@pytest.mark.parametrize(
    "head",
    ["#!/usr/bin/env python3\n", "# -*- coding: utf-8 -*-\n"],
)
def test_a_shebang_or_an_encoding_line_in_a_notebook_is_a_comment(head: str) -> None:
    bad = lint_notebook_bytes(notebook(head + LOOP + EMIT), "silver-defender-xdr")
    assert [f.location for f in comment_findings(bad)] == [Location(cell=0, line=1)]
    good = lint_notebook_bytes(notebook(LOOP + EMIT), "silver-defender-xdr")
    assert comment_findings(good) == []


def test_an_encoding_comment_after_code_is_a_comment() -> None:
    bad = "import json  # -*- coding: utf-8 -*-\n" + SCRIPT
    assert [f.location for f in comment_findings(in_script(bad))] == [Location(line=1)]


def test_a_shebang_below_the_top_of_a_script_is_a_comment() -> None:
    bad = SCRIPT.replace("\n\n\n", "\n\n#!/usr/bin/env python3\n", 1)
    assert [f.location for f in comment_findings(in_script(bad))] == [Location(line=3)]
    late = "\n\n" + "# -*- coding: utf-8 -*-\n" + SCRIPT
    assert [f.location for f in comment_findings(in_script(late))] == [Location(line=3)]


def test_a_suppression_in_yaml_is_refused() -> None:
    [finding] = in_playbook(playbook_text(SUPPRESSION))
    assert "suppression in YAML" in finding.message
    assert in_playbook(playbook_text(EXTERNAL)) == []


STRINGS = (
    'tag = "# not a comment"\n',
    "tag = '#TODO'\n",
    'tag = f"{len([])}# not a comment"\n',
    'tag = """\n# not a comment\nTODO\n"""\n',
    'tag = b"# not a comment"\n',
    'tag = r"\\#" + "#"\n',
)


@pytest.mark.parametrize("code", STRINGS)
def test_a_hash_inside_a_string_is_not_a_comment(code: str) -> None:
    assert comment_findings(in_script(code + SCRIPT)) == []
    found = comment_findings(in_script(code.rstrip("\n") + "  # a comment\n" + SCRIPT))
    assert [f.location.line for f in found] == [code.count("\n")]


def test_a_markdown_cell_is_documentation() -> None:
    text = "# A heading\n\nTODO for now: the markdown cell explains the step.\n"
    found = lint_notebook_bytes(notebook(LOOP + EMIT, markdown=text), "silver-defender-xdr")
    assert comment_findings(found) == []


def test_a_docstring_is_not_read() -> None:
    code = '"""Read the alerts. TODO: page them."""\n\n' + LOOP + EMIT
    assert comment_findings(lint_notebook_bytes(notebook(code), "silver-defender-xdr")) == []


def test_every_code_cell_is_read_the_parameters_cell_too() -> None:
    sample = Sample(
        ContentKind.NOTEBOOK,
        (LOOP + EMIT,),
        json.dumps(SILVER_META),
        "silver-defender-xdr",
        parameters="# the window\nwindow = 5\n",
    )
    found = comment_findings(lint_notebook_bytes(sample.data(), sample.stem))
    assert [f.location for f in found] == [Location(cell=0, line=1)]


def test_yaml_comments_are_found_outside_every_scalar() -> None:
    text = (
        'a: "quoted # not a comment"  # one\n'
        "b: plain#not-a-comment\n"
        "c: |  # two\n"
        "  # inside a block scalar\n"
        "  text\n"
        "# three\n"
        "d: 'q'\n"
        'e: [1, "#", 2] # four\n'
        "f: >-\n"
        "  folded # not a comment\n"
    )
    assert [(c.line, c.text) for c in comments(text) or ()] == [
        (1, "# one"),
        (3, "# two"),
        (6, "# three"),
        (8, "# four"),
    ]


def test_yaml_text_the_scanner_cannot_read_has_no_comments() -> None:
    assert comments('a: "open\n') is None


def test_yaml_comments_need_the_text() -> None:
    text = playbook_text("# a note")
    document = parse_yaml(text.encode())
    assert comment_findings(lint(playbook_content(document))) == []
    [finding] = comment_findings(lint(playbook_content(document, source=text)))
    assert finding.location == Location(line=text.count("\n"))
    rule = (ROOT / "flows/simple-detection/rules").glob("*.yaml")
    rule_text = sorted(rule)[0].read_text(encoding="utf-8") + "# a note\n"
    content = detection_rule_content(parse_yaml(rule_text.encode()), source=rule_text)
    assert [f.rule_id for f in comment_findings(lint(content))] == [COMMENT]


BANK_SAMPLE = Sample(ContentKind.ACTION_SCRIPT, (SCRIPT,))


def bank_rule(rule_id: str, severity: Severity) -> Rule:
    return Rule(
        id=rule_id,
        severity=severity,
        title="No comment at all in our scripts",
        applies_to=frozenset({ContentKind.ACTION_SCRIPT}),
        fix="Write the explanation into the docstring.",
        example="scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py",
        why="A bank's own stricter rule.",
        origin="a test",
        bad=BANK_SAMPLE,
        good=BANK_SAMPLE,
    )


def hash_check(rule_id: str) -> Check:
    def check(content: Content) -> Iterator[Hit]:
        for unit in content.units:
            if "#" in unit.source:
                yield Hit(rule_id, Location(line=1), "the script holds a hash sign")

    return check


def test_a_bank_rule_cannot_take_the_id_kl_33() -> None:
    with pytest.raises(LintError):
        bank_rules((bank_rule(COMMENT, Severity.BLOCKING),), (hash_check(COMMENT),))


def test_a_forged_bank_set_cannot_raise_kl_33() -> None:
    forged = RuleSet((bank_rule(COMMENT, Severity.BLOCKING),), (hash_check(COMMENT),))
    with pytest.raises(LintError):
        lint(Content(ContentKind.ACTION_SCRIPT), forged)


def test_a_bank_check_cannot_report_kl_33() -> None:
    extra = bank_rules((bank_rule("BL-1", Severity.BLOCKING),), (hash_check(COMMENT),))
    with pytest.raises(LintError):
        lint_script(SCRIPT + "    # a note\n", extra)


def test_a_stricter_bank_rule_adds_its_own_finding_and_kl_33_stays_a_warning() -> None:
    extra = bank_rules((bank_rule("BL-1", Severity.BLOCKING),), (hash_check("BL-1"),))
    found = lint_script(SCRIPT + "    # a note\n", extra)
    assert [(f.rule_id, f.severity) for f in found] == [
        (COMMENT, Severity.WARNING),
        ("BL-1", Severity.BLOCKING),
    ]
    assert [f.rule_id for f in blocking(found)] == ["BL-1"]


def shipped_yaml() -> list[tuple[ContentKind, Path]]:
    books = [(ContentKind.PLAYBOOK, p) for p in sorted(LIBRARY.glob("*.yaml"))]
    rules = [
        (ContentKind.DETECTION_RULE, p)
        for folder in RULE_FOLDERS
        for p in sorted(folder.glob("*.yaml"))
    ]
    return books + rules


def test_the_sweep_sees_the_shipped_yaml() -> None:
    kinds = [kind for kind, _ in shipped_yaml()]
    assert kinds.count(ContentKind.PLAYBOOK) >= 3
    assert kinds.count(ContentKind.DETECTION_RULE) >= 6


@pytest.mark.parametrize(
    ("kind", "path"), shipped_yaml(), ids=lambda v: v.name if isinstance(v, Path) else str(v)
)
def test_shipped_yaml_has_no_comment(kind: ContentKind, path: Path) -> None:
    content = yaml_content(kind, path.read_bytes())
    assert content.yaml_comments == ()
    assert comment_findings(lint(content)) == []
