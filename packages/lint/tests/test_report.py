"""AN-077: the repository rules print one block, grouped by rule."""

from typing import Final

from vibesoar_lint.findings import Finding, RuleText
from vibesoar_lint.report import block_lines

COMMENTS: Final = RuleText("VL-1", "A comment", "Say it with a name.", "packages/lint/a.py")
BOUNDARY: Final = RuleText("VL-5", "An import across", "Keep to the boundary.", "apps/b.py")
URLS: Final = RuleText("VL-4", "An absolute URL", "Configure the connector.", "apps/c.py")
RAN: Final = (COMMENTS, URLS, BOUNDARY)


def test_findings_are_grouped_by_rule_with_the_fix_and_example_once() -> None:
    found = [
        Finding("apps/z.py", 3, BOUNDARY, "the boundary of the API"),
        Finding("apps/a.py", 9, COMMENTS, "a comment"),
        Finding("apps/a.py", 2, COMMENTS, "another comment"),
    ]
    assert block_lines("vs-repo-lint", found, RAN) == [
        "VL-1 A comment (blocking): 2 findings",
        "  fix: Say it with a name.",
        "  example: packages/lint/a.py",
        "  apps/a.py:2 another comment",
        "  apps/a.py:9 a comment",
        "VL-5 An import across (blocking): 1 finding",
        "  fix: Keep to the boundary.",
        "  example: apps/b.py",
        "  apps/z.py:3 the boundary of the API",
        "vs-repo-lint: 3 findings in 2 rules; ran VL-1, VL-4, VL-5",
    ]


def test_groups_follow_the_rule_number_not_the_text() -> None:
    tenth = RuleText("VL-10", "SQL", "Bind.", "apps/d.py")
    found = [Finding("a.py", 1, tenth, "x"), Finding("a.py", 1, BOUNDARY, "y")]
    headers = [line for line in block_lines("t", found, RAN) if not line.startswith(" ")]
    assert headers[:2] == [
        "VL-5 An import across (blocking): 1 finding",
        "VL-10 SQL (blocking): 1 finding",
    ]


def test_a_clean_run_prints_only_the_summary() -> None:
    assert block_lines("vs-repo-lint", [], RAN) == [
        "vs-repo-lint: no findings; ran VL-1, VL-4, VL-5"
    ]


def test_a_finding_without_a_line_names_the_file_alone() -> None:
    lines = block_lines(
        "t", [Finding("packages/lint/baseline/comments.json", 0, COMMENTS, "raised")], RAN
    )
    assert "  packages/lint/baseline/comments.json raised" in lines
    assert lines[-1] == "t: 1 finding in 1 rule; ran VL-1, VL-4, VL-5"


def test_suppressions_are_counted_per_rule_and_the_notes_come_before_the_summary() -> None:
    lines = block_lines(
        "vs-repo-lint",
        [],
        (COMMENTS,),
        suppressions={"S603": 2, "B010": 1, "S101": 2},
        notes=("baseline: 3 comment lines of 1 files left",),
    )
    assert lines == [
        "suppressions: S101 2, S603 2, B010 1 (5 in 3 rules)",
        "baseline: 3 comment lines of 1 files left",
        "vs-repo-lint: no findings; ran VL-1",
    ]
    assert block_lines("t", [], (COMMENTS,), suppressions={})[0] == "suppressions: none"
