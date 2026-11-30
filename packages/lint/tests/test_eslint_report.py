"""AN-077: ESLint prints its findings in vs-repo-lint's shape, and ignores what git ignores."""

import json
import subprocess
from pathlib import Path
from typing import Final

from lint_repository import ROOT, git, write

from vibesoar_lint.rule import EXAMPLE, FIX, TITLE

NODE: Final = ("pnpm", "exec", "node", "packages/lint/tests/eslint_report.mjs")
VL_1_RULE: Final = {"id": "VL-1", "title": TITLE, "fix": FIX, "example": EXAMPLE}
VL_2_RULE: Final = {
    "id": "VL-2",
    "title": "A UI string",
    "fix": "Use the catalog.",
    "example": "a.tsx",
}
META: Final = {
    "knots/vl-1-no-comments": {"docs": {"repositoryRule": VL_1_RULE}},
    "knots/vl-1-named-suppressions": {"docs": {"repositoryRule": VL_1_RULE}},
    "knots/vl-2-ui-strings": {"docs": {"repositoryRule": VL_2_RULE}},
    "no-unused-vars": {"docs": {"description": "no unused variables"}},
}


def node(mode: str, *args: str, given: object = None) -> object:
    finished = subprocess.run(  # noqa: S603 a fixed node script through pnpm
        [*NODE, mode, *args],
        cwd=ROOT,
        input=json.dumps(given),
        capture_output=True,
        check=True,
        text=True,
    )
    answer: object = json.loads(finished.stdout)
    return answer


def message(rule_id: str, line: int, text: str, severity: int = 2) -> dict[str, object]:
    return {"ruleId": rule_id, "line": line, "column": 3, "severity": severity, "message": text}


def vl(rule: dict[str, str], what: str) -> str:
    return f"{rule['id']} {what}. {rule['fix']} Example: {rule['example']}"


def result(
    path: str, messages: list[dict[str, object]], suppressed: list[str]
) -> dict[str, object]:
    return {
        "filePath": f"/repo/{path}",
        "messages": messages,
        "suppressedMessages": [{"ruleId": rule_id} for rule_id in suppressed],
    }


def test_the_formatter_groups_by_rule_with_the_fix_and_example_once() -> None:
    results = [
        result(
            "apps/web/src/b.tsx",
            [
                message("knots/vl-2-ui-strings", 4, vl(VL_2_RULE, "literal JSX text")),
                message("knots/vl-1-no-comments", 9, vl(VL_1_RULE, "a comment; budget")),
                message("no-unused-vars", 2, "'x' is defined but never used.", severity=1),
            ],
            ["no-control-regex", "no-control-regex", "react-hooks/exhaustive-deps"],
        ),
        result(
            "apps/web/src/a.ts",
            [message("knots/vl-1-named-suppressions", 1, vl(VL_1_RULE, "an unnamed disable"))],
            [],
        ),
    ]
    lines = node("report", given={"results": results, "rulesMeta": META, "cwd": "/repo"})
    assert lines == [
        f"VL-1 {TITLE} (blocking): 2 findings",
        f"  fix: {FIX}",
        f"  example: {EXAMPLE}",
        "  apps/web/src/a.ts:1 an unnamed disable",
        "  apps/web/src/b.tsx:9 a comment; budget",
        "VL-2 A UI string (blocking): 1 finding",
        "  fix: Use the catalog.",
        "  example: a.tsx",
        "  apps/web/src/b.tsx:4 literal JSX text",
        "no-unused-vars: 1 finding",
        "  apps/web/src/b.tsx:2:3 warning 'x' is defined but never used.",
        "suppressed findings: no-control-regex 2, react-hooks/exhaustive-deps 1 (3 in 2 rules)",
        "eslint: 4 findings in 3 rules",
    ]


def test_a_clean_eslint_run_prints_the_summary() -> None:
    clean = [result("apps/web/src/a.ts", [], [])]
    lines = node("report", given={"results": clean, "rulesMeta": {}, "cwd": "/repo"})
    assert lines == ["suppressed findings: none", "eslint: no findings"]


def test_the_git_ignores_leave_every_tracked_file_eslint_lints_today() -> None:
    answer = node("ignores")
    assert isinstance(answer, dict)
    assert answer["checked"] > 0
    assert answer["changed"] == []


def test_eslint_ignores_what_git_ignores_and_never_a_tracked_file(tmp_path: Path) -> None:
    git(tmp_path, "init", "--quiet", "--initial-branch=main")
    write(tmp_path, ".gitignore", "var/\n*.log\n")
    write(tmp_path, "var/scratch.mjs", "x\n")
    write(tmp_path, "var/probe/run.mjs", "x\n")
    write(tmp_path, "var/kept.mjs", "x\n")
    write(tmp_path, "apps/debug.log", "x\n")
    write(tmp_path, "apps/view.ts", "x\n")
    git(tmp_path, "add", "--force", ".gitignore", "var/kept.mjs", "apps/view.ts")
    assert node("git-ignored", str(tmp_path)) == [
        "apps/debug.log",
        "var/probe/**",
        "var/scratch.mjs",
    ]


def test_without_git_the_config_keeps_its_own_ignores(tmp_path: Path) -> None:
    assert node("git-ignored", str(tmp_path)) == []
    assert node("git-ignored", str(tmp_path / "no-such-folder")) == []
