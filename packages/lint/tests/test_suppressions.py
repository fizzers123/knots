"""AN-077: an inline suppression names exactly the rule it silences, and VL-1 counts it."""

import json
import subprocess
from pathlib import Path
from typing import Final

import pytest
from lint_repository import ROOT, commit, scratch_repository, write, write_baseline

from vibesoar_lint import cli
from vibesoar_lint.cli import run
from vibesoar_lint.comments import python_comments
from vibesoar_lint.suppressions import counts_per_rule, suppressions_in

MODULE: Final = "apps/api/src/vibesoar_api/runner.py"
CALL: Final = "subprocess.run(command)"
PYTHON_UNNAMED: Final = {
    "a bare noqa": f"{CALL}  # noqa\n",
    "a noqa with a colon and no code": f"{CALL}  # noqa:\n",
    "a bare noqa after a reason": f"{CALL}  # noqa - the command is fixed\n",
    "an upper-case NOQA": f"{CALL}  # NOQA\n",
    "a file-wide ruff noqa": "# ruff: noqa\nimport subprocess\n",
    "a file-wide flake8 noqa": "# flake8: noqa\nimport subprocess\n",
    "a file-wide ruff noqa with a colon and no code": "# ruff: noqa:\nimport subprocess\n",
}
PYTHON_NAMED: Final = {
    "a noqa that names its code and reason": f"{CALL}  # noqa: S603 fixed arguments\n",
    "a noqa that names two codes": f"{CALL}  # noqa: S603, S607 the git of PATH\n",
    "a file-wide ruff noqa that names its code": "# ruff: noqa: E501 a table of hashes\nX = 1\n",
    "the word noqa inside a string": 'TEXT = "# noqa"\n',
}
NODE: Final = ("pnpm", "exec", "node", "packages/lint/tests/eslint_report.mjs")
WEB_FILE: Final = "apps/web/src/vl1-probe/sample.ts"
ESLINT_UNNAMED: Final = {
    "a bare disable-next-line": "// eslint-disable-next-line\nexport const a = 1;\n",
    "a bare disable-line": "export const a = 1; // eslint-disable-line\n",
    "a file-wide disable": "/* eslint-disable */\nexport const a = 1;\n",
    "a file-wide disable with a reason only": (
        "/* eslint-disable -- generated */\nexport const a = 1;\n"
    ),
    "a disable-next-line with a reason only": (
        "// eslint-disable-next-line -- the regex reads ANSI codes\nexport const a = 1;\n"
    ),
}
ESLINT_NAMED: Final = {
    "a disable-next-line that names its rule": (
        "// eslint-disable-next-line no-console -- a CLI\nconsole.log(1);\n"
    ),
    "a file-wide disable that names its rule": (
        "/* eslint-disable no-console -- a CLI */\nconsole.log(1);\n"
    ),
    "a string that reads like a directive": 'export const text = "// eslint-disable";\n',
}


def found_suppressions(text: str) -> list[tuple[int, tuple[str, ...]]]:
    comments = python_comments(MODULE, text.encode())
    return [(found.line, found.codes) for found in suppressions_in(comments)]


@pytest.mark.parametrize("text", PYTHON_UNNAMED.values(), ids=PYTHON_UNNAMED.keys())
def test_a_python_suppression_without_a_rule_names_no_code(text: str) -> None:
    [(_, codes)] = found_suppressions(text)
    assert codes == ()


@pytest.mark.parametrize("text", PYTHON_NAMED.values(), ids=PYTHON_NAMED.keys())
def test_a_python_suppression_that_names_its_rule_is_counted_by_rule(text: str) -> None:
    assert all(codes for _, codes in found_suppressions(text))


def test_the_codes_of_a_suppression_are_counted_once_each() -> None:
    comments = python_comments(MODULE, (PYTHON_NAMED["a noqa that names two codes"] * 2).encode())
    assert counts_per_rule(suppressions_in(comments)) == {"S603": 2, "S607": 2}


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = scratch_repository(tmp_path)
    monkeypatch.setattr(cli, "eslint_counts", lambda _root: {})
    return root


def check(root: Path, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = run(["--root", str(root), "check"])
    return code, capsys.readouterr().out


@pytest.mark.parametrize("text", PYTHON_UNNAMED.values(), ids=PYTHON_UNNAMED.keys())
def test_an_unnamed_suppression_is_refused_even_within_the_baseline(
    repository: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    write(repository, MODULE, text)
    write_baseline(repository, {MODULE: 1})
    commit(repository, "a baselined comment line")
    code, output = check(repository, capsys)
    assert code == 1
    assert "that names no rule silences every ruff rule" in output
    assert "never add a suppression to make a finding pass" in output
    assert output.splitlines()[-1].startswith("vs-repo-lint: 1 finding in 1 rule")


@pytest.mark.parametrize("text", PYTHON_NAMED.values(), ids=PYTHON_NAMED.keys())
def test_a_named_suppression_with_a_reason_passes(
    repository: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    write(repository, MODULE, text)
    code, output = check(repository, capsys)
    assert code == 0, output
    assert output.splitlines()[-1] == "vs-repo-lint: no findings; ran VL-1"


def test_the_summary_counts_the_suppressions_per_rule(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(repository, MODULE, PYTHON_NAMED["a noqa that names two codes"])
    write(
        repository,
        "apps/api/tests/test_runner.py",
        PYTHON_NAMED["a noqa that names its code and reason"],
    )
    _, output = check(repository, capsys)
    assert "suppressions: S603 2, S607 1 (3 in 2 rules)" in output.splitlines()


def eslint_suppressions(cases: dict[str, str]) -> list[dict[str, object]]:
    finished = subprocess.run(  # noqa: S603 a fixed node script through pnpm
        [*NODE, "suppressions"],
        cwd=ROOT,
        input=json.dumps([{"path": WEB_FILE, "code": code} for code in cases.values()]),
        capture_output=True,
        check=True,
        text=True,
    )
    answers: list[dict[str, object]] = json.loads(finished.stdout)
    return answers


def test_an_eslint_suppression_without_a_rule_is_refused_even_when_it_silences_itself() -> None:
    for name, answer in zip(ESLINT_UNNAMED, eslint_suppressions(ESLINT_UNNAMED), strict=True):
        assert answer["fatal"] == 0, name
        assert answer["lines"] == [1], name
        assert answer["errorCount"] != 0, name


def test_an_eslint_suppression_that_names_its_rule_passes() -> None:
    for name, answer in zip(ESLINT_NAMED, eslint_suppressions(ESLINT_NAMED), strict=True):
        assert answer["fatal"] == 0, name
        assert answer["lines"] == [], name
