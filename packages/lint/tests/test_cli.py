from pathlib import Path

import pytest
from lint_repository import baseline_counts, commit, scratch_repository, write, write_baseline

from vibesoar_lint import cli
from vibesoar_lint.cli import run
from vibesoar_lint.rule import EXAMPLE, FIX, TITLE

MODULE = "apps/api/src/vibesoar_api/sessions.py"
CLEAN = "IDLE_LIMIT_SECONDS = 15 * 60\n"
PRIVATE_TEXT = "the idle limit for ana.muster@bank.example"
COMMENTED = f"IDLE_LIMIT_SECONDS = 900  # {PRIVATE_TEXT}\n"


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = scratch_repository(tmp_path)
    monkeypatch.setattr(cli, "eslint_counts", lambda _root: {})
    return root


def check(root: Path, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = run(["--root", str(root), "check"])
    return code, capsys.readouterr().out


def finding_lines(output: str) -> list[str]:
    return [line for line in output.splitlines() if line.startswith("  ") and ".py:" in line]


def test_a_new_comment_fails_with_the_fix_and_never_its_text(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(repository, MODULE, COMMENTED)
    code, output = check(repository, capsys)
    assert code == 1
    assert f"VL-1 {TITLE} (blocking): 1 finding" in output
    assert f"  {MODULE}:1 a comment that is neither" in output
    assert output.count(FIX) == 1
    assert output.count(EXAMPLE) == 1
    assert "its baseline allows 0" in output
    assert PRIVATE_TEXT not in output


def test_clean_code_and_the_allowed_forms_pass(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(repository, MODULE, CLEAN)
    write(
        repository,
        "apps/api/src/vibesoar_api/policies.py",
        "# EXTERNAL(FortiGate): a policy id is unique only inside its VDOM\nKEY = 'vdom/id'\n",
    )
    code, output = check(repository, capsys)
    assert code == 0
    assert output.splitlines()[-1] == "vs-repo-lint: no findings; ran VL-1"


def test_a_file_within_its_baseline_passes_and_one_more_comment_fails(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(repository, MODULE, COMMENTED)
    write_baseline(repository, {MODULE: 1})
    commit(repository, "the existing comment")
    assert check(repository, capsys)[0] == 0
    write(repository, MODULE, COMMENTED + "# and a second one\n")
    code, output = check(repository, capsys)
    assert code == 1
    assert len(finding_lines(output)) == 2
    assert output.splitlines()[-1].startswith("vs-repo-lint: 2 findings in 1 rule")


def test_content_and_generated_code_are_outside_the_scope(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for path in (
        "scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py",
        "scripts/demo_capabilities/detection/tests/test_bronze.py",
        "infra/notebooks/template/example-flow/test_flow.py",
        "capabilities/detection/tests/test_silver.py",
        "docs/example.py",
    ):
        write(repository, path, COMMENTED)
    write(repository, "scripts/demo_connectors.py", CLEAN)
    assert check(repository, capsys)[0] == 0


def test_tests_and_scripts_are_in_the_scope(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(repository, "apps/api/tests/test_sessions.py", COMMENTED)
    write(repository, "scripts/demo_connectors.py", COMMENTED)
    code, output = check(repository, capsys)
    assert code == 1
    assert len(finding_lines(output)) == 2


def test_shrink_lowers_and_drops_but_never_raises(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(repository, MODULE, COMMENTED + "# two\n# three\n")
    write(repository, "apps/api/src/vibesoar_api/clean.py", CLEAN)
    write(repository, "apps/api/src/vibesoar_api/more.py", COMMENTED + "# two\n")
    write_baseline(
        repository,
        {
            MODULE: 5,
            "apps/api/src/vibesoar_api/clean.py": 2,
            "apps/api/src/vibesoar_api/more.py": 1,
        },
    )
    commit(repository, "a baseline with slack")
    assert run(["--root", str(repository), "baseline", "--shrink"]) == 0
    assert baseline_counts(repository) == {MODULE: 3, "apps/api/src/vibesoar_api/more.py": 1}
    capsys.readouterr()
    assert check(repository, capsys)[0] == 1


def test_a_committed_raise_fails_the_check(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_baseline(repository, {})
    commit(repository, "the baseline")
    write(repository, MODULE, COMMENTED)
    write_baseline(repository, {MODULE: 1})
    commit(repository, "a raise")
    code, output = check(repository, capsys)
    assert code == 1
    assert "  packages/lint/baseline/comments.json version " in output
    assert "the baseline only shrinks" in output


def test_python_that_cannot_be_read_is_a_usage_error(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(repository, MODULE, "def broken(:\n")
    assert check(repository, capsys)[0] == 2


def test_the_help_is_the_module_docstring(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        run(["--help"])
    assert "baseline --shrink" in capsys.readouterr().out


def test_eslint_counts_of_ignored_or_unlisted_files_never_enter_the_baseline(
    repository: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(repository, ".gitignore", "var/\n")
    write(repository, "apps/web/src/view.ts", "export const v = 1;\n")
    linted = {"apps/web/src/view.ts": 2, "var/probe.mjs": 4, "docs/x.ts": 1}
    monkeypatch.setattr(cli, "eslint_counts", lambda _root: linted)
    assert run(["--root", str(repository), "baseline", "--initial"]) == 0
    assert baseline_counts(repository) == {"apps/web/src/view.ts": 2}
