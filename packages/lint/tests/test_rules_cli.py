from pathlib import Path

import pytest
from lint_repository import commit, git, scratch_repository, write

from vibesoar_lint.cli import run

BAD_API_MODULE = "apps/api/src/vibesoar_api/sample.py"


def test_the_rules_command_prints_each_finding_with_its_fix(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    git(tmp_path, "init", "--quiet", "--initial-branch=main")
    write(tmp_path, BAD_API_MODULE, "import vibesoar_worker\n")
    commit(tmp_path, "sample")
    assert run(["--root", str(tmp_path), "rules"]) == 1
    output = capsys.readouterr().out
    assert "VL-5 An import across an architecture boundary (blocking): " in output
    assert output.count("  fix: Keep to the boundary the message names") == 1
    assert output.count("  example: apps/api/src/vibesoar_api/tickets/listing.py") == 1
    assert f"  {BAD_API_MODULE}:1 " in output
    assert "the boundary `the API never runs a kernel` expects this file" in output
    assert "the contract routes are gone" in output
    summary = output.splitlines()[-1]
    assert summary.startswith("vs-repo-lint: ")
    assert " findings in " in summary
    assert summary.endswith("; ran VL-4, VL-5, VL-7, VL-8, VL-10")


def test_all_prints_the_comment_rule_and_the_python_rules_in_one_block(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch_repository(tmp_path)
    write(root, BAD_API_MODULE, "import vibesoar_worker  # noqa\n")
    commit(root, "sample")
    assert run(["--root", str(root), "all"]) == 1
    lines = capsys.readouterr().out.splitlines()
    headers = [line for line in lines if line.startswith("VL-")]
    assert [header.split(" ", 1)[0] for header in headers][:2] == ["VL-1", "VL-5"]
    assert lines[-1].endswith("; ran VL-1, VL-4, VL-5, VL-7, VL-8, VL-10, VL-11")
    assert lines[-4].startswith("suppressions: ")
    assert lines[-3].startswith("baseline: ")
    assert lines[-2].startswith("VL-11: there is no infra/site/site.env and no ")


def test_a_file_that_does_not_parse_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    git(tmp_path, "init", "--quiet", "--initial-branch=main")
    write(tmp_path, BAD_API_MODULE, "def broken(:\n")
    assert run(["--root", str(tmp_path), "rules"]) == 2
    assert "vs-repo-lint:" in capsys.readouterr().err
