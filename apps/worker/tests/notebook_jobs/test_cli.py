"""``make notebooks-test``: every check of every notebook in the working tree; an empty or
missing ``capabilities/`` passes with ``0 notebooks``; a refused folder fails."""

from pathlib import Path

import pytest

from vibesoar_worker.notebooks import cli
from vibesoar_worker.notebooks.cli import main

from .conftest import DECIDE, ISOLATE, Folder, decide_folder, detection


@pytest.fixture(autouse=True)
def _keep_logging(monkeypatch: pytest.MonkeyPatch) -> None:
    """The CLI quiets structlog for its own process; in the test process that would hide
    the log lines later tests capture."""
    monkeypatch.setattr(cli, "_quiet", lambda: None)


def test_an_empty_or_missing_root_has_no_notebooks_and_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "capabilities").mkdir()
    assert main(["test", "--root", str(tmp_path / "capabilities")]) == 0
    assert main(["test", "--root", str(tmp_path / "missing")]) == 0
    out = capsys.readouterr().out
    assert "0 notebooks in" in out


def test_a_refused_folder_fails(folder: Folder, capsys: pytest.CaptureFixture[str]) -> None:
    detection(folder).add("notes.txt", b"not a notebook file\n")
    folder.write()
    assert main(["test", "--root", str(folder.root)]) == 1
    out = capsys.readouterr().out
    assert "FAIL capabilities/detection: notebook_refused" in out
    assert "folder_rules [file_not_allowed]" in out


def test_every_notebook_of_the_working_tree_is_checked(
    tmp_path: Path,
    server_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The Act notebook has no test: its unit test fails by name, its checks pass."""
    monkeypatch.setenv("VIBESOAR_TEST_DATABASE_URL", server_url)
    root = tmp_path / "capabilities"
    detection(Folder(root)).write()
    decide_folder(Folder(root)).write()
    assert main(["test", "--root", str(root)]) == 1
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert any(
        line.startswith("ok   ueba/decide-sample-score [decide]: unit_test ok") for line in lines
    ), out
    assert "scenario:quiet-user-scores-low ok" in out
    assert any(
        line.startswith("ok   detection/bronze-defender-xdr [bronze_intake]") for line in lines
    )
    act = next(line for line in lines if line.startswith(f"FAIL detection/{ISOLATE}"))
    assert "unit_test FAILED" in act
    assert "target_confinement ok" in act
    assert "     unit_test: unit_test:not_run" in lines
    assert lines[-1].startswith("3 of 4 notebooks passed")
    assert DECIDE in out
