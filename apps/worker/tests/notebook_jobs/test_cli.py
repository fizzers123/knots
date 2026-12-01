"""``make notebooks-test``: every check of every notebook in the working tree; an empty or
missing ``capabilities/`` passes with ``0 notebooks``; a refused folder fails."""

import os
from pathlib import Path

import psycopg
import pytest

from vibesoar_worker.flows.scenarios import LOCAL_FALLBACK_LINE, NOT_LOCAL, loopback_only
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


def fresh_clone(monkeypatch: pytest.MonkeyPatch, folder: Path, env_file: str) -> None:
    """No ``VIBESOAR_*`` variable in the environment and ``folder`` as the working
    directory, holding ``env_file`` as its ``.env`` (AN-133: ``env -i`` after
    ``cp .env.example .env``)."""
    for name in [n for n in os.environ if n.startswith("VIBESOAR_")]:
        monkeypatch.delenv(name)
    folder.mkdir(exist_ok=True)
    (folder / ".env").write_text(env_file, encoding="utf-8")
    monkeypatch.chdir(folder)


def test_a_database_that_is_not_local_is_refused_once_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The refusal is one line naming the variable, never its value; the scenario
    checks then fail with it, and no scratch database is created."""
    root = tmp_path / "capabilities"
    decide_folder(Folder(root)).write()
    fresh_clone(
        monkeypatch,
        tmp_path / "clone",
        "VIBESOAR_DATABASE_URL=postgresql://vibesoar:not-shown@db.bank.example:5432/vibesoar\n",
    )
    assert main(["test", "--root", str(root)]) == 1
    out = capsys.readouterr().out
    server_lines = [line for line in out.splitlines() if line.startswith("scenario server:")]
    assert server_lines == [f"scenario server: {NOT_LOCAL}"]
    assert "db.bank.example" not in out
    assert "not-shown" not in out


def test_a_fresh_clone_checks_its_scenarios_on_the_database_of_its_env_file(
    tmp_path: Path,
    server_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Only ``.env`` names the server, a loopback one: the Decide notebook's scenarios
    pass on scratch databases the check creates and drops. A test server that is not on
    a loopback host (CI's ``postgres`` service) cannot be the fallback, so the test skips
    there; ``VIBESOAR_REQUIRE_DB=1`` never skips an unreachable loopback server."""
    if not loopback_only(server_url):
        pytest.skip("the .env fallback accepts loopback servers only; this test server is not")
    try:
        psycopg.connect(server_url, connect_timeout=3).close()
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    root = tmp_path / "capabilities"
    decide_folder(Folder(root)).write()
    fresh_clone(monkeypatch, tmp_path / "clone", f"VIBESOAR_DATABASE_URL={server_url}\n")
    assert main(["test", "--root", str(root)]) == 0, capsys.readouterr().out
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[0] == LOCAL_FALLBACK_LINE
    assert "NoScenarioServer" not in out
    assert "scenario:quiet-user-scores-low ok" in out
    assert lines[-1].startswith("1 of 1 notebooks passed")
