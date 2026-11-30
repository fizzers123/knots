"""``make nb-test [capability]`` (the shim and ``nbtest.py``) and the organisation drop-in."""

import json
import os
import subprocess
from pathlib import Path
from typing import Final

import pytest
from knots.lint import KNOTS_RULES, ContentKind, Rule, Severity, lint_sample
from knots_claude import nbtest, organisation

CLAUDE: Final = Path(__file__).resolve().parents[1]
SHIPPED_GOLD: Final = CLAUDE.parents[2] / "capabilities" / "detection" / "gold" / "gold.ipynb"
PASSING: Final = "def test_passes() -> None:\n    assert 1 + 1 == 2\n"
FAILING: Final = "def test_fails() -> None:\n    assert 1 + 1 == 3\n"


def _draft(workspace: Path, capability: str, day: str, test: str) -> Path:
    folder = workspace / f"{capability}-{day}" / "capabilities" / capability
    (folder / "tests").mkdir(parents=True)
    (folder / "capability.yaml").write_text(f"id: {capability}\n")
    (folder / "tests" / "test_it.py").write_text(test)
    return folder


def test_the_draft_is_chosen_by_name_place_or_alone(tmp_path: Path) -> None:
    detection = _draft(tmp_path, "detection", "2026-11-08", PASSING)
    older = _draft(tmp_path, "detection", "2026-11-01", PASSING)
    ueba = _draft(tmp_path, "ueba", "2026-11-08", PASSING)
    newest_detection = detection
    assert nbtest.choose(tmp_path, "detection", tmp_path) == newest_detection
    assert nbtest.choose(tmp_path, "ueba", tmp_path) == ueba
    assert nbtest.choose(tmp_path, None, older / "tests") == older
    two_capabilities_need_a_name = nbtest.choose(tmp_path, None, tmp_path) is None
    assert two_capabilities_need_a_name
    assert nbtest.choose(tmp_path, "sandbox", tmp_path) is None


@pytest.mark.parametrize(("test", "code"), [(PASSING, 0), (FAILING, 1)])
def test_it_runs_the_tests_in_a_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, test: str, code: int
) -> None:
    folder = _draft(tmp_path, "detection", "2026-11-08", test)
    monkeypatch.setenv("KNOTS_EDITOR_WORKSPACE", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    assert nbtest.main(["detection"]) == code
    assert not list(folder.rglob("__pycache__"))
    assert not list(folder.rglob(".pytest_cache"))


FINDS_ITS_NOTEBOOK: Final = (
    "from pathlib import Path\n\n\n"
    "def test_finds_its_notebook() -> None:\n"
    '    assert (Path(__file__).resolve().parents[1] / "gold.ipynb").is_file()\n'
)


def test_the_tests_run_in_the_flat_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """FT-012: the draft keeps its notebooks in their kinds' folders; its tests run in the
    flat copy they are written for, as in the worker's sandbox. AN-071: nb-test lints first,
    so the notebook is a real one (the shipped Gold notebook, which lints clean), not an
    empty object; the draft is not changed."""
    folder = _draft(tmp_path, "detection", "2026-11-08", FINDS_ITS_NOTEBOOK)
    (folder / "gold").mkdir()
    (folder / "gold" / "gold.ipynb").write_bytes(SHIPPED_GOLD.read_bytes())
    monkeypatch.setenv("KNOTS_EDITOR_WORKSPACE", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    assert nbtest.main(["detection"]) == 0
    assert (folder / "gold" / "gold.ipynb").is_file()
    assert not (folder / "gold.ipynb").exists()
    copy = nbtest.flat_copy(folder, tmp_path / "scratch")
    assert (copy / "gold.ipynb").is_file()
    assert not (copy / "gold" / "gold.ipynb").exists()


def test_the_folders_are_the_contracts() -> None:
    from vibesoar_contracts.notebooks import KIND_FOLDERS

    assert set(nbtest.TIER_FOLDERS) == set(KIND_FOLDERS.values())


def test_bad_arguments(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KNOTS_EDITOR_WORKSPACE", str(tmp_path))
    assert nbtest.main(["../x"]) == 2
    assert nbtest.main(["a", "b"]) == 2
    no_draft: list[str] = []
    assert nbtest.main(no_draft) == 2


def test_make_knows_nb_test_only() -> None:
    shim = CLAUDE / "bin" / "make"
    assert os.access(shim, os.X_OK)
    for args in (["all"], [], ["nb-test", "a", "b"], ["-C", "/", "nb-test"]):
        done = subprocess.run(  # noqa: S603 - the shim under test
            ["/bin/sh", str(shim), *args], capture_output=True, check=False
        )
        assert done.returncode == 2, args
    assert "knots_claude.nbtest" in shim.read_text()


def test_the_organisation_drop_in(tmp_path: Path) -> None:
    one = "6f1c3b8e-2a4d-4e7f-9b10-0c2d3e4f5a6b"
    two = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
    assert organisation.settings(one) == {"forceLoginOrgUUID": one}
    assert organisation.settings(f"{one},{two}") == {"forceLoginOrgUUID": [one, two]}
    for bad in ("", ",", "not-a-uuid", one.upper(), f"{one},", "{" + one + "}"):
        with pytest.raises(ValueError, match="UUID"):
            organisation.settings(bad)
    out = tmp_path / "50-organisation.json"
    assert organisation.main([one, str(out)]) == 0
    assert json.loads(out.read_text()) == {"forceLoginOrgUUID": one}
    assert organisation.main(["x", str(tmp_path / "no.json")]) == 2
    assert not (tmp_path / "no.json").exists()


def _blocking_notebook_rule() -> Rule:
    for rule in KNOTS_RULES.rules:
        bad = rule.bad
        if (
            rule.severity is Severity.BLOCKING
            and bad.kind is ContentKind.NOTEBOOK
            and bad.raw is None
            and bad.scenarios is None
            and bad.rule_files is None
            and any(f.rule_id == rule.id for f in lint_sample(bad))
        ):
            return rule
    msg = "no blocking notebook rule"
    raise AssertionError(msg)


def test_nb_test_prints_each_finding_with_its_fix_and_fails_on_a_blocking_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """AN-071: the lint runs first; a blocking finding fails nb-test even when the tests
    pass, because the promotion to PROD would refuse it."""
    folder = _draft(tmp_path, "detection", "2026-11-08", PASSING)
    rule = _blocking_notebook_rule()
    (folder / "silver").mkdir()
    (folder / "silver" / f"{rule.bad.stem or 'silver-x'}.ipynb").write_bytes(rule.bad.data())
    monkeypatch.setenv("KNOTS_EDITOR_WORKSPACE", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    assert nbtest.main(["detection"]) == 1
    out = capsys.readouterr().out
    assert f"{rule.id} blocking {rule.title}" in out
    assert f"  fix: {rule.fix}" in out
    assert f"  example: {rule.example}" in out
    assert "blocking lint findings" in out
