"""AN-073: writing the parameters cell of a detection flow formats it with ruff itself (the
shipped notebook is exactly what the command writes), and ``--check`` is the lint's mirror
rule, reading the files with the lint's strict YAML loading."""

import shutil
from pathlib import Path

import pytest
from knots.lint import FLOW_RULES_MIRROR, lint_script

from vibesoar_worker.detection import flow_rules

from .support import FLOW

ROOT = Path(__file__).resolve().parents[4]
RUFF_CONFIGS = ("pyproject.toml", "flows/ruff.toml")


def repository_copy(tmp_path: Path) -> Path:
    """The flow folder at its place in a copy of the repository's ruff configuration, so
    ruff formats it as it formats the shipped one."""
    for name in RUFF_CONFIGS:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
    folder = tmp_path / "flows" / FLOW.name
    shutil.copytree(FLOW, folder)
    return folder


def test_writing_reproduces_the_shipped_notebook_without_a_manual_format(
    tmp_path: Path,
) -> None:
    folder = repository_copy(tmp_path)
    notebook = folder / "flow.ipynb"
    high, low = '\\"level\\": \\"high\\"', '\\"level\\": \\"low\\"'
    stale = notebook.read_text(encoding="utf-8").replace(high, low, 1)
    assert stale != notebook.read_text(encoding="utf-8")
    notebook.write_text(stale, encoding="utf-8")
    assert flow_rules.main([str(folder), "--check"]) == 1
    assert flow_rules.main([str(folder)]) == 0
    assert notebook.read_bytes() == (FLOW / "flow.ipynb").read_bytes()
    assert flow_rules.main([str(folder), "--check"]) == 0


def test_check_is_the_lint_mirror_rule(tmp_path: Path) -> None:
    folder = repository_copy(tmp_path)
    flow_rules.check(folder)
    first = sorted((folder / "rules").glob("*.yaml"))[0]
    first.write_text(first.read_text(encoding="utf-8").replace("level: high", "level: low"))
    with pytest.raises(flow_rules.FlowRulesError, match="differ"):
        flow_rules.check(folder)
    assert FLOW_RULES_MIRROR == "KL-30"


def test_rule_files_are_read_strictly(tmp_path: Path) -> None:
    folder = repository_copy(tmp_path)
    first = sorted((folder / "rules").glob("*.yaml"))[0]
    first.write_text(first.read_text(encoding="utf-8") + "level: low\n", encoding="utf-8")
    with pytest.raises(flow_rules.FlowRulesError, match="used twice"):
        flow_rules.folder_rules(folder)
    assert flow_rules.main([str(folder), "--check"]) == 1


def test_the_written_parameters_cell_has_no_comment() -> None:
    """AN-082: the cell the command writes passes KL-33; the markdown cell explains it."""
    source = flow_rules.parameters_source(flow_rules.folder_rules(FLOW))
    assert [f.rule_id for f in lint_script(source) if f.rule_id == "KL-33"] == []
