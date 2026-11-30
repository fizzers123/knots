"""``python -m vibesoar_worker.flows test``: the gate ``make flows-test`` and CI run."""

from pathlib import Path

import pytest

from vibesoar_worker.flows.cli import main

from .conftest import FLOWS, notebook


def test_every_shipped_flow_passes_the_gate(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["test", "--root", str(FLOWS), "defender-xdr", "cmdb-service-context"]) == 0
    out = capsys.readouterr().out
    assert "ok   defender-xdr: tests 4, failed 0, coverage 100.00 %" in out


def test_a_flow_below_full_coverage_fails_the_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "partial"
    folder.mkdir()
    (folder / "flow.ipynb").write_bytes(notebook("x = 1\nif x > 1:\n    y = 2\n"))
    (folder / "test_flow.py").write_text(
        "from pathlib import Path\n\nfrom knots.testing import Flow\n\n\n"
        "def test_runs() -> None:\n"
        "    Flow.load(Path(__file__).with_name('flow.ipynb')).run([])\n"
    )
    (tmp_path / "missing").mkdir()
    assert main(["test", "--root", str(tmp_path), "partial", "missing"]) == 1
    out = capsys.readouterr().out
    assert "FAIL partial: tests 1, failed 0, coverage 66.66 %" in out
    assert "uncovered cell 1: line 3" in out
    assert "FAIL missing: needs flow.ipynb and test_flow.py" in out
    assert main(["test", "--root", str(tmp_path / "missing")]) == 1
