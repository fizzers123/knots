"""AN-070: ``vs-lint check``: one line per finding, then its message, fix and example, then
a summary; exit 0 clean (warnings alone too), 1 blocking, 2 usage error."""

import json
import re
from pathlib import Path

import pytest
from knots.lint import KNOTS_RULES, Finding, Location, Severity
from knots.lint.cli import exit_code, run

ROOT = Path(__file__).resolve().parents[4]
SILVER = ROOT / "capabilities/detection/silver/silver-defender-xdr.ipynb"
SCRIPT = ROOT / "scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py"
FLOW = ROOT / "flows/defender-xdr"


def test_shipped_content_is_clean(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["check", str(SILVER), str(SCRIPT), str(FLOW)]) == 0
    assert capsys.readouterr().out == "vs-lint: 3 file(s), 0 blocking, 0 warning(s)\n"


def test_a_blocking_finding_is_printed_with_its_fix(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / f"{KNOTS_RULES.rule('KL-2').bad.stem}.ipynb"
    bad.write_bytes(KNOTS_RULES.rule("KL-2").bad.data())
    assert run(["check", str(bad)]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == f"{bad}:cell0:line1 KL-2 blocking An import outside the allowed modules"
    assert re.fullmatch(r"  message: the import of module socket .*", lines[1])
    assert lines[2].startswith("  fix: Import only the modules the message lists.")
    assert lines[3] == "  example: capabilities/detection/silver/silver-defender-xdr.ipynb"
    assert lines[4] == "vs-lint: 1 file(s), 1 blocking, 0 warning(s)"
    assert len(lines) == 5


def test_a_script_and_a_flow_folder(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    script = tmp_path / "action.py"
    script.write_text("import os\n", encoding="utf-8")
    flow = tmp_path / "flow"
    flow.mkdir()
    (flow / "flow.ipynb").write_text(
        json.dumps({"cells": [], "metadata": {"knots": {"stage": "ingest"}}, "nbformat": 4}),
        encoding="utf-8",
    )
    assert run(["check", str(script), str(flow)]) == 1
    out = capsys.readouterr().out
    assert f"{script}:line1 KL-2 blocking" in out
    assert f"{flow}:metadata.knots.stage KL-4 blocking" in out
    assert "example: scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py" in out


@pytest.mark.parametrize("name", ["missing.ipynb", "notes.txt", "folder"])
def test_a_usage_error_exits_2(
    tmp_path: Path, name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    if name == "notes.txt":
        (tmp_path / name).write_text("x", encoding="utf-8")
    if name == "folder":
        (tmp_path / name).mkdir()
    assert run(["check", str(tmp_path / name)]) == 2
    assert capsys.readouterr().out == ""


def test_no_arguments_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as raised:
        run(["check"])
    assert raised.value.code == 2


def finding(severity: Severity) -> Finding:
    return Finding("BL-1", severity, "t", Location(), "m", "f", "e", None, waivable=True)


def test_warnings_alone_exit_0() -> None:
    assert exit_code([finding(Severity.WARNING)]) == 0
    assert exit_code([finding(Severity.WARNING), finding(Severity.BLOCKING)]) == 1
    assert exit_code([]) == 0
