import json
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from vibesoar_connectors_mock.cli import main
from vibesoar_connectors_mock.scenario import DEFENDER_ALERT_ID, ScenarioResult

PACKAGE = Path(__file__).resolve().parents[1]


def test_console_script_is_declared() -> None:
    project = tomllib.loads((PACKAGE / "pyproject.toml").read_text())
    assert project["project"]["scripts"]["vs-sim"] == "vibesoar_connectors_mock.cli:run"


def test_installed_vs_sim_runs_the_scenario(tmp_path: Path) -> None:
    script = Path(sys.executable).parent / "vs-sim"
    assert script.exists(), "run make setup so uv installs the console script"
    out = tmp_path / "result.json"
    done = subprocess.run(  # noqa: S603 - fixed arguments, our own console script
        [str(script), "scenario", "sec-inc-48213", "--out", str(out)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    result = ScenarioResult.model_validate_json(out.read_text())
    assert result.alert is not None
    assert result.alert.id == DEFENDER_ALERT_ID
    assert "Defender alert raised" in done.stderr
    assert json.loads(done.stdout)["ticketId"] == "SEC-INC-48213"


def test_main_prints_json_and_writes_out(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "r.json"
    code = main(
        [
            "scenario",
            "sec-inc-48213",
            "--quiet",
            "--out",
            str(out),
            "--start",
            "2026-10-27T07:31:00+00:00",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    printed = ScenarioResult.model_validate_json(captured.out)
    assert printed == ScenarioResult.model_validate_json(out.read_text())
    assert printed.started_at.isoformat() == "2026-10-27T07:31:00+00:00"


def test_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list"]) == 0
    assert capsys.readouterr().out.startswith("sec-inc-48213\tSEC-INC-48213\t")


def test_injected_failure_is_reported(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        ["scenario", "sec-inc-48213", "--fail", "tenable=rate_limit", "--fail", "citrix=timeout"]
    )
    captured = capsys.readouterr()
    assert code == 0
    result = ScenarioResult.model_validate_json(captured.out)
    assert result.degraded == ["citrix", "tenable"]
    assert "degraded: citrix, tenable" in captured.err


def test_missing_alert_fails_the_command(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scenario", "sec-inc-48213", "--quiet", "--fail", "defender-endpoint=unreachable"])
    assert code == 1
    assert ScenarioResult.model_validate_json(capsys.readouterr().out).alert is None


@pytest.mark.parametrize(
    "argv",
    [
        ["scenario", "sec-inc-00000"],
        ["scenario", "sec-inc-48213", "--speed", "-2"],
        ["scenario", "sec-inc-48213", "--speed", "fast"],
        ["scenario", "sec-inc-48213", "--start", "2026-10-27T07:31:00"],
        ["scenario", "sec-inc-48213", "--start", "yesterday"],
        ["scenario", "sec-inc-48213", "--fail", "tenable=explode"],
        ["scenario", "sec-inc-48213", "--fail", "splunk=timeout"],
        [],
    ],
)
def test_bad_arguments_exit_2(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(argv)
    assert caught.value.code == 2
    assert capsys.readouterr().out == ""
