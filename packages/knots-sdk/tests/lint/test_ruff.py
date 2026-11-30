"""AN-072: KL-20, ruff's S, B, ASYNC and SIM rules as warnings. The tests run the pinned
ruff of ``uv.lock`` (the dev dependency beside this Python), offline and isolated, the
way ``vs-lint check --ruff`` does."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from knots.lint import (
    KNOTS_RULES,
    Content,
    ContentKind,
    Finding,
    LintError,
    Location,
    Sample,
    Severity,
    notebook_bytes_content,
    script_bytes_content,
    script_content,
)
from knots.lint._ruff import (
    NATIVE,
    RUFF,
    RUFF_VERSION,
    ruff_command,
    ruff_findings,
    ruff_source,
)
from knots.lint.cli import run

ROOT = Path(__file__).resolve().parents[4]
RUFF_BINARY = Path(sys.executable).parent / "ruff"
RULE = KNOTS_RULES.rule(RUFF)


def ruff(content: Content) -> list[Finding]:
    source = ruff_source(content)
    if source is None:
        return []
    done = subprocess.run(  # noqa: S603 - the pinned ruff of this venv
        ruff_command(str(RUFF_BINARY)),
        input=source.text.encode(),
        capture_output=True,
        check=True,
        timeout=60,
    )
    return ruff_findings(content, source, done.stdout)


def sample_content(sample: Sample) -> Content:
    if sample.kind is ContentKind.ACTION_SCRIPT:
        return script_bytes_content(sample.data())
    return notebook_bytes_content(sample.data(), sample.stem)


def test_the_pinned_version_is_the_lockfile() -> None:
    lock = (ROOT / "uv.lock").read_text(encoding="utf-8")
    match = re.search(r'name = "ruff"\nversion = "([^"]+)"', lock)
    assert match is not None
    assert match.group(1) == RUFF_VERSION
    version = subprocess.run(  # noqa: S603 - the pinned ruff of this venv
        [str(RUFF_BINARY), "--version"], capture_output=True, check=True, text=True
    )
    assert version.stdout.strip() == f"ruff {RUFF_VERSION}"


def test_the_command_is_isolated_offline_and_selects_the_four_families() -> None:
    command = ruff_command("ruff")
    assert command[:2] == ["ruff", "check"]
    assert {"--isolated", "--no-cache", "--exit-zero"} <= set(command)
    assert command[command.index("--select") + 1] == "S,B,ASYNC,SIM"
    assert set(command[command.index("--ignore") + 1].split(",")) == set(NATIVE) | {"SIM105"}
    assert command[-1] == "-"


def test_the_codes_raised_to_blocking_are_rules_of_the_engine() -> None:
    assert NATIVE == {
        "S102": "KL-17",
        "S307": "KL-17",
        "S105": "KL-12",
        "S106": "KL-12",
        "S107": "KL-12",
        "S110": "KL-16",
        "S112": "KL-16",
        "B012": "KL-16",
    }
    for rule_id in set(NATIVE.values()):
        rule = KNOTS_RULES.rule(rule_id)
        assert rule.severity is Severity.BLOCKING
        assert all(code in rule.origin for code, owner in NATIVE.items() if owner == rule_id)


def test_the_bad_example_is_a_warning_with_ruffs_code() -> None:
    [finding] = ruff(sample_content(RULE.bad))
    assert finding.rule_id == RUFF
    assert finding.severity is Severity.WARNING
    assert finding.waivable
    assert finding.message == "ruff B006 reports a likely bug at this line"
    assert finding.location == Location(cell=0, line=4)


def test_the_good_example_is_clean() -> None:
    assert ruff(sample_content(RULE.good)) == []


def test_the_native_codes_are_not_reported_twice() -> None:
    code = 'password = "fake"\ntry:\n    x = 1\nexcept Exception:\n    pass\neval("1")\n'
    assert ruff(script_content(code)) == []


def test_ruffs_message_is_never_passed_on() -> None:
    """SIM108's own message writes the line it suggests, with the content's values."""
    code = 'if a:\n    chosen_marker = "fake-value-0123"\nelse:\n    chosen_marker = "x"\n'
    [finding] = ruff(script_content(code))
    assert finding.message == "ruff SIM108 reports code that has a simpler form at this line"
    for text in (finding.message, finding.fix, json.dumps(finding.to_json())):
        assert "fake-value-0123" not in text
        assert "chosen_marker" not in text


def test_cells_and_lines_map_back() -> None:
    sample = Sample(
        ContentKind.LEGACY_FLOW,
        ("import knots\n", "x = 1\n\n\ndef f(items=[]):\n    return items\n"),
    )
    [finding] = ruff(sample_content(sample))
    assert finding.location == Location(cell=1, line=4)


def test_content_that_is_not_python_is_not_given_to_ruff() -> None:
    assert ruff_source(script_content("def broken(:\n")) is None
    assert ruff_source(script_bytes_content(b"\xff")) is None


@pytest.mark.parametrize(
    "report",
    [b"not json", b"{}", b"[1]", b'[{"code": "B006"}]', b'[{"code": 5, "location": {"row": 1}}]'],
)
def test_a_report_that_is_not_ruffs_is_a_tool_error(report: bytes) -> None:
    content = script_content("x = 1\n")
    source = ruff_source(content)
    assert source is not None
    with pytest.raises(LintError):
        ruff_findings(content, source, report)


def test_a_syntax_diagnostic_without_a_code_is_left_to_kl_1() -> None:
    content = script_content("x = 1\n")
    source = ruff_source(content)
    assert source is not None
    assert ruff_findings(content, source, b'[{"code": null, "location": {"row": 1}}]') == []


def test_vs_lint_check_ruff(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / f"{RULE.bad.stem}.ipynb"
    bad.write_bytes(RULE.bad.data())
    assert run(["check", "--ruff", str(bad)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == f"{bad}:cell0:line4 KL-20 warning {RULE.title}"
    assert lines[1] == "  message: ruff B006 reports a likely bug at this line"
    assert lines[-1] == "vs-lint: 1 file(s), 0 blocking, 1 warning(s)"
    assert run(["check", str(bad)]) == 0
    assert capsys.readouterr().out.splitlines()[-1].endswith("0 warning(s)")
