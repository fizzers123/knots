"""Every pinned input of the editor image has an allowed licence or a named exception
(``licenses-allowlist.toml``); Claude Code's is the exception of ADR 0022 E6."""

import tomllib
from pathlib import Path
from typing import Final

ROOT: Final = Path(__file__).resolve().parents[4]
ALLOWLIST: Final = tomllib.loads((ROOT / "licenses-allowlist.toml").read_text())
INPUTS: Final = tomllib.loads((ROOT / "infra" / "editor" / "inputs.toml").read_text())


def test_every_editor_input_is_allowed_or_a_named_exception() -> None:
    allowed = set(ALLOWLIST["allowed"])
    exceptions = ALLOWLIST["exceptions"]
    for extension in INPUTS["extension"]:
        assert extension["license"] in allowed or extension["id"] in exceptions, extension["id"]


def test_claude_code_is_the_named_exception_with_its_reason() -> None:
    [claude] = [e for e in INPUTS["extension"] if e["id"] == "anthropic.claude-code"]
    assert claude["license"] not in ALLOWLIST["allowed"]
    reason = ALLOWLIST["exceptions"]["anthropic.claude-code"]
    assert "ADR 0022 E6" in reason
    assert claude["license"] in reason
