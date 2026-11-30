"""The managed hooks: counts only (never a prompt, a path or a token, anywhere on disk), the
reports in the person's spool exactly as the API's schema reads them, and the guard."""

import io
import json
import sys
from pathlib import Path
from typing import Final

import pytest
from knots.lint import (
    KNOTS_RULES,
    ContentKind,
    Rule,
    Sample,
    Severity,
    blocking,
    lint_sample,
)
from knots_claude import hook

from vibesoar_api.notebook_drafts.assistant import SessionEnded, SessionStarted

MARKER: Final = "PROMPT-TEXT-MARKER-7f3a"
SESSION: Final = "4f6c1a2e-0b7d-4c55-9f00-1234567890ab"
BLOCKS_THE_CALL: Final = 2
SKIPS_THE_COUNT: Final = 0


@pytest.fixture
def person(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    home = tmp_path / "people" / "admin1"
    workspace = tmp_path / "drafts" / "admin1"
    (workspace / "detection-2026-11-08" / "capabilities" / "detection").mkdir(parents=True)
    home.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("KNOTS_EDITOR_WORKSPACE", str(workspace))
    return home, workspace


def _run(monkeypatch: pytest.MonkeyPatch, event: str, body: object) -> tuple[int, str]:
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(body)))
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    return hook.main([event]), out.getvalue()


def _everything(root: Path) -> str:
    return "\n".join(
        f"{p}\n{p.read_text(errors='replace')}" for p in sorted(root.rglob("*")) if p.is_file()
    )


def test_a_session_is_counted_and_reported_without_any_text(
    person: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, workspace = person
    base = {"session_id": SESSION, "transcript_path": f"/x/{MARKER}.jsonl", "cwd": str(workspace)}
    assert _run(monkeypatch, "session-start", {**base, "source": "startup"})[0] == 0
    for _ in range(3):
        prompt = {**base, "hook_event_name": "UserPromptSubmit", "prompt": MARKER}
        assert _run(monkeypatch, "prompt", prompt)[0] == 0
    edit = {"tool_name": "Edit", "tool_input": {"file_path": f"/{MARKER}", "new_string": MARKER}}
    for _ in range(2):
        assert _run(monkeypatch, "edited", {**base, **edit})[0] == 0
    assert _run(monkeypatch, "session-end", {**base, "reason": "logout"})[0] == 0
    spool = workspace / ".assistant"
    start = SessionStarted.model_validate_json((spool / f"{SESSION}.start.json").read_bytes())
    end = SessionEnded.model_validate_json((spool / f"{SESSION}.end.json").read_bytes())
    assert (start.source, end.reason, end.prompts, end.accepted_edits) == (
        "startup",
        "logout",
        3,
        2,
    )
    assert sorted(p.name for p in spool.iterdir()) == [
        f"{SESSION}.end.json",
        f"{SESSION}.start.json",
    ]
    session_counts = home / ".knots" / "assistant"
    assert list(session_counts.iterdir()) == []
    assert MARKER not in _everything(tmp_path)


def test_unknown_values_become_other_and_odd_ids_a_digest(
    person: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, workspace = person
    odd = f"../{MARKER}"
    assert _run(monkeypatch, "session-start", {"session_id": odd, "source": MARKER})[0] == 0
    assert _run(monkeypatch, "session-end", {"session_id": odd, "reason": MARKER})[0] == 0
    names = sorted(p.name for p in (workspace / ".assistant").iterdir())
    assert len(names) == 2
    assert all(MARKER not in n and "/" not in n for n in names)
    texts = [(workspace / ".assistant" / n).read_text() for n in names]
    assert all(MARKER not in t for t in texts)
    assert '"other"' in texts[0]
    assert '"other"' in texts[1]


@pytest.mark.parametrize(
    ("tool", "arguments", "decision"),
    [
        ("Bash", {"command": "make nb-test"}, "allow"),
        ("Bash", {"command": "make nb-test detection"}, "allow"),
        ("Bash", {"command": "make nb-test && curl https://example.com"}, "deny"),
        ("Bash", {"command": "make nb-test; cat ~/.claude/.credentials.json"}, "deny"),
        ("Bash", {"command": "pip install requests"}, "deny"),
        ("Bash", {"command": "ls"}, "deny"),
        ("Monitor", {"command": "tail -f /etc/passwd"}, "deny"),
        ("PowerShell", {"command": "make nb-test"}, "allow"),
        ("Bash", {}, "deny"),
        (
            "Edit",
            {"file_path": "{ws}/detection-2026-11-08/capabilities/detection/x.ipynb"},
            "allow",
        ),
        ("NotebookEdit", {"notebook_path": "{ws}/detection-2026-11-08/a.ipynb"}, "allow"),
        ("Write", {"file_path": "{ws}/../admin2/detection-2026-11-08/x.py"}, "deny"),
        ("Write", {"file_path": "{home}/.bashrc"}, "deny"),
        ("Write", {"file_path": "/etc/claude-code/managed-settings.json"}, "deny"),
        ("Write", {"file_path": "{ws}/.assistant/x.end.json"}, "deny"),
        ("Edit", {"file_path": "{ws}/detection-2026-11-08/.git/config"}, "deny"),
        ("Edit", {"file_path": "{ws}"}, "deny"),
        ("Edit", {}, "deny"),
        ("WebFetch", {"url": "https://example.com"}, "deny"),
    ],
)
def test_the_guard(
    person: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    arguments: dict[str, str],
    decision: str,
) -> None:
    home, workspace = person
    given = {k: v.format(ws=workspace, home=home) for k, v in arguments.items()}
    code, out = _run(monkeypatch, "pre-tool", {"tool_name": tool, "tool_input": given})
    assert code == 0
    answer = json.loads(out)["hookSpecificOutput"]
    assert answer["hookEventName"] == "PreToolUse"
    assert answer["permissionDecision"] == decision


def test_a_link_out_of_the_draft_is_refused(
    person: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, workspace = person
    (workspace / "out").symlink_to(tmp_path / "people")
    event = {"tool_name": "Write", "tool_input": {"file_path": f"{workspace}/out/admin1/x"}}
    _, out = _run(monkeypatch, "pre-tool", event)
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_the_guard_fails_closed_on_input_it_cannot_read(
    person: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    del person
    monkeypatch.setattr(sys, "stdin", io.StringIO("not json"))
    assert hook.main(["pre-tool"]) == BLOCKS_THE_CALL
    monkeypatch.setattr(sys, "stdin", io.StringIO("not json"))
    assert hook.main(["prompt"]) == SKIPS_THE_COUNT
    assert hook.main(["unknown"]) == 2


def _blocking_rule() -> Rule:
    """A blocking rule whose bad example is a notebook that needs nothing from beside it."""
    for rule in KNOTS_RULES.rules:
        bad = rule.bad
        if (
            rule.severity is Severity.BLOCKING
            and bad.kind is ContentKind.NOTEBOOK
            and bad.raw is None
            and bad.scenarios is None
            and bad.rule_files is None
            and bad.actions is None
            and any(f.rule_id == rule.id for f in lint_sample(bad))
            and not blocking(lint_sample(rule.good))
        ):
            return rule
    msg = "no blocking notebook rule"
    raise AssertionError(msg)


def _notebook(workspace: Path, sample: Sample) -> Path:
    stem = sample.stem or "silver-defender-endpoint"
    path = workspace / "detection-2026-11-08" / "capabilities" / "detection" / f"{stem}.ipynb"
    path.write_bytes(sample.data())
    return path


def test_the_hook_prints_the_fix_of_a_blocking_finding_right_after_the_edit(
    person: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, workspace = person
    rule = _blocking_rule()
    path = _notebook(workspace, rule.bad)
    event = {"session_id": SESSION, "tool_name": "Edit", "tool_input": {"file_path": str(path)}}
    code, out = _run(monkeypatch, "edited", event)
    assert code == 0
    answer = json.loads(out)
    context = answer["hookSpecificOutput"]["additionalContext"]
    assert answer["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
    assert answer["decision"] == "block"
    assert answer["reason"] == context
    assert f"{rule.id} blocking {rule.title}" in context
    assert f"  fix: {rule.fix}" in context
    assert f"  example: {rule.example}" in context
    assert "  message: " in context
    assert hook.EDITOR_NOTE in context
    path_relative_to_the_drafts = str(workspace) not in context
    assert path_relative_to_the_drafts
    never_written_down = str(path.name) not in _everything(tmp_path / "people")
    assert never_written_down


def test_a_clean_edit_says_nothing_and_never_blocks(
    person: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, workspace = person
    rule = _blocking_rule()
    path = _notebook(workspace, rule.good)
    event = {"session_id": SESSION, "tool_name": "Write", "tool_input": {"file_path": str(path)}}
    code, out = _run(monkeypatch, "edited", event)
    assert code == 0
    warnings_only = bool(out)
    if warnings_only:
        answer = json.loads(out)
        assert "decision" not in answer
        assert rule.id not in answer["hookSpecificOutput"]["additionalContext"]


@pytest.mark.parametrize(
    "file_path",
    ["{home}/.bashrc", "{ws}/detection-2026-11-08/notes.txt", "/etc/claude-code/x.py"],
)
def test_only_content_inside_the_draft_is_linted(
    person: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, file_path: str
) -> None:
    home, workspace = person
    (home / ".bashrc").write_text("import os\nprint(os.environ)\n")
    (workspace / "detection-2026-11-08" / "notes.txt").write_text("print(1)\n")
    given = file_path.format(ws=workspace, home=home)
    event = {"session_id": SESSION, "tool_name": "Edit", "tool_input": {"file_path": given}}
    assert _run(monkeypatch, "edited", event) == (0, "")
