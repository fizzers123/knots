"""The managed Claude Code hooks of the editor (NB-075, ADR 0022 E5), run by Claude Code as
``/opt/knots/venv/bin/python -I -m knots_claude.hook <event>`` with the hook's JSON on
standard input (``managed-settings.json``; ``allowManagedHooksOnly`` makes them the only
hooks).

**Counts only.** ``session-start``, ``prompt`` and ``edited`` count; ``session-end``
leaves the session's report for KNOTS. Nothing a person typed, no file name, no path, no
tool input and no token is written anywhere: this module never reads the prompt, and the
reports' schema (``vibesoar_api.notebook_drafts.assistant``) has no field for anything else.

**The lint after each edit** (``edited``, ``PostToolUse``, AN-071): the file Claude just
edited, when it is a notebook, an action script or a YAML file inside the person's drafts
folder, is linted with the content lint of KNOTS (``knots.lint``, the engine the sync and
the promotion gate run). Each finding goes back to Claude only, on standard output, in its
three parts: what is wrong, what to write instead, and the path of a good example. A
blocking finding is returned as a ``block`` decision, so the agent fixes it before it goes
on. Ruff's warnings (KL-20) are added only where the pinned ruff exists beside this Python;
a missing ruff never blocks. The bank's own rules (AN-074) are KNOTS's to load and are not
here: the sync and the gate apply them. The path is read from the tool input for this and
nothing else; it is never written anywhere.

- the running count: ``~/.knots/assistant/<session>.json`` (the person's own home);
- the reports: ``<workspace>/.assistant/<session>.start.json`` and ``.end.json`` in the
  person's own drafts folder, which the API reads on the person's next editor request.

**The guard** (``pre-tool``, ``PreToolUse``) is the shell and file rule of ADR 0022 E5:

- ``Bash`` (and ``Monitor``): only ``make nb-test`` or ``make nb-test <capability>``;
- ``Edit``, ``Write``, ``MultiEdit``, ``NotebookEdit``: only files inside the person's
  drafts folder, never in ``.assistant`` or a ``.git`` folder;
- anything it cannot read is denied (fail closed).

The person's editor is also confined by Landlock (``confine.py``), so even a command the
guard let through cannot write outside the person's folders.
"""

import json
import os
import re
import sys
import tempfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Final

from knots.lint import Severity
from knots.lint.cli import UsageError, findings_of, pinned_ruff, report

SPOOL: Final = ".assistant"
NB_TEST: Final = re.compile(r"^make nb-test(?: [a-z][a-z_]{0,31})?$")
SHELL_TOOLS: Final = frozenset({"Bash", "PowerShell", "Monitor"})
EDIT_TOOLS: Final = frozenset({"Edit", "Write", "MultiEdit", "NotebookEdit"})
PATH_KEYS: Final = ("file_path", "notebook_path", "path")
LINTED: Final = frozenset({".ipynb", ".py", ".yaml", ".yml"})
EDITOR_NOTE: Final = (
    "KNOTS rules only: the bank's own lint rules (the lint configuration, AN-074) run at "
    "sync and in the promotion gate, which may find more"
)
SOURCES: Final = frozenset({"startup", "resume", "clear", "compact"})
REASONS: Final = frozenset({"clear", "resume", "logout", "prompt_input_exit", "other"})
_SESSION: Final = re.compile(r"^[A-Za-z0-9-]{8,64}$")
MAX_INPUT: Final = 4 * 1024 * 1024

JsonMap = Mapping[str, object]


def _workspace() -> Path:
    return Path(os.environ.get("KNOTS_EDITOR_WORKSPACE", "/home/knots/drafts"))


def _home() -> Path:
    return Path(os.environ.get("HOME", "/home/knots"))


def session_id(event: JsonMap) -> str:
    """The session id as Claude Code gives it, or a digest of it when it is not plain."""
    raw = event.get("session_id")
    value = raw if isinstance(raw, str) else ""
    return value if _SESSION.match(value) else sha256(value.encode()).hexdigest()[:32]


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _write_json(folder: Path, name: str, body: Mapping[str, object]) -> None:
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=folder, prefix=".tmp-", suffix=".part")
    try:
        with os.fdopen(fd, "w") as out:
            json.dump(body, out)
        os.replace(temporary, folder / name)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _counter(session: str) -> Path:
    return _home() / ".knots" / "assistant" / f"{session}.json"


def _load(session: str) -> dict[str, int]:
    try:
        found = json.loads(_counter(session).read_text())
    except (OSError, ValueError):
        return {"prompts": 0, "acceptedEdits": 0}
    counts = found if isinstance(found, dict) else {}
    return {
        k: v if isinstance(v := counts.get(k), int) and v >= 0 else 0
        for k in ("prompts", "acceptedEdits")
    }


def _count(session: str, key: str) -> None:
    counts = _load(session)
    counts[key] = min(counts[key] + 1, 100_000)
    _write_json(_counter(session).parent, _counter(session).name, counts)


def session_start(event: JsonMap) -> None:
    session = session_id(event)
    source = event.get("source")
    _write_json(_counter(session).parent, _counter(session).name, _load(session))
    _write_json(
        _workspace() / SPOOL,
        f"{session}.start.json",
        {
            "schema": 1,
            "kind": "start",
            "sessionId": session,
            "at": _now(),
            "source": source if source in SOURCES else "other",
        },
    )


def session_end(event: JsonMap) -> None:
    session = session_id(event)
    reason = event.get("reason")
    counts = _load(session)
    _write_json(
        _workspace() / SPOOL,
        f"{session}.end.json",
        {
            "schema": 1,
            "kind": "end",
            "sessionId": session,
            "at": _now(),
            "reason": reason if reason in REASONS else "other",
            "prompts": counts["prompts"],
            "acceptedEdits": counts["acceptedEdits"],
        },
    )
    _counter(session).unlink(missing_ok=True)


def _inside(path: str, root: Path) -> bool:
    if not path or "\x00" in path:
        return False
    target = Path(os.path.realpath(path if os.path.isabs(path) else root / path))
    base = Path(os.path.realpath(root))
    if target != base and base not in target.parents:
        return False
    parts = target.relative_to(base).parts
    return bool(parts) and parts[0] != SPOOL and ".git" not in parts


def decide(event: JsonMap) -> tuple[str, str]:
    """``("allow" | "deny", reason)`` for a ``PreToolUse`` event."""
    tool = event.get("tool_name")
    given = event.get("tool_input")
    arguments: JsonMap = given if isinstance(given, dict) else {}
    if tool in SHELL_TOOLS:
        command = arguments.get("command")
        if isinstance(command, str) and NB_TEST.match(command.strip()):
            return "allow", "KNOTS: tests run through make nb-test"
        return "deny", "KNOTS: the only shell command here is `make nb-test [capability]`"
    if tool in EDIT_TOOLS:
        paths = [arguments[k] for k in PATH_KEYS if k in arguments]
        if paths and all(isinstance(p, str) and _inside(p, _workspace()) for p in paths):
            return "allow", "KNOTS: inside your draft"
        return "deny", "KNOTS: Claude edits files inside your draft folder only"
    return "deny", "KNOTS: this tool is not available in the editor"


def pre_tool(event: JsonMap) -> None:
    decision, reason = decide(event)
    out = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }
    sys.stdout.write(json.dumps(out))


def edited_path(event: JsonMap) -> Path | None:
    """The file of an ``Edit``, ``Write``, ``MultiEdit`` or ``NotebookEdit`` inside the
    person's drafts folder that the content lint reads, or ``None``."""
    if event.get("tool_name") not in EDIT_TOOLS:
        return None
    given = event.get("tool_input")
    arguments: JsonMap = given if isinstance(given, dict) else {}
    paths = [arguments[k] for k in PATH_KEYS if k in arguments]
    if len(paths) != 1 or not isinstance(paths[0], str) or not _inside(paths[0], _workspace()):
        return None
    raw = paths[0]
    path = Path(os.path.realpath(raw if os.path.isabs(raw) else _workspace() / raw))
    return path if path.suffix in LINTED and path.is_file() else None


def _ruff() -> Path | None:
    try:
        return pinned_ruff()
    except (UsageError, OSError):
        return None


def lint_report(path: Path) -> tuple[list[str], bool]:
    """The findings of ``path`` as lines for Claude (rule, severity, title, then what is
    wrong, what to write instead and a good example), and whether one is blocking. A file
    the lint cannot read gives no lines (the gate reads it again)."""
    try:
        found = findings_of(path, _ruff())
    except (UsageError, OSError, ValueError):
        return [], False
    shown = path.relative_to(Path(os.path.realpath(_workspace())))
    return report(str(shown), found), any(f.severity is Severity.BLOCKING for f in found)


def lint_output(lines: Sequence[str], blocking: bool) -> dict[str, object]:
    text = "\n".join(
        [
            "KNOTS lint: " + ("blocking findings, fix them first" if blocking else "warnings"),
            *lines,
            EDITOR_NOTE,
        ]
    )
    out: dict[str, object] = {
        "hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": text}
    }
    if blocking:
        out["decision"] = "block"
        out["reason"] = text
    return out


def edited(event: JsonMap) -> None:
    _count(session_id(event), "acceptedEdits")
    path = edited_path(event)
    if path is None:
        return
    lines, blocking = lint_report(path)
    if lines:
        sys.stdout.write(json.dumps(lint_output(lines, blocking)))


HANDLERS: Final = {
    "session-start": session_start,
    "session-end": session_end,
    "prompt": lambda event: _count(session_id(event), "prompts"),
    "edited": edited,
    "pre-tool": pre_tool,
}


def _failure_code(command: str) -> int:
    """Fail closed for the guard (exit 2 blocks the call); a count is simply skipped."""
    return 2 if command == "pre-tool" else 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    handler = HANDLERS.get(args[0]) if len(args) == 1 else None
    if handler is None:
        sys.stderr.write(
            "usage: knots_claude.hook session-start|session-end|prompt|edited|pre-tool\n"
        )
        return 2
    try:
        event = json.loads(sys.stdin.read(MAX_INPUT))
    except ValueError:
        event = None
    if not isinstance(event, dict):
        return _failure_code(args[0])
    try:
        handler(event)
    except OSError:
        return _failure_code(args[0])
    return 0


if __name__ == "__main__":  # pragma: no cover - the script entry point, tests call main()
    raise SystemExit(main())
