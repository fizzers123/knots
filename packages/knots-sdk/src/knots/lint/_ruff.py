"""KL-20 (warning): ruff's security and bug subsets (S, B, ASYNC, SIM) on the code.

Ruff is a binary, so the engine never runs it: the engine is pure and runs in the sandbox,
where there is no process to start. This module gives the host the pinned command line
(:func:`ruff_command`), the code of a content item as one Python file with a map back to
cells and lines (:func:`ruff_source`), and turns ruff's JSON report into findings
(:func:`ruff_findings`). ``vs-lint check --ruff`` runs it with the ruff of ``uv.lock``
(a dev dependency, offline, no configuration file of the content read: ``--isolated``).

The codes that are security relevant are rules of the engine itself, blocking and run
everywhere, the sandbox included; ruff is told to ignore them (:data:`NATIVE`). A ruff
message is never passed on: some quote the code (SIM108 writes the line it suggests, S105
the name). The finding names ruff's code and the family it belongs to."""

import json
import re
from dataclasses import dataclass
from typing import Final

from knots._json import Json
from knots.lint import _paved as p
from knots.lint._model import Content, Finding, Hit, LintError, Location, Rule, Severity, finding_of

RUFF: Final = "KL-20"
RUFF_VERSION: Final = "0.17.0"
"""The ruff of ``uv.lock``; a test keeps them equal, and ``vs-lint check --ruff`` refuses
another version."""
SELECT: Final = ("S", "B", "ASYNC", "SIM")
NATIVE: Final = {
    "S102": "KL-17",
    "S307": "KL-17",
    "S105": "KL-12",
    "S106": "KL-12",
    "S107": "KL-12",
    "S110": "KL-16",
    "S112": "KL-16",
    "B012": "KL-16",
}
"""The ruff codes raised to blocking, each with the engine rule that checks it."""
MISLEADING: Final = frozenset({"SIM105"})
"""Ruff codes whose fix contradicts a KNOTS rule: SIM105 proposes
``contextlib.suppress``, a swallowed error by another name (KL-16), in a module KL-2
refuses. A swallowed error is KL-16's finding."""
IGNORED: Final = frozenset(NATIVE) | MISLEADING
STDIN_NAME: Final = "content.py"
FAMILIES: Final = (
    ("ASYNC", "an async pitfall"),
    ("SIM", "code that has a simpler form"),
    ("S", "a security finding"),
    ("B", "a likely bug"),
)
CODE: Final = re.compile(r"^[A-Z]{1,5}[0-9]{1,4}$")


def ruff_command(binary: str) -> list[str]:
    """The command line: the report on stdout as JSON, the source on stdin, exit 0 with
    findings too (anything else is a failure of the tool, never a finding)."""
    return [
        binary,
        "check",
        "--isolated",
        "--no-cache",
        "--exit-zero",
        "--target-version",
        "py313",
        "--select",
        ",".join(SELECT),
        "--ignore",
        ",".join(sorted(IGNORED)),
        "--output-format",
        "json",
        "--stdin-filename",
        STDIN_NAME,
        "-",
    ]


@dataclass(frozen=True)
class RuffSource:
    text: str
    places: tuple[Location, ...]
    """The cell and line of each line of :attr:`text`, in order."""

    def place(self, row: int) -> Location:
        if 1 <= row <= len(self.places):
            return self.places[row - 1]
        return Location()


def ruff_source(content: Content) -> RuffSource | None:
    """The units as one file, or ``None`` when there is nothing ruff can read (content that
    is unreadable or not plain Python has its own blocking finding)."""
    if content.unreadable is not None or not content.units:
        return None
    if any(unit.tree is None for unit in content.units):
        return None
    parts: list[str] = []
    places: list[Location] = []
    for unit in content.units:
        lines = unit.source.splitlines()
        parts.extend(lines)
        places.extend(Location(unit.cell, number) for number in range(1, len(lines) + 1))
    return RuffSource("\n".join(parts) + "\n", tuple(places))


def family(code: str) -> str:
    for prefix, label in FAMILIES:
        if code.startswith(prefix) and code[len(prefix) :].isdigit():
            return label
    return "a finding outside the selected families"


def ruff_findings(content: Content, source: RuffSource, report: bytes) -> list[Finding]:
    """Ruff's JSON report as KL-20 warnings. A report that is not ruff's shape is a
    :class:`LintError` (a broken tool, not a finding)."""
    try:
        parsed: Json = json.loads(report)
    except ValueError as error:
        msg = "the ruff report is not JSON"
        raise LintError(msg) from error
    if not isinstance(parsed, list):
        msg = "the ruff report is not a list"
        raise LintError(msg)
    found: list[Finding] = []
    for item in parsed:
        code, row = _diagnostic(item)
        if code is None or code in IGNORED:
            continue
        message = f"ruff {code} reports {family(code)} at this line"
        found.append(finding_of(RULE, Hit(RUFF, source.place(row), message), content.kind))
    return found


def _diagnostic(item: Json) -> tuple[str | None, int]:
    if not isinstance(item, dict):
        msg = "a ruff diagnostic is not an object"
        raise LintError(msg)
    code = item.get("code")
    location = item.get("location")
    row = location.get("row") if isinstance(location, dict) else None
    if not isinstance(row, int) or isinstance(row, bool):
        msg = "a ruff diagnostic has no row"
        raise LintError(msg)
    if code is None:
        return None, row
    if not isinstance(code, str) or not CODE.fullmatch(code):
        msg = "a ruff diagnostic has no rule code"
        raise LintError(msg)
    return code, row


RULE: Final = Rule(
    id=RUFF,
    source="AN-072",
    severity=Severity.WARNING,
    title="A finding of ruff's security and bug rules",
    applies_to=p.EVERYTHING,
    fix=(
        "Read the rule the message names with uv run ruff rule <code> (offline) and "
        "rewrite the line the way it describes; never silence it with a noqa comment."
    ),
    example=p.SILVER_EXAMPLE,
    script_example=p.SCRIPT_EXAMPLE,
    why=(
        "Ruff's S, B, ASYNC and SIM rules find the mistakes agents repeat (a mutable "
        "default, a loop variable caught in a closure, a needless branch); the "
        "repository's own code passes them, and content should too. KL-33 counts a "
        "# noqa: <CODE> <reason> line as a suppression rather than a comment; whether it "
        "silences anything is this rule's business, and the fix here stays: rewrite the "
        "line, never add a noqa."
    ),
    origin=(
        "AN-072; ruff 0.17.0 with --select S,B,ASYNC,SIM, run on the host by vs-lint check "
        "--ruff; S102, S105, S106, S107, S110, S112, S307 and B012 are blocking rules of "
        "their own (KL-12, KL-16, KL-17)"
    ),
    bad=p.silver(
        "import knots\n\n\n"
        "def tagged(alert: knots.JsonObject, tags: list[str] = []) -> knots.JsonObject:\n"
        '    tags.append("defender")\n'
        '    return {**alert, "tags": tags}\n\n\n'
        'for alert in knots.read("bronze.defender-xdr"):\n'
        '    knots.emit("silver.signals", tagged(alert))\n'
    ),
    good=p.silver(p.SILVER_CODE),
)
