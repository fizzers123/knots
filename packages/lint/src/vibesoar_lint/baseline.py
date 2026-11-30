import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from vibesoar_lint.tools import git, git_or_none

BASELINE_FILE: Final = "packages/lint/baseline/comments.json"
RULE_KEY: Final = "rule"
UNIT_KEY: Final = "unit"
FILES_KEY: Final = "files"
RULE_ID: Final = "VL-1"
UNIT: Final = "comment lines per file"

type Counts = Mapping[str, int]


class BaselineError(ValueError):
    pass


def parse_baseline(text: str) -> dict[str, int]:
    document = json.loads(text)
    if not isinstance(document, dict) or document.get(RULE_KEY) != RULE_ID:
        raise BaselineError(f"{BASELINE_FILE} is the {RULE_ID} baseline")
    files = document.get(FILES_KEY)
    if not isinstance(files, dict):
        raise BaselineError(f"{BASELINE_FILE}: {FILES_KEY} maps a path to its count")
    counts: dict[str, int] = {}
    for path, count in files.items():
        if not isinstance(path, str) or not isinstance(count, int) or count < 1:
            raise BaselineError(f"{BASELINE_FILE}: every count is a whole number above zero")
        counts[path] = count
    return counts


def render_baseline(counts: Counts) -> str:
    files = {path: counts[path] for path in sorted(counts) if counts[path] > 0}
    document = {RULE_KEY: RULE_ID, UNIT_KEY: UNIT, FILES_KEY: files}
    return json.dumps(document, indent=2) + "\n"


def load_baseline(root: Path) -> dict[str, int]:
    path = root / BASELINE_FILE
    return parse_baseline(path.read_text(encoding="utf-8")) if path.is_file() else {}


def write_baseline(root: Path, counts: Counts) -> None:
    path = root / BASELINE_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_baseline(counts), encoding="utf-8")


def shrunk(baseline: Counts, counts: Counts) -> dict[str, int]:
    lowered = {path: min(allowed, counts.get(path, 0)) for path, allowed in baseline.items()}
    return {path: count for path, count in lowered.items() if count > 0}


@dataclass(frozen=True)
class Excess:
    path: str
    count: int
    allowed: int


def excesses(baseline: Counts, counts: Counts) -> list[Excess]:
    return [
        Excess(path, count, baseline.get(path, 0))
        for path, count in sorted(counts.items())
        if count > baseline.get(path, 0)
    ]


def raised(parent: Counts, child: Counts) -> list[str]:
    return sorted(path for path, count in child.items() if count > parent.get(path, 0))


@dataclass(frozen=True)
class Raise:
    revision: str
    paths: tuple[str, ...]


def version_at(root: Path, revision: str) -> dict[str, int] | None:
    shown = git_or_none(root, "show", f"{revision}:{BASELINE_FILE}")
    return None if shown is None else parse_baseline(shown.decode())


def has_commit(root: Path, revision: str) -> bool:
    return git_or_none(root, "cat-file", "-e", f"{revision}^{{commit}}") is not None


def history_raises(root: Path) -> list[Raise]:
    if not has_commit(root, "HEAD"):
        return []
    log = git(root, "log", "--first-parent", "--format=%H %P", "--", BASELINE_FILE).decode()
    found: list[Raise] = []
    for line in log.splitlines():
        commit, *parents = line.split()
        if not parents or not has_commit(root, parents[0]):
            continue
        child = version_at(root, commit) or {}
        parent = version_at(root, parents[0])
        if parent is None and not ever_existed_before(root, parents[0]):
            continue
        paths = raised(parent or {}, child)
        if paths:
            found.append(Raise(commit, tuple(paths)))
    return found


def ever_existed_before(root: Path, revision: str) -> bool:
    log = git_or_none(root, "log", "--first-parent", "--format=%H", revision, "--", BASELINE_FILE)
    return bool(log and log.strip())


def working_tree_raise(root: Path) -> Raise | None:
    if not has_commit(root, "HEAD"):
        return None
    head = version_at(root, "HEAD")
    if head is None and not ever_existed_before(root, "HEAD"):
        return None
    paths = raised(head or {}, load_baseline(root))
    return Raise("working tree", tuple(paths)) if paths else None


def ratchet_raises(root: Path) -> list[Raise]:
    found = history_raises(root)
    in_tree = working_tree_raise(root)
    return [*found, in_tree] if in_tree is not None else found
