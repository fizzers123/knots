import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from vibesoar_lint.tools import git

SCOPE_FILE: Final = "packages/lint/scope.json"
PYTHON_SUFFIX: Final = ".py"
ANY_SEGMENT: Final = "*"


class ScopeError(ValueError):
    pass


def matches(pattern: str, path: str) -> bool:
    if not pattern.endswith("/"):
        return path == pattern
    wanted = pattern.removesuffix("/").split("/")
    parts = path.split("/")
    if len(parts) <= len(wanted):
        return False
    return all(want in (ANY_SEGMENT, part) for want, part in zip(wanted, parts, strict=False))


@dataclass(frozen=True)
class Scope:
    roots: tuple[str, ...]
    excluded: tuple[str, ...]

    def covers(self, path: str) -> bool:
        return any(matches(root, path) for root in self.roots) and not any(
            matches(pattern, path) for pattern in self.excluded
        )


def patterns(document: dict[str, object], key: str) -> tuple[str, ...]:
    value = document.get(key)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ScopeError(f"{SCOPE_FILE}: {key} is a list of path patterns")
    return tuple(str(item) for item in value)


def load_scope(root: Path) -> Scope:
    document = json.loads((root / SCOPE_FILE).read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ScopeError(f"{SCOPE_FILE} is an object with roots and excluded")
    return Scope(patterns(document, "roots"), patterns(document, "excluded"))


def repository_files(root: Path) -> list[str]:
    listed = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").decode()
    return sorted({path for path in listed.split("\0") if path and (root / path).is_file()})


def python_files(root: Path, scope: Scope) -> list[str]:
    return [
        path
        for path in repository_files(root)
        if path.endswith(PYTHON_SUFFIX) and scope.covers(path)
    ]
