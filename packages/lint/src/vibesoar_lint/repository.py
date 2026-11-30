import ast
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from functools import cache, partial
from multiprocessing import get_context
from pathlib import Path
from typing import Final

from vibesoar_lint import boundaries, camel, outbox, sast, urls
from vibesoar_lint.comments import parse
from vibesoar_lint.findings import Finding
from vibesoar_lint.scope import repository_files

PYTHON_SUFFIX: Final = ".py"
SCAN_WORKERS: Final = 4
SCAN_CHUNK: Final = 64
WORKER_START: Final = "forkserver"
PYTHON_RULES: Final = (urls.RULE, boundaries.RULE, camel.RULE, outbox.RULE, sast.RULE)

type FileRule = Callable[[str, ast.Module], list[Finding]]

FILE_RULES: Final[tuple[tuple[Callable[[str], bool], FileRule], ...]] = (
    (urls.applies, urls.url_findings),
    (
        lambda path: any(b.applies(path) for b in boundaries.BOUNDARIES),
        boundaries.boundary_findings,
    ),
    (sast.applies, sast.sast_findings),
)


def file_findings(root: Path, path: str) -> list[Finding]:
    rules = [rule for applies, rule in FILE_RULES if applies(path)]
    if not rules:
        return []
    tree = parse(path, (root / path).read_bytes())
    return [finding for rule in rules for finding in rule(path, tree)]


@dataclass(frozen=True)
class Loader:
    root: Path

    def __call__(self, path: str) -> ast.Module:
        return parse(path, (self.root / path).read_bytes())


def python_paths(root: Path) -> list[str]:
    return [path for path in repository_files(root) if path.endswith(PYTHON_SUFFIX)]


def per_file(root: Path, paths: list[str]) -> list[Finding]:
    reading = partial(file_findings, root)
    with ProcessPoolExecutor(SCAN_WORKERS, mp_context=get_context(WORKER_START)) as pool:
        return [
            found for chunk in pool.map(reading, paths, chunksize=SCAN_CHUNK) for found in chunk
        ]


def whole_program(root: Path, paths: list[str]) -> list[Finding]:
    load = cache(Loader(root))
    contracts = {path: load(path) for path in paths if path.startswith(camel.CONTRACTS)}
    return [
        *boundaries.missing_sentinels(set(paths)),
        *camel.camel_findings(contracts),
        *outbox.outbox_findings(paths, load),
    ]


def rule_findings(root: Path) -> list[Finding]:
    paths = python_paths(root)
    return sorted([*per_file(root, paths), *whole_program(root, paths)])
