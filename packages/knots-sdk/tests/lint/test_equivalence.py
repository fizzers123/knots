"""AN-070: ``Notebook.lint()`` and ``Notebook.problems()`` say exactly what they said before
the engine, over every notebook of the repository, as shipped and with each failing check
added to it. Nothing that passed fails and nothing that failed passes: the lists are
equal word for word, in the same order."""

import copy
import json
import os
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from knots.notebook import Notebook

from .frozen_v0.legacy import legacy_lint, legacy_problems

ROOT = Path(__file__).resolve().parents[4]
SKIPPED = {".git", ".venv", ".worktrees", "node_modules", "var", "__pycache__"}
MIN_NOTEBOOKS = 115

type Document = dict[str, object]
type Mutation = Callable[[Document], None]


def notebooks() -> list[Path]:
    found: list[Path] = []
    for folder, dirs, files in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIPPED)
        found.extend(Path(folder) / f for f in sorted(files) if f.endswith(".ipynb"))
    return found


NOTEBOOKS = notebooks()


def cell(source: str) -> dict[str, object]:
    return {"cell_type": "code", "source": source, "metadata": {}, "outputs": []}


def add_cells(*sources: str, first: bool = False) -> Mutation:
    def mutate(document: Document) -> None:
        cells = document["cells"]
        assert isinstance(cells, list)
        new = [cell(s) for s in sources]
        cells[: 0 if first else len(cells)] = new

    return mutate


def set_knots(key: str, value: object) -> Mutation:
    def mutate(document: Document) -> None:
        metadata = document.setdefault("metadata", {})
        assert isinstance(metadata, dict)
        knots = metadata.setdefault("knots", {})
        assert isinstance(knots, dict)
        knots[key] = value

    return mutate


def drop_knots(document: Document) -> None:
    metadata = document.get("metadata")
    if isinstance(metadata, dict):
        metadata.pop("knots", None)


CALLS = (
    "from knots import *\n"
    "from knots import fetch as f, read, emit\n"
    "import knots as k\n"
    "alias = knots\n"
    "later = knots.fetch\n"
    "g = f\n"
    "knots.fetch(name)\n"
    "knots.fetch(*names)\n"
    "knots.fetch('undeclared_request')\n"
    "k.fetch('Not A Name')\n"
    "f('another_one')\n"
    "knots.read('bronze.undeclared-source')\n"
    "read('not a dataset')\n"
    "knots.emit('silver.undeclared')\n"
    "emit('gold.x.y')\n"
    "ctx.request(name)\n"
    "ctx.request('undeclared_action')\n"
)
MUTATIONS: dict[str, Mutation] = {
    "imports": add_cells(
        "import socket\nimport os.path, json\nfrom knots.testing import run\n"
        "from knots.sandbox.x import y\nfrom . import z\nimport knots.datasets\n"
        "def f():\n    import subprocess\n"
    ),
    "magic": add_cells("%matplotlib inline\n", "!ls -la\n"),
    "syntax_first": add_cells("def broken(:\n", first=True),
    "calls": add_cells(CALLS),
    "retired_stage": set_knots("stage", "ingest"),
    "other_kind": set_knots("kind", "gold"),
    "act_kind": set_knots("kind", "act"),
    "bad_capability": set_knots("capability", "marketing"),
    "bad_inputs": set_knots("inputs", "bronze.x"),
    "bad_requests": set_knots("requests", {"Not A Name": {}}),
    "no_knots": drop_knots,
}


def variants(path: Path) -> Iterator[tuple[str, bytes]]:
    data = path.read_bytes()
    yield "as shipped", data
    document = json.loads(data)
    for name, mutate in MUTATIONS.items():
        changed = copy.deepcopy(document)
        mutate(changed)
        yield name, json.dumps(changed).encode()
    both = copy.deepcopy(document)
    MUTATIONS["calls"](both)
    MUTATIONS["imports"](both)
    MUTATIONS["magic"](both)
    yield "calls, imports and magic", json.dumps(both).encode()


def test_every_notebook_of_the_repository_is_found() -> None:
    assert len(NOTEBOOKS) >= MIN_NOTEBOOKS
    assert any("capabilities" in p.parts for p in NOTEBOOKS)
    assert any("flows" in p.parts for p in NOTEBOOKS)


@pytest.mark.parametrize("path", NOTEBOOKS, ids=lambda p: str(p.relative_to(ROOT)))
def test_lint_and_problems_say_what_they_said(path: Path) -> None:
    for variant, data in variants(path):
        notebook = Notebook.parse(data)
        for stem in (path.stem, None, "bronze-other-source", "gold"):
            where = f"{variant}, stem {stem}"
            assert notebook.lint(stem) == legacy_lint(notebook, stem), where
            assert notebook.problems(stem) == legacy_problems(notebook, stem), where


def test_the_variants_reach_every_old_problem() -> None:
    """The mutations exercise every check, so the equality above covers failing paths."""
    seen: set[str] = set()
    for path in NOTEBOOKS[:20]:
        for _, data in variants(path):
            notebook = Notebook.parse(data)
            for problem in legacy_lint(notebook, path.stem) + legacy_lint(notebook, "gold"):
                seen.add(problem.split(": ", 2)[-1] if problem.startswith("cell ") else problem)
    joined = "\n".join(sorted(seen))
    for expected in (
        "not plain Python",
        "import outside the allowed modules",
        "is retired for new flows (stage_retired)",
        "(kind_mismatch)",
        "(request_name_not_literal)",
        "(request_undeclared)",
        "(input_undeclared)",
        "(output_undeclared)",
        "metadata.knots.capability is not a capability",
    ):
        assert expected in joined, expected
