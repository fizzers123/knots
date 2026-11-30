import ast
import importlib.metadata
from collections.abc import Iterator
from importlib.metadata import EntryPoint
from pathlib import Path

import pytest
from knots.lint import KNOTS_RULES, lint_sample
from knots.lint import cli as lint_cli
from knots.lint.catalog import CATALOG_GROUP, CatalogEntry
from knots.lint.cli import CatalogError, catalog_entries, run
from knots.notebook import Notebook

SOURCES = Path(__file__).resolve().parents[2] / "src" / "knots"
LOADER = SOURCES / "lint" / "cli.py"


class EntryPointLoadedError(AssertionError):
    pass


def points(*entries: EntryPoint) -> object:
    def found(*, group: str) -> tuple[EntryPoint, ...]:
        assert group == CATALOG_GROUP
        return entries

    return found


def test_the_repository_provider_gives_the_vl_rules() -> None:
    entries = catalog_entries()
    assert entries
    assert all(isinstance(entry, CatalogEntry) for entry in entries)
    assert {entry.id.split("-")[0] for entry in entries} == {"VL"}


def test_a_missing_provider_fails_the_catalog(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(lint_cli, "entry_points", points())
    with pytest.raises(CatalogError):
        catalog_entries()
    assert run(["catalog", "--output", str(tmp_path / "lint-rules.md")]) == 2
    assert not (tmp_path / "lint-rules.md").exists()
    assert run(["catalog", "--check"]) == 2


def test_a_provider_that_cannot_load_fails_the_catalog(monkeypatch: pytest.MonkeyPatch) -> None:
    broken = EntryPoint("repository", "knots_no_such_module:entries", CATALOG_GROUP)
    monkeypatch.setattr(lint_cli, "entry_points", points(broken))
    with pytest.raises(CatalogError):
        catalog_entries()


def test_a_provider_that_returns_something_else_fails_the_catalog(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wrong = EntryPoint("repository", "knots.lint:KNOTS_RULES", CATALOG_GROUP)
    monkeypatch.setattr(lint_cli, "entry_points", points(wrong))
    with pytest.raises(CatalogError):
        catalog_entries()


def names_used(tree: ast.Module) -> Iterator[str]:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            yield node.module
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.Attribute):
            yield node.attr


def test_only_the_catalog_command_names_entry_points() -> None:
    naming = [
        path.relative_to(SOURCES).as_posix()
        for path in sorted(SOURCES.rglob("*.py"))
        if {"entry_points", "importlib.metadata"} & set(names_used(ast.parse(path.read_bytes())))
    ]
    assert naming == [LOADER.relative_to(SOURCES).as_posix()]


def test_the_engine_never_loads_entry_points(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(**_: object) -> None:
        raise EntryPointLoadedError

    monkeypatch.setattr(importlib.metadata, "entry_points", refuse)
    monkeypatch.setattr(lint_cli, "entry_points", refuse)
    for rule in KNOTS_RULES.rules:
        lint_sample(rule.bad)
        lint_sample(rule.good)
    notebooks = [r.good for r in KNOTS_RULES.rules if r.good.stem is not None]
    assert notebooks
    for sample in notebooks:
        Notebook.parse(sample.data()).lint(sample.stem)
