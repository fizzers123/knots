from typing import Final

from knots.lint.catalog import REVIEW_ID
from lint_repository import ROOT

from vibesoar_lint.catalog import entries
from vibesoar_lint.catalog_rules import GENERATED_CHECKS, RULE_ENTRIES, VL_9
from vibesoar_lint.repository import PYTHON_RULES

CATALOG: Final = ROOT / "docs/lint-rules.md"


def test_the_provider_gives_vl_2_to_vl_11_in_order() -> None:
    assert [entry.id for entry in entries()] == [f"VL-{number}" for number in range(1, 12)]
    assert entries()[1:] == RULE_ENTRIES


def test_every_rule_has_a_bad_and_a_good_example_and_an_existing_example_path() -> None:
    for entry in RULE_ENTRIES:
        assert entry.bad, entry.id
        assert entry.good, entry.id
        assert (ROOT / entry.example).is_file(), entry.id


def test_the_python_rules_are_catalogued_with_their_own_text() -> None:
    by_id = {entry.id: entry for entry in RULE_ENTRIES}
    for rule in PYTHON_RULES:
        entry = by_id[rule.id]
        assert (entry.title, entry.fix, entry.example) == (rule.title, rule.fix, rule.example)


def test_vl_9_names_the_tests_that_regenerate() -> None:
    for path in GENERATED_CHECKS:
        assert (ROOT / path).is_file()
        assert f"`{path}`" in VL_9.why


def test_the_catalog_holds_every_entry() -> None:
    text = CATALOG.read_text(encoding="utf-8")
    for entry in RULE_ENTRIES:
        section = text.split(f"## {entry.id} {entry.title}\n", 1)[1]
        assert entry.why in section, entry.id
        assert entry.fix in section, entry.id
        assert entry.example in section, entry.id


def test_every_entry_names_the_review_it_came_from() -> None:
    sources = {entry.id: entry.source for entry in entries()}
    assert sources == {
        "VL-1": "AN-075",
        **{f"VL-{number}": "AN-076" for number in range(2, 11)},
        "VL-11": "OS-003",
    }
    assert all(REVIEW_ID.fullmatch(source) for source in sources.values())
    text = CATALOG.read_text(encoding="utf-8")
    for entry in entries():
        section = text.split(f"## {entry.id} {entry.title}\n", 1)[1].split("\n## ", 1)[0]
        assert f"- Source: {entry.source}\n" in section, entry.id
