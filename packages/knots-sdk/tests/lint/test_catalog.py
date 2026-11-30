"""AN-070: ``docs/lint-rules.md`` is generated from the rules and current. AN-073: YAML
samples are shown as YAML, and a rule guaranteed by design names a test that exists. AN-077:
every KNOTS and repository rule names the review it came from."""

import re
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest
from knots.lint import KNOTS_RULES, DesignedRule, Rule, RuleSet
from knots.lint._model import YAML_KINDS
from knots.lint.catalog import CATALOG_PATH, REVIEW_ID, SourceError, render, source_refusal
from knots.lint.cli import catalog_entries, run

ROOT = Path(__file__).resolve().parents[4]
CATALOG = ROOT / CATALOG_PATH


def test_the_catalog_is_current() -> None:
    current = render(entries=catalog_entries())
    assert CATALOG.read_text(encoding="utf-8") == current, "run `uv run vs-lint catalog`"


def test_the_catalog_has_every_rule_with_its_parts() -> None:
    text = render()
    for rule in KNOTS_RULES.rules:
        section = text.split(f"## {rule.id} {rule.title}\n", 1)[1].split("\n## ", 1)[0]
        assert rule.why in section
        assert rule.fix in section
        assert rule.example in section
        fence = "```yaml" if rule.bad.kind in YAML_KINDS else "```python"
        assert section.count(fence) >= 2 or rule.bad.raw is not None
        assert "Bad:" in section
        assert "Good:" in section


def test_catalog_check_fails_on_a_stale_file(tmp_path: Path) -> None:
    stale = tmp_path / "lint-rules.md"
    stale.write_text("# Lint rules\n", encoding="utf-8")
    assert run(["catalog", "--check", "--output", str(stale)]) == 1
    assert run(["catalog", "--output", str(stale)]) == 0
    assert run(["catalog", "--check", "--output", str(stale)]) == 0
    assert stale.read_text(encoding="utf-8") == render(entries=catalog_entries())


def section_of(text: str, rule: DesignedRule) -> str:
    return text.split(f"## {rule.id} {rule.title}\n", 1)[1].split("\n## ", 1)[0]


@pytest.mark.parametrize("rule", KNOTS_RULES.designed, ids=lambda r: r.id)
def test_a_rule_guaranteed_by_design_names_a_test_that_exists(rule: DesignedRule) -> None:
    path = ROOT / rule.proven_by
    assert path.is_file()
    assert path.suffix == ".py"
    assert path.name.startswith("test_")
    assert (ROOT / rule.example).is_file()
    section = section_of(render(), rule)
    assert "- Severity: guaranteed by design" in section
    assert f"- Proven by: [`{rule.proven_by}`]" in section
    assert rule.why in section
    assert rule.fix in section
    assert "Bad:" not in section


BACKLOG_ISSUE: Final = re.compile(r"^#{2,5} ([A-Z]{2,4})-[0-9]{3}[a-z]? ", re.MULTILINE)


BACKLOGS: Final = ("*_BACKLOG.md", "docs/history/*/*_BACKLOG.md")
"""The waves at the root and the finished ones in the history (OS-005)."""


def backlog_prefixes() -> set[str]:
    return {
        prefix
        for pattern in BACKLOGS
        for backlog in ROOT.glob(pattern)
        for prefix in BACKLOG_ISSUE.findall(backlog.read_text(encoding="utf-8"))
    }


def test_the_history_holds_backlogs() -> None:
    assert list(ROOT.glob(BACKLOGS[1]))


def test_the_review_id_takes_the_prefixes_of_the_backlogs() -> None:
    prefixes = REVIEW_ID.pattern.split("(?:", 1)[1].split(")", 1)[0].split("|")
    assert set(prefixes) == backlog_prefixes()


@pytest.mark.parametrize(
    "rule", [*KNOTS_RULES.rules, *KNOTS_RULES.designed], ids=lambda rule: rule.id
)
def test_every_knots_rule_names_the_review_it_came_from(rule: Rule | DesignedRule) -> None:
    assert rule.source is not None
    assert REVIEW_ID.fullmatch(rule.source)
    assert source_refusal(rule.id, rule.source) is None
    section = render().split(f"## {rule.id} {rule.title}\n", 1)[1].split("\n## ", 1)[0]
    assert f"- Source: {rule.source}\n" in section


def test_every_repository_entry_names_the_review_it_came_from() -> None:
    for entry in catalog_entries():
        assert REVIEW_ID.fullmatch(entry.source), entry.id
        assert f"## {entry.id} {entry.title}\n" in render(entries=catalog_entries())


@pytest.mark.parametrize(
    ("rule_id", "source"),
    [
        ("KL-2", None),
        ("KL-2", "ADR 0011"),
        ("KL-2", "AN-77"),
        ("VL-1", "XX-075"),
        ("VL-1", " AN-075"),
        ("BL-1", ""),
        ("BL-1", "the SOC review\nof 2026-11"),
    ],
)
def test_a_source_that_names_no_review_is_refused(rule_id: str, source: str | None) -> None:
    assert source_refusal(rule_id, source) is not None


@pytest.mark.parametrize(
    ("rule_id", "source"),
    [
        ("KL-2", "AN-070"),
        ("VL-1", "AN-075"),
        ("VL-12", "AN-078p"),
        ("VL-11", "OS-003"),
        ("BL-1", None),
        ("BL-1", "the SOC's code review of 2026-11-12"),
    ],
)
def test_a_review_id_or_a_bank_rule_without_one_passes(rule_id: str, source: str | None) -> None:
    assert source_refusal(rule_id, source) is None


def test_a_knots_rule_without_its_review_fails_the_catalog() -> None:
    rule = replace(KNOTS_RULES.rules[0], source=None)
    unsourced = RuleSet((rule, *KNOTS_RULES.rules[1:]), (), designed=KNOTS_RULES.designed)
    with pytest.raises(SourceError, match=rule.id):
        render(unsourced)


def test_a_repository_entry_without_its_review_fails_the_catalog() -> None:
    entry = replace(catalog_entries()[0], source="the review")
    with pytest.raises(SourceError, match=entry.id):
        render(entries=(entry,))


def test_the_introduction_says_how_a_repeated_mistake_becomes_a_rule() -> None:
    header = render().split("| Rule |", 1)[0]
    assert "refuses the same pattern a second time, the fix is a rule" in header
    assert "`Source` names the review it came from" in header
    assert "follow the fix it names, never suppress it" in header
