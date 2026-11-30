import ast
from typing import Final

from lint_repository import ROOT, eslint_probe

from vibesoar_lint.baseline import load_baseline
from vibesoar_lint.catalog import VL_1, entries
from vibesoar_lint.comments import python_refusals
from vibesoar_lint.rule import EXAMPLE, FIX, RULE_ID

CATALOG: Final = ROOT / "docs/lint-rules.md"
SAMPLE_PATH: Final = "apps/web/src/vl1-sample/retry.ts"


def python_lines(text: str) -> list[int]:
    data = text.encode()
    return [f.line for f in python_refusals("apps/api/src/sample.py", data, ast.parse(data))]


def typescript_findings(text: str) -> int:
    [answer] = eslint_probe([{"path": SAMPLE_PATH, "code": text}])
    assert answer["fatal"] == 0
    listed = answer["findings"]
    assert isinstance(listed, list)
    return len(listed)


def test_the_provider_gives_vl_1_first() -> None:
    assert entries()[0] == VL_1
    assert VL_1.id == RULE_ID


def test_the_fix_names_the_two_forms_and_what_to_write_instead() -> None:
    assert "`# WORKAROUND(<issue id or upstream link>): <what and until when>`" in FIX
    assert "`# EXTERNAL(<system>): <what the external dependency requires>`" in FIX
    for paved in ("a name", "a function extracted", "named constant"):
        assert paved in FIX
    assert (ROOT / EXAMPLE).is_file()


def test_the_bad_examples_find_the_rule() -> None:
    python, typescript = VL_1.bad
    assert len(python_lines(python.text)) == 3
    assert typescript_findings(typescript.text) == 2


def test_the_good_examples_are_the_paved_road() -> None:
    python, typescript = VL_1.good
    assert python_lines(python.text) == []
    assert typescript_findings(typescript.text) == 0


def test_the_catalog_holds_the_entry() -> None:
    text = CATALOG.read_text(encoding="utf-8")
    section = text.split(f"## {RULE_ID} {VL_1.title}\n", 1)[1]
    assert VL_1.why in section
    assert FIX in section
    assert EXAMPLE in section


def test_the_lint_package_and_the_eslint_config_start_at_zero() -> None:
    baselined = load_baseline(ROOT)
    assert not [path for path in baselined if path.startswith("packages/lint/")]
    assert "eslint.config.js" not in baselined
