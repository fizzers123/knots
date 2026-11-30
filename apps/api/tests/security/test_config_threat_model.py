"""CF-040 acceptance: every threat CF-T1 to CF-T15 of the threat model (section 14,
configuration as content) names a test for its mitigations, and every named test exists.

A row is a table line whose first cell is ``CF-T<n>``; its fourth cell (the mitigation)
names the tests as
`` `path::test` `` (a path of ``apps/``, ``packages/`` or ``e2e/``), or a path followed by
`` `::test` `` cells for further tests in the same file.
"""

import re

from .conftest import REPO

MODEL = REPO / "docs" / "threat-model.md"
THREATS = 15
NAMED = re.compile(r"`((?:apps|packages|e2e)/[\w./-]+\.(?:py|tsx?))(?:::(\w+))?`")
CONTINUED = re.compile(r"`::(\w+)`")


def _section() -> str:
    text = MODEL.read_text(encoding="utf-8")
    match = re.search(
        r"^## 14\. Configuration as content[^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S
    )
    assert match is not None, "section 14 'Configuration as content' is missing"
    return match.group(1)


def _rows() -> dict[str, str]:
    rows: dict[str, str] = {}
    for line in _section().splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and re.fullmatch(r"CF-T\d+", cells[0]):
            rows[cells[0]] = cells[3]
    return rows


def _named(mitigation: str) -> list[tuple[str, str | None]]:
    """``path::test`` and the ``::test`` that follow a path, in order."""
    found: list[tuple[str, str | None]] = []
    path: str | None = None
    for token in re.finditer(r"`[^`]+`", mitigation):
        full = NAMED.fullmatch(token.group(0))
        if full is not None:
            path = full.group(1)
            found.append((path, full.group(2)))
            continue
        tail = CONTINUED.fullmatch(token.group(0))
        if tail is not None and path is not None:
            found.append((path, tail.group(1)))
    return found


def test_every_threat_cf_t1_to_cf_t15_is_listed() -> None:
    assert sorted(_rows(), key=lambda i: int(i[4:])) == [f"CF-T{n}" for n in range(1, THREATS + 1)]


def test_every_threat_names_tests_that_exist() -> None:
    for threat, mitigation in _rows().items():
        named = _named(mitigation)
        assert named, f"{threat} names no test"
        for path, test in named:
            file = REPO / path
            assert file.is_file(), f"{threat}: {path} does not exist"
            if test is not None:
                pattern = rf"^\s*(?:async )?def {re.escape(test)}\("
                assert re.search(pattern, file.read_text(encoding="utf-8"), re.M), (
                    f"{threat}: {path}::{test} does not exist"
                )
