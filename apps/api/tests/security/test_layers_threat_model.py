"""LY-040 acceptance: every threat LY-T1 to LY-T16 of the threat model (section 16) names a
test for its mitigations, and every named test exists."""

import re

from .conftest import REPO

MODEL = REPO / "docs" / "threat-model.md"
NAMED = re.compile(r"`((?:apps|packages|e2e|infra)/[\w./-]+\.(?:py|tsx?))(?:::(\w+))?`")
CONTINUED = re.compile(r"`::(\w+)`")
E2E_TITLE = re.compile(r'"([^"]+)"')


def _section() -> str:
    text = MODEL.read_text(encoding="utf-8")
    match = re.search(
        r"^## 16\. Layers, the Bronze store and the lakehouse backend\n(.*?)(?=^## |\Z)",
        text,
        re.M | re.S,
    )
    assert match is not None
    return match.group(1)


def _rows() -> dict[str, str]:
    rows: dict[str, str] = {}
    for line in _section().splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and re.fullmatch(r"LY-T\d+", cells[0]):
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


def test_every_threat_ly_t1_to_ly_t16_is_listed() -> None:
    assert sorted(_rows(), key=lambda i: int(i[4:])) == [f"LY-T{n}" for n in range(1, 17)]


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


def test_every_e2e_step_named_exists_in_its_spec() -> None:
    """A step of the e2e run is named by its spec file and its quoted title."""
    spec = REPO / "e2e" / "tests" / "08-layers.spec.ts"
    titles = set(re.findall(r'^test\(\s*"([^"]+)"', spec.read_text(encoding="utf-8"), re.M))
    named = 0
    for threat, mitigation in _rows().items():
        if "e2e/tests/08-layers.spec.ts" not in mitigation:
            continue
        for title in E2E_TITLE.findall(mitigation.split("e2e/tests/08-layers.spec.ts", 1)[1]):
            assert title in titles, f"{threat}: no e2e step {title!r}"
            named += 1
    assert named >= 10
