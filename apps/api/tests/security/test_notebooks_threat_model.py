"""NB-080 acceptance: every threat NB-T1 to NB-T19 of the threat model (section 18) names a
test for its mitigations, every named test exists, and every finding NB-R1 to NB-R31 of the
review is either fixed with a test or accepted with a reason."""

import re

from .conftest import REPO

MODEL = REPO / "docs" / "threat-model.md"
NAMED = re.compile(r"`((?:apps|packages|e2e|infra)/[\w./-]+\.(?:py|tsx?))(?:::(\w+))?`")
CONTINUED = re.compile(r"`::(\w+)`")
THREATS = 19
FINDINGS = 31


def _section() -> str:
    text = MODEL.read_text(encoding="utf-8")
    match = re.search(
        r"^## 18\. Capabilities as data products and notebooks\n(.*?)(?=^## |\Z)",
        text,
        re.M | re.S,
    )
    assert match is not None
    return match.group(1)


def _rows(prefix: str) -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for line in _section().splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and re.fullmatch(rf"{prefix}\d+", cells[0]):
            rows[cells[0]] = cells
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


def test_every_threat_nb_t1_to_nb_t19_is_listed() -> None:
    found = sorted(_rows("NB-T"), key=lambda i: int(i[4:]))
    assert found == [f"NB-T{n}" for n in range(1, THREATS + 1)]


def test_every_threat_names_tests_that_exist() -> None:
    for threat, cells in _rows("NB-T").items():
        named = _named(cells[3])
        assert named, f"{threat} names no test"
        for path, test in named:
            file = REPO / path
            assert file.is_file(), f"{threat}: {path} does not exist"
            if test is not None:
                pattern = rf"^\s*(?:async )?def {re.escape(test)}\("
                assert re.search(pattern, file.read_text(encoding="utf-8"), re.M), (
                    f"{threat}: {path}::{test} does not exist"
                )


def test_no_high_or_medium_stays_open() -> None:
    """Each finding is fixed with a test, or a Low or Info accepted with its reason."""
    rows = _rows("NB-R")
    assert sorted(rows, key=lambda i: int(i[4:])) == [f"NB-R{n}" for n in range(1, FINDINGS + 1)]
    for finding, cells in rows.items():
        severity, fix, status = cells[1], cells[3], cells[4]
        assert severity in {"High", "Medium", "Low", "Info"}, finding
        if severity in {"High", "Medium"}:
            assert status == "Fixed by the contract change", finding
            for path, _ in _named(fix):
                assert (REPO / path).is_file(), f"{finding}: {path} does not exist"
            assert _named(fix), f"{finding} names no test"
        else:
            assert status.startswith(("Accepted", "Fixed")), finding
