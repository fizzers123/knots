"""AN-090 acceptance: every threat AN-T1 to AN-T26 of the threat model (section 20) names a
test for its mitigations, every named test exists, and every finding AN-R1 to AN-R41 of the
review is either fixed with a test or accepted with a reason; none High or Medium stays open.
AN-068 added AN-T25 (the insider case file download) and AN-T26 (the filtered audit export)."""

import re

from .conftest import REPO

MODEL = REPO / "docs" / "threat-model.md"
NAMED = re.compile(
    r"`((?:apps|packages|e2e|infra|scripts|capabilities)/[\w./-]+\.(?:py|tsx?))(?:::(\w+))?`"
)
CONTINUED = re.compile(r"`::(\w+)`")
THREATS = 26
FINDINGS = 41
NOT_BUILT = frozenset({"AN-T11", "AN-T12", "AN-T13"})
"""The OpenCTI profile's threats: AN-035 is set aside, so nothing of it is in the repository."""


def _section() -> str:
    text = MODEL.read_text(encoding="utf-8")
    match = re.search(
        r"^## 20\. The analyst run: [^\n]*\n(.*?)(?=^## |\Z)",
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
            assert cells[0] not in rows, f"duplicate {cells[0]}"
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


def _exists(path: str, test: str | None) -> bool:
    file = REPO / path
    if not file.is_file():
        return False
    if test is None:
        return True
    pattern = rf"^\s*(?:async )?def {re.escape(test)}\("
    return re.search(pattern, file.read_text(encoding="utf-8"), re.M) is not None


def test_every_threat_an_t1_to_an_t26_is_listed() -> None:
    found = sorted(_rows("AN-T"), key=lambda i: int(i[4:]))
    assert found == [f"AN-T{n}" for n in range(1, THREATS + 1)]


def test_every_threat_names_tests_that_exist() -> None:
    for threat, cells in _rows("AN-T").items():
        named = _named(cells[3])
        assert named, f"{threat} names no test"
        for path, test in named:
            assert _exists(path, test), f"{threat}: {path}::{test} does not exist"


def test_the_open_legal_questions_stay_open_and_name_who_decides() -> None:
    """KNOTS Simple UEBA's legality (ADR 0029 Q7) and the EU subsidiary's country check
    (Q5) are the bank's decisions: never marked mitigated by the run."""
    rows = _rows("AN-T")
    assert rows["AN-T3"][5].startswith("Open:"), rows["AN-T3"][5]
    assert "employee representatives" in rows["AN-T3"][5]
    assert "no contract clause makes it lawful" in rows["AN-T3"][4]
    assert rows["AN-T4"][5].startswith("Open:"), rows["AN-T4"][5]
    assert "§87(1) Nr. 6 BetrVG" in rows["AN-T4"][2]


def test_nothing_of_the_opencti_profile_is_in_the_repository() -> None:
    """AN-T11 to AN-T13 say "not in the repository": no tracked compose file under
    ``infra/`` or ``e2e/stack/`` names an OpenCTI image."""
    rows = _rows("AN-T")
    for threat in NOT_BUILT:
        assert rows[threat][5] == "Not in the repository", threat
    for folder in ("infra", "e2e/stack"):
        for compose in (REPO / folder).rglob("*.y*ml"):
            text = compose.read_text(encoding="utf-8").lower()
            assert "opencti/" not in text, compose


def test_no_high_or_medium_stays_open() -> None:
    """Each finding is fixed with a test, or a Low or Info accepted with its reason."""
    rows = _rows("AN-R")
    assert sorted(rows, key=lambda i: int(i[4:])) == [f"AN-R{n}" for n in range(1, FINDINGS + 1)]
    for finding, cells in rows.items():
        severity, fix, status = cells[1], cells[3], cells[4]
        assert severity in {"High", "Medium", "Low", "Info"}, finding
        if severity in {"High", "Medium"}:
            assert status == "Fixed by the contract change", finding
        if status == "Fixed by the contract change":
            named = _named(fix)
            assert named, f"{finding} names no test"
            for path, test in named:
                assert _exists(path, test), f"{finding}: {path}::{test} does not exist"
        else:
            assert status.startswith("Accepted:"), f"{finding}: {status!r}"
            assert len(status) > len("Accepted: "), f"{finding} is accepted without a reason"
