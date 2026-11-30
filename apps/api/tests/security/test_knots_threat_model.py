"""KN-033: the threat model's KNOTS section stays consistent with the code and the tests.

Every entry has a known status and a reason when accepted; every path it names exists;
every finding waiting for a contract change is pinned by a strict ``xfail`` test that names
it (and every such test names a listed finding), so a fix forces the entry to be updated.
"""

import re

from .conftest import REPO
from .test_threat_model import model, rows

KNOTS_TESTS = REPO / "apps/api/tests/security/knots"
STATUSES = ("Mitigated", "Accepted", "Contract change needed")
AREAS = (
    "Staff portal",
    "Notebook flows",
    "Signal intake",
    "Involvement-based reads",
    "Directory and portal catalogs",
    "Automations",
    "Remaining residuals",
    "Findings of this review",
)
PATH = re.compile(r"`((?:apps|packages|docs|flows)/[^`\s]+?)(?::\d+)?`")


def knots_section() -> str:
    match = re.search(r"^## 10\. KNOTS surfaces \(KN-033\)\n(.*?)(?=^## |\Z)", model(), re.M | re.S)
    assert match is not None
    return match.group(1)


def entries() -> dict[str, list[str]]:
    found = {}
    for row in rows(knots_section()):
        if re.fullmatch(r"KT-[A-Z]\d+", row[0]):
            assert row[0] not in found, f"duplicate entry {row[0]}"
            found[row[0]] = row
    return found


def test_every_area_of_the_review_is_covered() -> None:
    text = knots_section()
    for area in AREAS:
        assert re.search(rf"^### 10\.\d {re.escape(area)}", text, re.M), area
    prefixes = {key.split("-")[1][0] for key in entries()}
    assert prefixes == set("PNGVCUXF")


def test_every_entry_has_a_status_and_accepted_ones_a_reason() -> None:
    for key, row in entries().items():
        status = row[-1]
        assert status.startswith(STATUSES), f"{key}: unknown status {status!r}"
        if key.startswith("KT-F"):
            continue
        assert len(row) == 6, key
        assert all(row[1:4]), f"{key} lacks threat or mitigation"
        if "Accepted" in status:
            assert ":" in status, f"{key} is accepted without a reason"


def test_no_high_or_medium_finding_is_left_without_a_decision() -> None:
    for key, row in entries().items():
        if not key.startswith("KT-F"):
            continue
        severity, finding, fix, status = row[1], row[2], row[3], row[4]
        assert severity in {"High", "Medium", "Low"}, key
        assert all((finding, fix)), key
        assert status.startswith(STATUSES), key
        if status.startswith("Mitigated"):
            assert "commit `" in status, f"{key}: name the commit that fixed it"
            assert "Test" in fix, f"{key}: name the tests that pin the fix"
        if severity == "Medium" and status.startswith("Contract change needed"):
            assert "accepted until then:" in status, f"{key}: Medium needs a decision meanwhile"


def test_every_path_named_exists() -> None:
    for path in sorted(set(PATH.findall(knots_section()))):
        assert (REPO / path).exists(), f"threat model names a missing path: {path}"


def _xfail_reasons() -> dict[str, str]:
    reasons: dict[str, str] = {}
    for test_file in KNOTS_TESTS.glob("test_*.py"):
        text = test_file.read_text(encoding="utf-8")
        for key in re.findall(r'"(KT-F\d+) \(', text):
            reasons[key] = test_file.name
        assert "xfail(strict=False" not in text, test_file.name
        for match in re.finditer(r"pytest\.mark\.xfail\(([^)]*)\)", text):
            assert "strict=True" in match.group(1), f"{test_file.name}: xfail must be strict"
    return reasons


def test_findings_waiting_for_a_contract_change_are_pinned_by_strict_xfail_tests() -> None:
    pinned = _xfail_reasons()
    waiting = {
        key
        for key, row in entries().items()
        if key.startswith("KT-F") and row[4].startswith("Contract change needed")
    }
    assert waiting <= pinned.keys(), f"no pinning test for {sorted(waiting - pinned.keys())}"
    assert pinned.keys() <= waiting, f"pinned but not waiting: {sorted(pinned.keys() - waiting)}"


def test_the_open_findings_table_lists_the_knots_findings() -> None:
    match = re.search(r"^## 6\. Open findings\n(.*?)(?=^## |\Z)", model(), re.M | re.S)
    assert match is not None
    listed = {row[0] for row in rows(match.group(1))}
    findings = {key for key in entries() if key.startswith("KT-F")}
    assert findings <= listed
